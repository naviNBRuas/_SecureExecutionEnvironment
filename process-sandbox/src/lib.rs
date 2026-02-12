//! Process isolation and sandboxing
//! Provides secure process containment mechanisms

use std::collections::HashMap;
use std::ffi::CString;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use nix::sched::{unshare, CloneFlags};
use nix::sys::resource::{setrlimit, Resource, getrusage, UsageWho};
use nix::sys::wait::{waitpid, WaitStatus, WaitPidFlag};
use nix::unistd::{fork, ForkResult, Pid};
use nix::mount::{mount, MsFlags};
use nix::unistd::{chroot, chdir, sethostname, execvp};
use std::fs;

/// Version information
pub const SANDBOX_VERSION_MAJOR: u32 = 0;
pub const SANDBOX_VERSION_MINOR: u32 = 1;
pub const SANDBOX_VERSION_PATCH: u32 = 0;

bitflags::bitflags! {
    /// Namespace flags for sandbox isolation
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct SandboxNamespaceFlags: u32 {
        const NONE = 0;
        const PID = 1 << 0;    // Process ID namespace
        const NET = 1 << 1;    // Network namespace
        const MOUNT = 1 << 2;  // Mount namespace
        const UTS = 1 << 3;    // Hostname namespace
        const IPC = 1 << 4;    // IPC namespace
        const USER = 1 << 5;   // User namespace
        const CGROUP = 1 << 6; // Cgroup namespace
        const ALL = 0x7F;      // All namespaces
    }
}

/// Resource limits for the sandbox
#[derive(Debug, Clone)]
pub struct SandboxResourceLimits {
    pub memory_bytes: u64,      // Maximum memory in bytes
    pub cpu_shares: u32,        // CPU scheduling weight (100-1024)
    pub max_fds: u32,           // Maximum file descriptors
    pub max_processes: u32,     // Maximum number of processes
    pub max_threads: u32,       // Maximum number of threads
    pub disk_quota_bytes: u64,  // Disk usage quota
}

impl Default for SandboxResourceLimits {
    fn default() -> Self {
        Self {
            memory_bytes: 0,      // 0 = unlimited
            cpu_shares: 1024,       // Default CPU shares
            max_fds: 1024,          // Default max file descriptors
            max_processes: 1024,    // Default max processes
            max_threads: 0,         // 0 = unlimited
            disk_quota_bytes: 0,    // 0 = unlimited
        }
    }
}

/// Sandbox configuration
#[derive(Debug, Clone)]
pub struct SandboxConfig {
    pub namespaces: SandboxNamespaceFlags,
    pub limits: SandboxResourceLimits,
    pub rootfs_path: Option<String>,
    pub readonly_root: bool,
    pub network_enabled: bool,
    pub uid_map_inside: u32,
    pub uid_map_outside: u32,
    pub gid_map_inside: u32,
    pub gid_map_outside: u32,
    pub working_dir: Option<String>,
    pub env: Option<HashMap<String, String>>, // Environment variables
    pub timeout_seconds: u32,                 // Timeout in seconds (0 = no timeout)
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            namespaces: SandboxNamespaceFlags::NONE,
            limits: SandboxResourceLimits::default(),
            rootfs_path: None,
            readonly_root: false,
            network_enabled: true,
            uid_map_inside: 0,
            uid_map_outside: 0,
            gid_map_inside: 0,
            gid_map_outside: 0,
            working_dir: None,
            env: None,
            timeout_seconds: 0,
        }
    }
}

/// Execution result
#[derive(Debug, Clone)]
pub struct SandboxResult {
    pub exit_code: Option<i32>,     // Process exit code
    pub signal: Option<i32>,        // Signal that terminated process (None if none)
    pub timed_out: bool,            // Whether execution timed out
    pub memory_used_bytes: u64,     // Peak memory usage
    pub cpu_time_us: u64,           // CPU time in microseconds
    pub wall_time_us: u64,          // Wall clock time in microseconds
}

/// Statistics for running sandbox
#[derive(Debug, Clone)]
pub struct SandboxStats {
    pub memory_current_bytes: u64,
    pub memory_peak_bytes: u64,
    pub cpu_time_us: u64,
    pub num_threads: u32,
    pub num_fds: u32,
}

/// Error codes
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    InvalidConfig,
    PermissionDenied,
    NotSupported,
    NamespaceFailed,
    ResourceLimitFailed,
    ExecFailed,
    Timeout,
    Internal,
}

impl std::fmt::Display for SandboxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SandboxError::InvalidConfig => write!(f, "Invalid configuration"),
            SandboxError::PermissionDenied => write!(f, "Permission denied"),
            SandboxError::NotSupported => write!(f, "Operation not supported"),
            SandboxError::NamespaceFailed => write!(f, "Namespace creation failed"),
            SandboxError::ResourceLimitFailed => write!(f, "Resource limit failed"),
            SandboxError::ExecFailed => write!(f, "Execution failed"),
            SandboxError::Timeout => write!(f, "Operation timed out"),
            SandboxError::Internal => write!(f, "Internal error"),
        }
    }
}

impl std::error::Error for SandboxError {}

/// Process sandbox implementation
pub struct ProcessSandbox {
    _active_processes: Arc<Mutex<HashMap<i32, SandboxConfig>>>,
}

impl ProcessSandbox {
    /// Create a new process sandbox
    pub fn new() -> Self {
        Self {
            _active_processes: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Execute a program in the sandbox
    pub fn exec(&self, config: &SandboxConfig, path: &str, args: &[String]) -> Result<SandboxResult, SandboxError> {
        // Validate configuration
        if path.is_empty() {
            return Err(SandboxError::InvalidConfig);
        }

        // Check if system supports requested namespaces
        if !self.check_support(config.namespaces) {
            return Err(SandboxError::NotSupported);
        }

        // Start timing
        let start_time = Instant::now();

        // Fork to create a new process
        match unsafe { fork() } {
            Ok(ForkResult::Child) => {
                // Child process - set up sandbox and execute
                if let Err(_) = self.setup_sandbox(config) {
                    std::process::exit(1);
                }
                
                if let Some(ref work_dir) = config.working_dir {
                    if chdir(Path::new(work_dir)).is_err() {
                        std::process::exit(1);
                    }
                }
                
                if let Some(ref env_vars) = config.env {
                    for (k, v) in env_vars {
                        std::env::set_var(k, v);
                    }
                }
                
                // Prepare args for execvp
                let filename = match CString::new(path) {
                    Ok(s) => s,
                    Err(_) => std::process::exit(1),
                };
                
                let mut c_args: Vec<CString> = Vec::new();
                c_args.push(filename.clone());
                for arg in args {
                    match CString::new(arg.as_str()) {
                        Ok(s) => c_args.push(s),
                        Err(_) => std::process::exit(1),
                    }
                }
                
                // Execute
                let _ = execvp(&filename, &c_args);
                
                // If we get here, exec failed
                std::process::exit(1);
            },
            Ok(ForkResult::Parent { child }) => { // Fixed ForkResult usage
                // Parent process - wait for child
                let timeout_duration = if config.timeout_seconds > 0 {
                    Some(Duration::from_secs(config.timeout_seconds as u64))
                } else {
                    None
                };
                
                let result = if let Some(timeout) = timeout_duration {
                    self.wait_with_timeout(child, timeout, start_time.elapsed().as_micros() as u64)?
                } else {
                    self.wait_without_timeout(child, start_time.elapsed().as_micros() as u64)?
                };
                
                Ok(result)
            },
            Err(_) => Err(SandboxError::Internal),
        }
    }

    /// Set up the sandbox environment
    fn setup_sandbox(&self, config: &SandboxConfig) -> Result<(), SandboxError> {
        // Set up namespaces if requested
        if !config.namespaces.is_empty() {
            let mut flags = CloneFlags::empty();
            
            if config.namespaces.contains(SandboxNamespaceFlags::PID) {
                flags |= CloneFlags::CLONE_NEWPID;
            }
            if config.namespaces.contains(SandboxNamespaceFlags::NET) {
                flags |= CloneFlags::CLONE_NEWNET;
            }
            if config.namespaces.contains(SandboxNamespaceFlags::MOUNT) {
                flags |= CloneFlags::CLONE_NEWNS;
            }
            if config.namespaces.contains(SandboxNamespaceFlags::UTS) {
                flags |= CloneFlags::CLONE_NEWUTS;
            }
            if config.namespaces.contains(SandboxNamespaceFlags::IPC) {
                flags |= CloneFlags::CLONE_NEWIPC;
            }
            if config.namespaces.contains(SandboxNamespaceFlags::USER) {
                flags |= CloneFlags::CLONE_NEWUSER;
            }
            if config.namespaces.contains(SandboxNamespaceFlags::CGROUP) {
                flags |= CloneFlags::CLONE_NEWCGROUP;
            }
            
            unshare(flags).map_err(|_| SandboxError::NamespaceFailed)?;
        }

        // Configure User Namespace mappings if requested
        if config.namespaces.contains(SandboxNamespaceFlags::USER) {
             // Handle GID mapping first (requires setgroups deny for unprivileged)
             if Path::new("/proc/self/setgroups").exists() {
                 fs::write("/proc/self/setgroups", "deny").map_err(|_| SandboxError::NamespaceFailed)?;
             }
             
             let gid_map = format!("{} {} 1", config.gid_map_inside, config.gid_map_outside);
             fs::write("/proc/self/gid_map", gid_map).map_err(|_| SandboxError::NamespaceFailed)?;
             
             let uid_map = format!("{} {} 1", config.uid_map_inside, config.uid_map_outside);
             fs::write("/proc/self/uid_map", uid_map).map_err(|_| SandboxError::NamespaceFailed)?;
        }
        
        // Set up resource limits
        self.setup_resource_limits(&config.limits)?;
        
        // Set up mount namespace if requested
        if config.namespaces.contains(SandboxNamespaceFlags::MOUNT) {
            if let Some(ref rootfs) = config.rootfs_path {
                // Make mount propagation private
                mount(
                    None::<&str>,
                    "/",
                    None::<&str>,
                    MsFlags::MS_REC | MsFlags::MS_PRIVATE,
                    None::<&str>,
                ).map_err(|_| SandboxError::NamespaceFailed)?;
                
                // Change root directory
                chroot(Path::new(rootfs)).map_err(|_| SandboxError::NamespaceFailed)?;
                chdir(Path::new("/")).map_err(|_| SandboxError::NamespaceFailed)?;
                
                // Mount /proc if PID namespace is active
                if config.namespaces.contains(SandboxNamespaceFlags::PID) {
                    mount(
                        Some("proc"),
                        "/proc",
                        Some("proc"),
                        MsFlags::empty(),
                        None::<&str>,
                    ).map_err(|_| SandboxError::NamespaceFailed)?;
                }
            }
        }
        
        // Set hostname if UTS namespace is active
        if config.namespaces.contains(SandboxNamespaceFlags::UTS) {
            sethostname("sandbox").map_err(|_| SandboxError::NamespaceFailed)?;
        }
        
        Ok(())
    }

    /// Set up resource limits
    fn setup_resource_limits(&self, limits: &SandboxResourceLimits) -> Result<(), SandboxError> {
        // Memory limit
        if limits.memory_bytes > 0 {
            setrlimit(Resource::RLIMIT_AS, limits.memory_bytes, limits.memory_bytes)
                .map_err(|_| SandboxError::ResourceLimitFailed)?;
        }
        
        // File descriptor limit
        if limits.max_fds > 0 {
            setrlimit(Resource::RLIMIT_NOFILE, limits.max_fds.into(), limits.max_fds.into())
                .map_err(|_| SandboxError::ResourceLimitFailed)?;
        }
        
        // Process limit
        if limits.max_processes > 0 {
            setrlimit(Resource::RLIMIT_NPROC, limits.max_processes.into(), limits.max_processes.into())
                .map_err(|_| SandboxError::ResourceLimitFailed)?;
        }
        
        Ok(())
    }

    /// Wait for child with timeout
    fn wait_with_timeout(&self, pid: Pid, timeout: Duration, start_wall_time_us: u64) -> Result<SandboxResult, SandboxError> {
        let start = Instant::now();
        loop {
            match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::Exited(_, code)) => {
                    let usage = getrusage(UsageWho::RUSAGE_CHILDREN).ok();
                    let (memory, cpu) = if let Some(u) = usage {
                        (u.max_rss() * 1024, (u.user_time().tv_sec() as u64 * 1_000_000 + u.user_time().tv_usec() as u64) + (u.system_time().tv_sec() as u64 * 1_000_000 + u.system_time().tv_usec() as u64))
                    } else {
                        (0, 0)
                    };

                    return Ok(SandboxResult {
                        exit_code: Some(code),
                        signal: None,
                        timed_out: false,
                        memory_used_bytes: memory as u64,
                        cpu_time_us: cpu,
                        wall_time_us: start.elapsed().as_micros() as u64 + start_wall_time_us,
                    });
                }
                Ok(WaitStatus::Signaled(_, signal, _)) => {
                    let usage = getrusage(UsageWho::RUSAGE_CHILDREN).ok();
                    let (memory, cpu) = if let Some(u) = usage {
                        (u.max_rss() * 1024, (u.user_time().tv_sec() as u64 * 1_000_000 + u.user_time().tv_usec() as u64) + (u.system_time().tv_sec() as u64 * 1_000_000 + u.system_time().tv_usec() as u64))
                    } else {
                        (0, 0)
                    };

                    return Ok(SandboxResult {
                        exit_code: None,
                        signal: Some(signal as i32),
                        timed_out: false,
                        memory_used_bytes: memory as u64,
                        cpu_time_us: cpu,
                        wall_time_us: start.elapsed().as_micros() as u64 + start_wall_time_us,
                    });
                }
                Ok(WaitStatus::StillAlive) => {
                    if start.elapsed() >= timeout {
                        // Timeout reached, kill the process
                        nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL).map_err(|_| SandboxError::Internal)?;
                        
                        // Wait for the process to actually terminate
                        match waitpid(pid, None) {
                            Ok(_) => {},
                            Err(_) => return Err(SandboxError::Internal),
                        }
                        
                        return Ok(SandboxResult {
                            exit_code: None,
                            signal: Some(9), // SIGKILL
                            timed_out: true,
                            memory_used_bytes: 0,
                            cpu_time_us: 0,
                            wall_time_us: timeout.as_micros() as u64 + start_wall_time_us,
                        });
                    }
                    
                    // Sleep briefly before checking again
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => return Err(SandboxError::Internal),
            }
        }
    }

    /// Wait for child without timeout
    fn wait_without_timeout(&self, pid: Pid, start_wall_time_us: u64) -> Result<SandboxResult, SandboxError> {
        let start = Instant::now();
        match waitpid(pid, None) {
            Ok(WaitStatus::Exited(_, code)) => {
                let usage = getrusage(UsageWho::RUSAGE_CHILDREN).ok();
                let (memory, cpu) = if let Some(u) = usage {
                    (u.max_rss() * 1024, (u.user_time().tv_sec() as u64 * 1_000_000 + u.user_time().tv_usec() as u64) + (u.system_time().tv_sec() as u64 * 1_000_000 + u.system_time().tv_usec() as u64))
                } else {
                    (0, 0)
                };

                Ok(SandboxResult {
                    exit_code: Some(code),
                    signal: None,
                    timed_out: false,
                    memory_used_bytes: memory as u64,
                    cpu_time_us: cpu,
                    wall_time_us: start.elapsed().as_micros() as u64 + start_wall_time_us,
                })
            }
            Ok(WaitStatus::Signaled(_, signal, _)) => {
                let usage = getrusage(UsageWho::RUSAGE_CHILDREN).ok();
                let (memory, cpu) = if let Some(u) = usage {
                    (u.max_rss() * 1024, (u.user_time().tv_sec() as u64 * 1_000_000 + u.user_time().tv_usec() as u64) + (u.system_time().tv_sec() as u64 * 1_000_000 + u.system_time().tv_usec() as u64))
                } else {
                    (0, 0)
                };

                Ok(SandboxResult {
                    exit_code: None,
                    signal: Some(signal as i32),
                    timed_out: false,
                    memory_used_bytes: memory as u64,
                    cpu_time_us: cpu,
                    wall_time_us: start.elapsed().as_micros() as u64 + start_wall_time_us,
                })
            }
            _ => Err(SandboxError::Internal),
        }
    }

    /// Check if system supports requested namespaces
    pub fn check_support(&self, flags: SandboxNamespaceFlags) -> bool {
        // Check if the required namespace files exist
        if flags.contains(SandboxNamespaceFlags::PID) && !std::path::Path::new("/proc/self/ns/pid").exists() {
            return false;
        }
        if flags.contains(SandboxNamespaceFlags::NET) && !std::path::Path::new("/proc/self/ns/net").exists() {
            return false;
        }
        if flags.contains(SandboxNamespaceFlags::MOUNT) && !std::path::Path::new("/proc/self/ns/mnt").exists() {
            return false;
        }
        if flags.contains(SandboxNamespaceFlags::UTS) && !std::path::Path::new("/proc/self/ns/uts").exists() {
            return false;
        }
        if flags.contains(SandboxNamespaceFlags::IPC) && !std::path::Path::new("/proc/self/ns/ipc").exists() {
            return false;
        }
        if flags.contains(SandboxNamespaceFlags::USER) && !std::path::Path::new("/proc/self/ns/user").exists() {
            return false;
        }
        
        true
    }
}

/// Get error message for error code
pub fn sandbox_strerror(error: SandboxError) -> String {
    format!("{}", error)
}

/// Get library version string
pub fn version() -> String {
    format!("{}.{}.{}", SANDBOX_VERSION_MAJOR, SANDBOX_VERSION_MINOR, SANDBOX_VERSION_PATCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sandbox_creation() {
        let _sandbox = ProcessSandbox::new();
        assert!(true); // Just test that we can create it
    }

    #[test]
    fn test_config_defaults() {
        let config = SandboxConfig::default();
        assert_eq!(config.namespaces, SandboxNamespaceFlags::NONE);
        assert_eq!(config.limits.cpu_shares, 1024);
        assert_eq!(config.timeout_seconds, 0);
    }

    #[test]
    fn test_namespace_flags() {
        let mut flags = SandboxNamespaceFlags::PID | SandboxNamespaceFlags::NET;
        assert!(flags.contains(SandboxNamespaceFlags::PID));
        assert!(flags.contains(SandboxNamespaceFlags::NET));
        
        flags.set(SandboxNamespaceFlags::ALL, true);
        assert_eq!(flags, SandboxNamespaceFlags::ALL);
    }

    #[test]
    fn test_error_display() {
        let error = SandboxError::PermissionDenied;
        assert_eq!(format!("{}", error), "Permission denied");
    }

    #[test]
    fn test_version() {
        let version_str = version();
        assert_eq!(version_str, "0.1.0");
    }
}

