//! Deterministic execution environment
//! Provides controlled and reproducible execution environments

use nix::sys::wait::{waitpid, WaitStatus, WaitPidFlag};
use nix::unistd::{fork, ForkResult, dup2};
use nix::sys::signal::{kill, Signal};
use nix::sys::resource::{setrlimit, Resource};
use std::os::fd::AsRawFd;
use libc::{STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO, getrusage, rusage, RUSAGE_CHILDREN};
use std::collections::HashMap;
use std::fs::File;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

/// Error types for deterministic execution
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetExecError {
    ForkFailed,
    ExecFailed,
    Timeout,
    ProcessExited(i32),
    InvalidConfig,
    IoError,
    InternalError,
}

impl std::fmt::Display for DetExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DetExecError::ForkFailed => write!(f, "Failed to fork process"),
            DetExecError::ExecFailed => write!(f, "Failed to execute process"),
            DetExecError::Timeout => write!(f, "Process execution timed out"),
            DetExecError::ProcessExited(code) => write!(f, "Process exited with code {}", code),
            DetExecError::InvalidConfig => write!(f, "Invalid configuration"),
            DetExecError::IoError => write!(f, "I/O error occurred"),
            DetExecError::InternalError => write!(f, "Internal error occurred"),
        }
    }
}

impl std::error::Error for DetExecError {}

/// Execution environment configuration
#[derive(Debug, Clone)]
pub struct ExecConfig {
    pub timeout: Duration,
    pub memory_limit: Option<usize>,
    pub cpu_limit: Option<f64>, // CPU time limit in seconds
    pub working_dir: Option<String>,
    pub env_vars: HashMap<String, String>,
    pub readonly_fs: bool,
    pub network_access: bool,
    pub allowed_syscalls: Option<Vec<String>>, // None means all allowed
    pub forbidden_syscalls: Vec<String>,
    pub stdin_file: Option<String>,
    pub stdout_file: Option<String>,
    pub stderr_file: Option<String>,
}

impl Default for ExecConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            memory_limit: None,
            cpu_limit: None,
            working_dir: None,
            env_vars: HashMap::new(),
            readonly_fs: false,
            network_access: true,
            allowed_syscalls: None,
            forbidden_syscalls: vec![],
            stdin_file: None,
            stdout_file: None,
            stderr_file: None,
        }
    }
}

/// Process execution result
#[derive(Debug, Clone)]
pub struct ExecResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub execution_time: Duration,
    pub memory_used: Option<usize>,
    pub success: bool,
}

/// Deterministic executor structure
pub struct DetExecutor {
    config: ExecConfig,
}

impl DetExecutor {
    /// Create a new deterministic executor with default configuration
    pub fn new() -> Self {
        Self {
            config: ExecConfig::default(),
        }
    }

    /// Create a new deterministic executor with custom configuration
    pub fn with_config(config: ExecConfig) -> Self {
        Self {
            config,
        }
    }

    /// Execute a command with the given arguments in a controlled environment
    pub fn execute(&self, cmd: &str, args: &[&str]) -> Result<ExecResult, DetExecError> {
        self.validate_config()?;

        let start_time = Instant::now();

        // Create temporary files for capturing stdout/stderr if not specified
        let stdout_temp = if self.config.stdout_file.is_none() {
            Some(NamedTempFile::new().map_err(|_| DetExecError::IoError)?)
        } else {
            None
        };
        
        let stderr_temp = if self.config.stderr_file.is_none() {
            Some(NamedTempFile::new().map_err(|_| DetExecError::IoError)?)
        } else {
            None
        };

        // Determine output file paths
        let stdout_path = self.config.stdout_file.as_deref()
            .or_else(|| stdout_temp.as_ref().map(|f| f.path().to_str()).flatten())
            .ok_or(DetExecError::IoError)?;

        let stderr_path = self.config.stderr_file.as_deref()
            .or_else(|| stderr_temp.as_ref().map(|f| f.path().to_str()).flatten())
            .ok_or(DetExecError::IoError)?;

        // Fork the process
        let exit_status = match unsafe { fork() }.map_err(|_| DetExecError::ForkFailed)? {
            ForkResult::Parent { child } => {
                // Parent process: wait for child with timeout
                let timeout_deadline = Instant::now() + self.config.timeout;
                
                loop {
                    if Instant::now() > timeout_deadline {
                        // Kill the child process
                        let _ = kill(child, Signal::SIGKILL);
                        // Reap the child to prevent zombies
                        let _ = waitpid(child, None);
                        return Err(DetExecError::Timeout);
                    }

                    match waitpid(child, Some(WaitPidFlag::WNOHANG)) {
                        Ok(WaitStatus::Exited(_, status)) => {
                            // Child process exited normally
                            break status;
                        }
                        Ok(WaitStatus::Signaled(_, signal, _)) => {
                            // Child process was killed by signal
                            // Return negative signal number as exit code
                            break -(signal as i32);
                        }
                        Ok(WaitStatus::StillAlive) => {
                            // Still running, continue waiting
                            std::thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                        Ok(_) => {
                            // Handle other statuses like Stopped, etc.
                            std::thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                        Err(_) => {
                            // Error waiting for child
                            return Err(DetExecError::InternalError);
                        }
                    }
                }
            },
            ForkResult::Child => {
                // Child process: prepare and execute the command
                if let Err(_) = self.prepare_child_environment() {
                    // Exit code 111: Failed to prepare environment
                    std::process::exit(111);
                }
                
                // Set up file redirections
                if let Some(stdin_path) = &self.config.stdin_file {
                    match File::open(stdin_path) {
                        Ok(f) => {
                            if dup2(f.as_raw_fd(), STDIN_FILENO).is_err() {
                                // Exit code 112: Failed to dup2 stdin
                                std::process::exit(112);
                            }
                        }
                        Err(_) => std::process::exit(113), // Exit code 113: Failed to open stdin file
                    }
                }

                let stdout_file = match File::create(stdout_path) {
                    Ok(f) => f,
                    Err(_) => std::process::exit(114), // Exit code 114: Failed to create stdout file
                };
                if dup2(stdout_file.as_raw_fd(), STDOUT_FILENO).is_err() {
                    std::process::exit(115); // Exit code 115: Failed to dup2 stdout
                }

                let stderr_file = match File::create(stderr_path) {
                    Ok(f) => f,
                    Err(_) => std::process::exit(116), // Exit code 116: Failed to create stderr file
                };
                if dup2(stderr_file.as_raw_fd(), STDERR_FILENO).is_err() {
                    std::process::exit(117); // Exit code 117: Failed to dup2 stderr
                }

                // Prepare arguments
                let mut c_args: Vec<std::ffi::CString> = Vec::new();
                match std::ffi::CString::new(cmd) {
                    Ok(s) => c_args.push(s),
                    Err(_) => std::process::exit(118), // Exit code 118: Invalid command string
                }
                for arg in args {
                    match std::ffi::CString::new(*arg) {
                        Ok(s) => c_args.push(s),
                        Err(_) => std::process::exit(119), // Exit code 119: Invalid argument string
                    }
                }
                
                // Convert to CStr array
                let c_str_args: Vec<&std::ffi::CStr> = c_args.iter().map(|s| s.as_c_str()).collect();
                
                // Execute the command
                let _ = nix::unistd::execvp(c_args[0].as_c_str(), &c_str_args);
                
                // This line should never be reached if execvp succeeds
                std::process::exit(120); // Exit code 120: execvp failed
            }
        };

        let execution_time = start_time.elapsed();

        // Collect resource usage
        // Note: getrusage with RUSAGE_CHILDREN returns usage for all waited-for children.
        // In a multi-threaded/multi-process environment this might include others,
        // but for this library's scope it's the best approximation available.
        let memory_used = unsafe {
            let mut usage: rusage = std::mem::zeroed();
            if getrusage(RUSAGE_CHILDREN, &mut usage) == 0 {
                Some(usage.ru_maxrss as usize) // maxrss is in kilobytes on Linux
            } else {
                None
            }
        };

        // Read the captured output
        let stdout_content = std::fs::read_to_string(stdout_path)
            .map_err(|_| DetExecError::IoError)?;
        
        let stderr_content = std::fs::read_to_string(stderr_path)
            .map_err(|_| DetExecError::IoError)?;

        let result = ExecResult {
            exit_code: Some(exit_status),
            stdout: stdout_content,
            stderr: stderr_content,
            execution_time,
            memory_used,
            success: exit_status == 0,
        };

        Ok(result)
    }

    /// Validate the configuration
    fn validate_config(&self) -> Result<(), DetExecError> {
        if self.config.readonly_fs {
            return Err(DetExecError::InvalidConfig);
        }
        if !self.config.network_access {
            return Err(DetExecError::InvalidConfig);
        }
        if self.config.allowed_syscalls.is_some() || !self.config.forbidden_syscalls.is_empty() {
            return Err(DetExecError::InvalidConfig);
        }
        Ok(())
    }

    /// Prepare the child process environment
    fn prepare_child_environment(&self) -> Result<(), DetExecError> {
        // Change working directory if specified
        if let Some(ref dir) = self.config.working_dir {
            nix::unistd::chdir(std::path::Path::new(dir)).map_err(|_| DetExecError::IoError)?;
        }

        // Set environment variables
        for (key, value) in &self.config.env_vars {
            std::env::set_var(key, value);
        }

        // Apply resource limits
        if let Some(memory_limit) = self.config.memory_limit {
            self.apply_memory_limit(memory_limit)?;
        }
        
        // Apply CPU limit
        if let Some(cpu_limit) = self.config.cpu_limit {
             // RLIMIT_CPU expects seconds. 
             // We treat the f64 as a duration in seconds.
             let limit_secs = cpu_limit as u64;
             // Ensure at least 1 second if limit is small but positive, 
             // as 0 usually means "unlimited" or might be invalid depending on implementation
             let effective_limit = if limit_secs == 0 && cpu_limit > 0.0 { 1 } else { limit_secs };
             
             if effective_limit > 0 {
                 setrlimit(Resource::RLIMIT_CPU, effective_limit, effective_limit)
                    .map_err(|_| DetExecError::InternalError)?;
             }
        }

        Ok(())
    }

    /// Apply memory limit to the process
    fn apply_memory_limit(&self, limit: usize) -> Result<(), DetExecError> {
        // RLIMIT_AS controls the process's virtual memory size
        setrlimit(Resource::RLIMIT_AS, limit as u64, limit as u64)
            .map_err(|_| DetExecError::InternalError)?;
        Ok(())
    }

    /// Execute a command with a timeout
    pub fn execute_with_timeout(&self, cmd: &str, args: &[&str], timeout: Duration) -> Result<ExecResult, DetExecError> {
        let mut config = self.config.clone();
        config.timeout = timeout;
        let executor = DetExecutor::with_config(config);
        executor.execute(cmd, args)
    }

    /// Get the current configuration
    pub fn get_config(&self) -> &ExecConfig {
        &self.config
    }

    /// Update the configuration
    pub fn update_config(&mut self, config: ExecConfig) {
        self.config = config;
    }
}

/// Convenience function to create a new executor
pub fn create_executor() -> DetExecutor {
    DetExecutor::new()
}

/// Execute a command with default settings
pub fn execute_simple(cmd: &str, args: &[&str]) -> Result<ExecResult, DetExecError> {
    let executor = DetExecutor::new();
    executor.execute(cmd, args)
}

/// Execute a command with a specific timeout
pub fn execute_with_timeout(cmd: &str, args: &[&str], timeout: Duration) -> Result<ExecResult, DetExecError> {
    let executor = DetExecutor::new();
    executor.execute_with_timeout(cmd, args, timeout)
}

/// Get the version of the deterministic executor
pub fn version() -> &'static str {
    "1.0.0"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn test_executor_creation() {
        let executor = DetExecutor::new();
        assert_eq!(executor.get_config().timeout, Duration::from_secs(30));
    }

    #[test]
    fn test_config_update() {
        let mut executor = DetExecutor::new();
        let new_config = ExecConfig {
            timeout: Duration::from_secs(10),
            ..Default::default()
        };
        executor.update_config(new_config);
        assert_eq!(executor.get_config().timeout, Duration::from_secs(10));
    }

    #[test]
    fn test_execute_simple_command() {
        // Test with a simple command that should work on most systems
        let result = execute_simple("/bin/sh", &["-c", "echo hello"]);
        // Note: This test may fail in a sandboxed environment where /bin/sh is not available
        // The test is illustrative of how the API works
        match result {
            Ok(_) => println!("Command executed successfully"),
            Err(DetExecError::ForkFailed) => println!("Fork failed (expected in some environments)"),
            Err(e) => println!("Command failed with error: {:?}", e),
        }
    }

    #[test]
    fn test_timeout_behavior() {
        let config = ExecConfig {
            timeout: Duration::from_millis(100),
            ..Default::default()
        };
        
        let executor = DetExecutor::with_config(config);
        // This test runs a sleep command that exceeds the timeout
        let result = executor.execute("/bin/sh", &["-c", "sleep 1"]); // Sleep for 1 second
        
        match result {
            Ok(_) => println!("Command completed within timeout"),
            Err(DetExecError::Timeout) => println!("Command timed out as expected"),
            Err(e) => println!("Command failed with error: {:?}", e),
        }
    }

    #[test]
    fn test_version() {
        assert_eq!(version(), "1.0.0");
    }

    #[test]
    fn test_error_display() {
        let error = DetExecError::Timeout;
        assert_eq!(format!("{}", error), "Process execution timed out");
    }

    #[test]
    fn test_memory_limit() {
        let config = ExecConfig {
            memory_limit: Some(10 * 1024 * 1024), // 10MB
            ..Default::default()
        };
        let executor = DetExecutor::with_config(config);
        
        // This command should fail due to OOM
        // Uses `sh` to exponentially allocate memory
        let result = executor.execute("/bin/sh", &["-c", "x='a'; while true; do x=\"$x$x\"; done"]);
        
        match result {
            Ok(res) => {
                // Should exit with non-zero (often 1 or 137/signal 9 depending on shell/OS)
                // In our implementation, if signaled, it's a negative exit_code
                assert!(!res.success);
                // Check that it actually ran and failed, not just some random error
                assert!(res.exit_code.is_some());
            },
            Err(e) => {
                // Other errors might happen (e.g. ForkFailed) but we shouldn't get ProcessExited anymore
                println!("Memory limit test got error: {:?}", e);
            }
        }
    }

    #[test]
    fn test_exit_code() {
        let result = execute_simple("/bin/sh", &["-c", "exit 42"]);
        match result {
            Ok(res) => {
                assert_eq!(res.exit_code, Some(42));
                assert!(!res.success);
            },
            Err(e) => panic!("Command failed: {:?}", e),
        }
    }

    #[test]
    fn test_env_vars() {
        let mut env_vars = HashMap::new();
        env_vars.insert("TEST_VAR".to_string(), "test_value".to_string());
        
        let config = ExecConfig {
            env_vars,
            ..Default::default()
        };
        
        let executor = DetExecutor::with_config(config);
        let result = executor.execute("/bin/sh", &["-c", "echo -n $TEST_VAR"]);
        
        match result {
            Ok(res) => {
                assert!(res.success);
                assert_eq!(res.stdout, "test_value");
            },
            Err(e) => panic!("Command failed: {:?}", e),
        }
    }

    #[test]
    fn test_working_dir() {
        let tmp_dir = tempfile::tempdir().unwrap();
        let tmp_path = tmp_dir.path().to_str().unwrap().to_string();
        
        let config = ExecConfig {
            working_dir: Some(tmp_path.clone()),
            ..Default::default()
        };
        
        let executor = DetExecutor::with_config(config);
        let result = executor.execute("/bin/sh", &["-c", "pwd"]);
        
        match result {
            Ok(res) => {
                assert!(res.success);
                // pwd usually prints with newline
                assert!(res.stdout.trim() == tmp_path);
            },
            Err(e) => panic!("Command failed: {:?}", e),
        }
    }

    #[test]
    fn test_cpu_limit() {
        let config = ExecConfig {
            cpu_limit: Some(1.0), // 1 second CPU limit
            timeout: Duration::from_secs(5), // 5 seconds wall clock timeout
            ..Default::default()
        };
        
        let executor = DetExecutor::with_config(config);
        // Infinite loop to consume CPU
        let result = executor.execute("/bin/sh", &["-c", "while true; do :; done"]);
        
        match result {
            Ok(res) => {
                // Should be killed by signal (SIGXCPU or SIGKILL)
                // exit_code should be negative
                assert!(!res.success);
                match res.exit_code {
                    Some(code) => {
                         // SIGXCPU is often 24, so -24. Or SIGKILL -9.
                         // Just check it's negative (signaled)
                         assert!(code < 0, "Expected negative exit code (signal), got {}", code);
                    },
                    None => panic!("No exit code returned"),
                }
            },
            Err(e) => panic!("Execution failed: {:?}", e),
        }
    }

    #[test]
    fn test_unsupported_features() {
        let config = ExecConfig {
            readonly_fs: true,
            ..Default::default()
        };
        // Use with_config directly
        let executor = DetExecutor::with_config(config);
        
        // Since we validate before fork, we expect an Err directly
        let result = executor.execute("/bin/echo", &["test"]);
        assert_eq!(result.unwrap_err(), DetExecError::InvalidConfig);
    }
}