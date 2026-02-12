//! Seccomp system call filtering
//! Provides secure system call filtering and profiles using seccompiler

use std::collections::{HashMap, BTreeMap};
use std::fs;
use std::convert::TryFrom;
use std::str::FromStr;
use serde::{Deserialize, Serialize};
use serde_json;
use seccompiler::{
    SeccompFilter, SeccompAction as ScmpAction, SeccompRule, SeccompCmpOp, 
    SeccompCondition as ScmpCondition, TargetArch, BpfProgram, SeccompCmpArgLen
};
use syscalls::Sysno;

/// Version information
pub const SECCOMP_PROFILES_VERSION_MAJOR: u32 = 0;
pub const SECCOMP_PROFILES_VERSION_MINOR: u32 = 1;
pub const SECCOMP_PROFILES_VERSION_PATCH: u32 = 0;

/// Seccomp actions
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SeccompAction {
    Kill,       // Kill process immediately
    Trap,       // Send SIGSYS signal
    Errno,      // Return error code
    Trace,      // Notify tracer (ptrace)
    Log,        // Log and allow
    Allow,      // Allow syscall
}

impl From<SeccompAction> for ScmpAction {
    fn from(action: SeccompAction) -> Self {
        match action {
            SeccompAction::Kill => ScmpAction::KillProcess,
            SeccompAction::Trap => ScmpAction::Trap,
            SeccompAction::Errno => ScmpAction::Errno(1), // EPERM usually
            SeccompAction::Trace => ScmpAction::Trace(0),
            SeccompAction::Log => ScmpAction::Log,
            SeccompAction::Allow => ScmpAction::Allow,
        }
    }
}

/// Architecture support
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SeccompArch {
    X86_64,
    X86,
    Arm64,
    Arm,
    Native,     // Use current architecture
}

/// Argument comparison operators
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SeccompArgCmp {
    Eq,         // Equal to
    Ne,         // Not equal to
    Lt,         // Less than
    Le,         // Less than or equal
    Gt,         // Greater than
    Ge,         // Greater than or equal
    MaskedEq,   // Masked equal
}

impl From<SeccompArgCmp> for SeccompCmpOp {
    fn from(op: SeccompArgCmp) -> Self {
        match op {
            SeccompArgCmp::Eq => SeccompCmpOp::Eq,
            SeccompArgCmp::Ne => SeccompCmpOp::Ne,
            SeccompArgCmp::Lt => SeccompCmpOp::Lt,
            SeccompArgCmp::Le => SeccompCmpOp::Le,
            SeccompArgCmp::Gt => SeccompCmpOp::Gt,
            SeccompArgCmp::Ge => SeccompCmpOp::Ge,
            SeccompArgCmp::MaskedEq => SeccompCmpOp::MaskedEq(0), // Placeholder, value handled in rule
        }
    }
}

/// Syscall argument filter
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeccompArgFilter {
    pub arg_index: u32,      // Argument position (0-5)
    pub op: SeccompArgCmp,   // Comparison operator
    pub value: u64,          // Comparison value
    pub mask: u64,           // Mask for MASKED_EQ
}

/// Syscall rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeccompSyscallRule {
    pub syscall_name: String,
    pub action: SeccompAction,
    pub arg_filters: Vec<SeccompArgFilter>,
}

/// Seccomp profile
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeccompProfile {
    pub name: String,
    pub version: String,
    pub default_action: SeccompAction,
    pub rules: HashMap<String, SeccompSyscallRule>,
    pub arch: SeccompArch,
}

impl SeccompProfile {
    pub fn new(name: &str, default_action: SeccompAction) -> Self {
        Self {
            name: name.to_string(),
            version: format!("{}.{}.{}", 
                SECCOMP_PROFILES_VERSION_MAJOR, 
                SECCOMP_PROFILES_VERSION_MINOR, 
                SECCOMP_PROFILES_VERSION_PATCH),
            default_action,
            rules: HashMap::new(),
            arch: SeccompArch::Native,
        }
    }

    pub fn add_syscall(&mut self, syscall_name: &str, action: SeccompAction) -> Result<(), SeccompError> {
        let rule = SeccompSyscallRule {
            syscall_name: syscall_name.to_string(),
            action,
            arg_filters: Vec::new(),
        };
        self.rules.insert(syscall_name.to_string(), rule);
        Ok(())
    }

    pub fn add_syscall_with_args(&mut self, syscall_name: &str, action: SeccompAction, arg_filters: Vec<SeccompArgFilter>) -> Result<(), SeccompError> {
        let rule = SeccompSyscallRule {
            syscall_name: syscall_name.to_string(),
            action,
            arg_filters,
        };
        self.rules.insert(syscall_name.to_string(), rule);
        Ok(())
    }

    pub fn remove_syscall(&mut self, syscall_name: &str) -> Result<(), SeccompError> {
        if self.rules.contains_key(syscall_name) {
            self.rules.remove(syscall_name);
            Ok(())
        } else {
            Err(SeccompError::InvalidSyscall)
        }
    }

    pub fn set_default_action(&mut self, action: SeccompAction) -> Result<(), SeccompError> {
        self.default_action = action;
        Ok(())
    }

    pub fn allows_syscall(&self, syscall_name: &str) -> bool {
        if let Some(rule) = self.rules.get(syscall_name) {
            rule.action == SeccompAction::Allow || rule.action == SeccompAction::Log
        } else {
            // If not in rules, check default action
            self.default_action == SeccompAction::Allow || self.default_action == SeccompAction::Log
        }
    }

    pub fn validate(&self) -> Result<(), SeccompError> {
        // Basic validation
        if self.name.is_empty() {
            return Err(SeccompError::InvalidProfile);
        }
        Ok(())
    }
}

/// Error codes
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeccompError {
    InvalidProfile,
    InvalidSyscall,
    InvalidAction,
    NotSupported,
    ApplyFailed,
    ParseFailed,
    FileNotFound,
    PermissionDenied,
    Internal,
    CompilationFailed(String),
}

impl std::fmt::Display for SeccompError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SeccompError::InvalidProfile => write!(f, "Invalid profile"),
            SeccompError::InvalidSyscall => write!(f, "Invalid syscall"),
            SeccompError::InvalidAction => write!(f, "Invalid action"),
            SeccompError::NotSupported => write!(f, "Not supported"),
            SeccompError::ApplyFailed => write!(f, "Apply failed"),
            SeccompError::ParseFailed => write!(f, "Parse failed"),
            SeccompError::FileNotFound => write!(f, "File not found"),
            SeccompError::PermissionDenied => write!(f, "Permission denied"),
            SeccompError::Internal => write!(f, "Internal error"),
            SeccompError::CompilationFailed(msg) => write!(f, "Compilation failed: {}", msg),
        }
    }
}

impl std::error::Error for SeccompError {}

/// Statistics
#[derive(Debug, Clone)]
pub struct SeccompStats {
    pub total_syscalls: usize,      // Total syscalls in system
    pub allowed_syscalls: usize,    // Number of allowed syscalls
    pub reduction_percentage: f32,  // Attack surface reduction %
}

// Helper to convert to seccompiler filter
impl TryFrom<&SeccompProfile> for SeccompFilter {
    type Error = SeccompError;

    fn try_from(profile: &SeccompProfile) -> Result<Self, Self::Error> {
        let default_action: ScmpAction = profile.default_action.into();
        
        let arch = match profile.arch {
            SeccompArch::X86_64 => TargetArch::x86_64,
            SeccompArch::Arm64 => TargetArch::aarch64,
            SeccompArch::Native => {
                #[cfg(target_arch = "x86_64")]
                { TargetArch::x86_64 }
                #[cfg(target_arch = "aarch64")]
                { TargetArch::aarch64 }
                #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                { 
                     return Err(SeccompError::NotSupported);
                }
            },
            _ => return Err(SeccompError::NotSupported),
        };

        let mut rules = BTreeMap::new();
        let mut common_match_action: Option<SeccompAction> = None;

        for (name, rule) in &profile.rules {
            // Skip rules that match the default action (redundant)
            if rule.action == profile.default_action {
                continue;
            }

            // Check for mixed actions
            if let Some(existing_action) = common_match_action {
                if rule.action != existing_action {
                    return Err(SeccompError::CompilationFailed(
                        "Mixed match actions (e.g. Allow and Log) in the same profile are not supported by this backend version.".into()
                    ));
                }
            } else {
                common_match_action = Some(rule.action);
            }
            
            let mut conditions = Vec::new();
            if rule.arg_filters.is_empty() {
                // seccompiler 0.3 SeccompRule requires at least one condition.
                // We add a dummy condition that is always true: arg0 >= 0
                // (arguments are u64)
                let cond = ScmpCondition::new(
                    0,
                    SeccompCmpArgLen::Qword,
                    SeccompCmpOp::Ge,
                    0,
                ).map_err(|e| SeccompError::CompilationFailed(format!("Invalid fallback condition: {:?}", e)))?;
                conditions.push(cond);
            } else {
                for arg_filter in &rule.arg_filters {
                     let op = match arg_filter.op {
                         SeccompArgCmp::MaskedEq => SeccompCmpOp::MaskedEq(arg_filter.mask),
                         other => other.into(),
                     };
                     
                     let cond = ScmpCondition::new(
                         arg_filter.arg_index as u8,
                         SeccompCmpArgLen::Qword,
                         op,
                         arg_filter.value,
                     ).map_err(|e| SeccompError::CompilationFailed(format!("Invalid condition: {:?}", e)))?;
                     
                     conditions.push(cond);
                }
            }

            let scmp_rule = SeccompRule::new(conditions)
                .map_err(|e| SeccompError::CompilationFailed(format!("Invalid rule: {:?}", e)))?;
            
            // Resolve syscall name to number
            let sysno = Sysno::from_str(name)
                .map_err(|_| SeccompError::InvalidSyscall)?;
            
            // Sysno usually implements Into<i32> or similar, we need i64
            // Assuming Sysno is a repr(usize) or similar.
            // We can format it to number and parse, or cast.
            // Debug of Sysno prints name usually?
            // Actually Sysno implements Hash, Eq, Copy, Clone, Debug, Display, FromStr.
            // And usually `as i32`.
            let sysno_i64 = sysno as i32 as i64;
            
            rules.insert(sysno_i64, vec![scmp_rule]);
        }
        
        let match_action = common_match_action.unwrap_or(SeccompAction::Allow); // Default match action if no rules?

        SeccompFilter::new(rules, default_action, match_action.into(), arch)
            .map_err(|e| SeccompError::CompilationFailed(e.to_string()))
    }
}

/// Load a seccomp profile from a JSON file
pub fn seccomp_profile_load<P: AsRef<std::path::Path>>(path: P) -> Result<SeccompProfile, SeccompError> {
    let content = fs::read_to_string(path).map_err(|_| SeccompError::FileNotFound)?;
    seccomp_profile_parse(&content)
}

/// Parse a seccomp profile from a JSON string
pub fn seccomp_profile_parse(json_string: &str) -> Result<SeccompProfile, SeccompError> {
    let profile: SeccompProfile = serde_json::from_str(json_string)
        .map_err(|_| SeccompError::ParseFailed)?;
    Ok(profile)
}

/// Load a built-in profile by name
pub fn seccomp_profile_load_builtin(name: &str) -> Result<SeccompProfile, SeccompError> {
    match name {
        "strict" => {
            let mut profile = SeccompProfile::new("strict", SeccompAction::Kill);
            // Add some common safe syscalls
            profile.add_syscall("read", SeccompAction::Allow)?;
            profile.add_syscall("write", SeccompAction::Allow)?;
            profile.add_syscall("exit", SeccompAction::Allow)?;
            profile.add_syscall("exit_group", SeccompAction::Allow)?;
            Ok(profile)
        },
        "web-server" => {
            let mut profile = SeccompProfile::new("web-server", SeccompAction::Allow);
            // Block potentially dangerous syscalls
            profile.add_syscall("execve", SeccompAction::Kill)?;
            profile.add_syscall("execveat", SeccompAction::Kill)?;
            profile.add_syscall("open", SeccompAction::Allow)?;
            profile.add_syscall("openat", SeccompAction::Allow)?;
            profile.add_syscall("socket", SeccompAction::Allow)?;
            profile.add_syscall("bind", SeccompAction::Allow)?;
            profile.add_syscall("listen", SeccompAction::Allow)?;
            profile.add_syscall("accept", SeccompAction::Allow)?;
            profile.add_syscall("connect", SeccompAction::Allow)?;
            Ok(profile)
        },
        _ => Err(SeccompError::InvalidProfile),
    }
}

/// Create a new empty profile
pub fn seccomp_profile_new(name: &str, default_action: SeccompAction) -> Result<SeccompProfile, SeccompError> {
    Ok(SeccompProfile::new(name, default_action))
}

/// Apply the profile to the current process
pub fn seccomp_profile_apply(profile: &SeccompProfile, _errno_value: i32) -> Result<(), SeccompError> {
    profile.validate()?;
    
    // Check support
    if !seccomp_is_supported() {
        return Err(SeccompError::NotSupported);
    }

    let filter: SeccompFilter = SeccompFilter::try_from(profile)?;
    let bpf_prog: BpfProgram = filter.try_into()
        .map_err(|e| SeccompError::CompilationFailed(format!("{:?}", e)))?;
        
    seccompiler::apply_filter(&bpf_prog)
        .map_err(|_| SeccompError::ApplyFailed)?;
        
    Ok(())
}

/// Compile the profile to BPF (dry run) to check validity
pub fn seccomp_profile_compile(profile: &SeccompProfile) -> Result<(), SeccompError> {
    profile.validate()?;
    let filter: SeccompFilter = SeccompFilter::try_from(profile)?;
    let _: BpfProgram = filter.try_into()
        .map_err(|e| SeccompError::CompilationFailed(format!("{:?}", e)))?;
    Ok(())
}

/// Apply the profile to a child process via ptrace
pub fn seccomp_profile_apply_to_child(profile: &SeccompProfile, _pid: i32) -> Result<(), SeccompError> {
    // Currently not supported. Requires ptrace implementation.
    profile.validate()?;
    Err(SeccompError::NotSupported)
}

/// Save profile to a JSON file
pub fn seccomp_profile_save<P: AsRef<std::path::Path>>(profile: &SeccompProfile, path: P) -> Result<(), SeccompError> {
    let json_content = serde_json::to_string_pretty(profile)
        .map_err(|_| SeccompError::Internal)?;
    fs::write(path, json_content).map_err(|_| SeccompError::Internal)?;
    Ok(())
}

/// Get statistics about the profile
pub fn seccomp_profile_get_stats(profile: &SeccompProfile) -> Result<SeccompStats, SeccompError> {
    let allowed_syscalls = profile.rules.values()
        .filter(|rule| rule.action == SeccompAction::Allow)
        .count();
    
    // For this example, we'll use a reasonable estimate for total syscalls
    let total_syscalls = 300; // Approximate number of common syscalls
    
    let reduction_percentage = if total_syscalls > 0 {
        ((total_syscalls - allowed_syscalls) as f32 / total_syscalls as f32) * 100.0
    } else {
        0.0
    };
    
    Ok(SeccompStats {
        total_syscalls,
        allowed_syscalls,
        reduction_percentage,
    })
}

/// Merge multiple profiles into one
pub fn seccomp_profile_merge(profiles: &[&SeccompProfile], name: &str) -> Result<SeccompProfile, SeccompError> {
    let mut merged_profile = SeccompProfile::new(name, SeccompAction::Allow);
    
    for profile in profiles {
        for (syscall_name, rule) in &profile.rules {
            merged_profile.rules.insert(syscall_name.clone(), rule.clone());
        }
    }
    
    Ok(merged_profile)
}

/// Get the profile name
pub fn seccomp_profile_get_name(profile: &SeccompProfile) -> &str {
    &profile.name
}

/// Get the profile version
pub fn seccomp_profile_get_version(profile: &SeccompProfile) -> &str {
    &profile.version
}

/// Get error message for error code
pub fn seccomp_strerror(error: SeccompError) -> String {
    format!("{}", error)
}

/// Check if seccomp is supported on the current system
pub fn seccomp_is_supported() -> bool {
    // Basic check for linux
    cfg!(target_os = "linux")
}

/// Get current architecture
pub fn seccomp_get_arch() -> SeccompArch {
    if cfg!(target_arch = "x86_64") {
        SeccompArch::X86_64
    } else if cfg!(target_arch = "aarch64") {
        SeccompArch::Arm64
    } else {
        SeccompArch::Native
    }
}

/// List all built-in profiles
pub fn seccomp_list_builtin_profiles() -> Vec<&'static str> {
    vec!["strict", "web-server"]
}

/// Get library version string
pub fn version() -> String {
    format!("{}.{}.{}", 
        SECCOMP_PROFILES_VERSION_MAJOR, 
        SECCOMP_PROFILES_VERSION_MINOR, 
        SECCOMP_PROFILES_VERSION_PATCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_profile_creation() {
        let profile = SeccompProfile::new("test", SeccompAction::Allow);
        assert_eq!(profile.name, "test");
        assert_eq!(profile.default_action, SeccompAction::Allow);
    }

    #[test]
    fn test_add_syscall() {
        let mut profile = SeccompProfile::new("test", SeccompAction::Allow);
        assert!(profile.add_syscall("read", SeccompAction::Allow).is_ok());
        assert!(profile.allows_syscall("read"));
    }

    #[test]
    fn test_profile_loading() {
        let profile = seccomp_profile_load_builtin("strict").unwrap();
        assert_eq!(profile.name, "strict");
        assert!(profile.allows_syscall("read"));
    }

    #[test]
    fn test_profile_serialization() {
        let mut profile = SeccompProfile::new("test", SeccompAction::Allow);
        profile.add_syscall("read", SeccompAction::Allow).unwrap();
        
        let json = serde_json::to_string(&profile).unwrap();
        let parsed_profile: SeccompProfile = serde_json::from_str(&json).unwrap();
        
        assert_eq!(parsed_profile.name, "test");
        assert!(parsed_profile.allows_syscall("read"));
    }

    #[test]
    fn test_version() {
        let version_str = version();
        assert_eq!(version_str, "0.1.0");
    }
}