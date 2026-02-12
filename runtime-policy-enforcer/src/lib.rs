//! Runtime policy enforcement engine
//! Provides dynamic policy evaluation and enforcement

use std::collections::HashMap;
use std::sync::{Arc, RwLock}; // Changed Mutex to RwLock for better read concurrency
use std::path::Path;
use std::net::IpAddr;
use serde::{Deserialize, Serialize};
use serde_json;
use serde_yaml;
use regex::Regex;
use glob::Pattern;
use ipnetwork::IpNetwork;

/// Version information
pub const POLICY_ENFORCER_VERSION_MAJOR: u32 = 0;
pub const POLICY_ENFORCER_VERSION_MINOR: u32 = 2;
pub const POLICY_ENFORCER_VERSION_PATCH: u32 = 0;

/// Policy actions
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyAction {
    Allow,
    Deny,
    Audit,
    Prompt,
}

/// Policy rule types
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyType {
    File,
    Network,
    Process,
    Ipc,
    Dataflow,
    Capability,
    Custom,
}

bitflags::bitflags! {
    /// File operations
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct FileOperation: u32 {
        const READ = 1 << 0;
        const WRITE = 1 << 1;
        const EXECUTE = 1 << 2;
        const STAT = 1 << 3;
        const DELETE = 1 << 4;
        const CREATE = 1 << 5;
        const CHMOD = 1 << 6;
        const CHOWN = 1 << 7;
    }
}

impl FileOperation {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "read" => Some(Self::READ),
            "write" => Some(Self::WRITE),
            "execute" | "exec" => Some(Self::EXECUTE),
            "stat" => Some(Self::STAT),
            "delete" | "unlink" => Some(Self::DELETE),
            "create" => Some(Self::CREATE),
            "chmod" => Some(Self::CHMOD),
            "chown" => Some(Self::CHOWN),
            _ => None,
        }
    }
}

bitflags::bitflags! {
    /// Network operations
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct NetworkOperation: u32 {
        const BIND = 1 << 0;
        const CONNECT = 1 << 1;
        const ACCEPT = 1 << 2;
        const SEND = 1 << 3;
        const RECEIVE = 1 << 4;
    }
}

impl NetworkOperation {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "bind" => Some(Self::BIND),
            "connect" => Some(Self::CONNECT),
            "accept" => Some(Self::ACCEPT),
            "send" => Some(Self::SEND),
            "receive" | "recv" => Some(Self::RECEIVE),
            _ => None,
        }
    }
}

bitflags::bitflags! {
    /// Process operations
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct ProcessOperation: u32 {
        const EXEC = 1 << 0;
        const FORK = 1 << 1;
        const CLONE = 1 << 2;
        const SIGNAL = 1 << 3;
        const PTRACE = 1 << 4;
    }
}

impl ProcessOperation {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "exec" | "execute" => Some(Self::EXEC),
            "fork" => Some(Self::FORK),
            "clone" => Some(Self::CLONE),
            "signal" | "kill" => Some(Self::SIGNAL),
            "ptrace" => Some(Self::PTRACE),
            _ => None,
        }
    }
}

bitflags::bitflags! {
    /// IPC operations
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct IpcOperation: u32 {
        const CREATE = 1 << 0;
        const OPEN = 1 << 1;
        const SEND = 1 << 2;
        const RECEIVE = 1 << 3;
    }
}

impl IpcOperation {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "create" => Some(Self::CREATE),
            "open" => Some(Self::OPEN),
            "send" => Some(Self::SEND),
            "receive" | "recv" => Some(Self::RECEIVE),
            _ => None,
        }
    }
}

bitflags::bitflags! {
    /// Capability operations
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct CapabilityOperation: u32 {
        const DROP = 1 << 0;
        const RAISE = 1 << 1;
    }
}

impl CapabilityOperation {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "drop" => Some(Self::DROP),
            "raise" => Some(Self::RAISE),
            _ => None,
        }
    }
}

/// Network protocol
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkProtocol {
    Tcp,
    Udp,
    Icmp,
    Any,
}

impl Default for NetworkProtocol {
    fn default() -> Self {
        NetworkProtocol::Any
    }
}

/// Backend type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyBackend {
    Userspace,
    Ebpf,
    Lsm,
}

/// Enforcement mode
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyMode {
    Enforce,
    Audit,
    Disabled,
}

/// Error codes
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    InvalidPolicy(String),
    ParseFailed(String),
    CompileFailed(String),
    ApplyFailed(String),
    NotSupported(String),
    PermissionDenied,
    FileNotFound(String),
    Conflict(String),
    Internal(String),
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::InvalidPolicy(msg) => write!(f, "Invalid policy: {}", msg),
            PolicyError::ParseFailed(msg) => write!(f, "Parse failed: {}", msg),
            PolicyError::CompileFailed(msg) => write!(f, "Compile failed: {}", msg),
            PolicyError::ApplyFailed(msg) => write!(f, "Apply failed: {}", msg),
            PolicyError::NotSupported(msg) => write!(f, "Not supported: {}", msg),
            PolicyError::PermissionDenied => write!(f, "Permission denied"),
            PolicyError::FileNotFound(path) => write!(f, "File not found: {}", path),
            PolicyError::Conflict(msg) => write!(f, "Conflict: {}", msg),
            PolicyError::Internal(msg) => write!(f, "Internal error: {}", msg),
        }
    }
}

impl std::error::Error for PolicyError {}

/// Policy statistics
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyStats {
    pub checks_performed: u64,
    pub checks_allowed: u64,
    pub checks_denied: u64,
    pub checks_audited: u64,
    pub policy_updates: u64,
    pub violations: u64,
}

/// Violation information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyViolationInfo {
    pub policy_type: PolicyType,
    pub action: PolicyAction,
    pub resource: String,
    pub operation: String,
    pub pid: i32,
    pub uid: u32,
    pub timestamp: u64,
    pub message: String,
}

/// Audit callback type
pub type PolicyAuditCallback = Box<dyn Fn(&PolicyViolationInfo) + Send + Sync>;

/// Policy rule definition
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule {
    pub name: String,
    
    #[serde(rename = "type")]
    pub policy_type: PolicyType,
    
    pub action: PolicyAction,
    
    #[serde(default = "default_true")]
    pub enabled: bool,

    // Specific fields for different policy types
    // Using Options to allow flexible definitions
    
    // File Resources
    pub resources: Option<Vec<String>>,
    
    // Generic Operations (strings map to bitflags)
    pub operations: Option<Vec<String>>,
    
    // Network
    pub protocol: Option<NetworkProtocol>,
    pub ports: Option<Vec<serde_json::Value>>, // Can be int or string range "8000-9000"
    pub direction: Option<String>,             // bind, connect, accept
    pub addresses: Option<Vec<String>>,        // CIDR or glob
    
    // Process
    pub targets: Option<Vec<HashMap<String, serde_json::Value>>>, // executable: path, etc.

    // IPC
    pub mechanisms: Option<Vec<String>>,

    // Generic Conditions
    pub conditions: Option<Vec<HashMap<String, serde_json::Value>>>,
    
    // Fallback/Legacy
    pub condition: Option<String>,
}

fn default_true() -> bool { true }

/// Compiled Policy Rule (optimized for matching)
#[derive(Debug, Clone)]
struct CompiledRule {
    original: PolicyRule,
    file_patterns: Option<Vec<Pattern>>,
    regex_patterns: Option<Vec<Regex>>,
    // Add other compiled structures as needed
}

/// Policy structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub default_action: Option<PolicyAction>,
    pub rules: Vec<PolicyRule>,
    #[serde(default = "current_time")]
    pub created_at: u64,
}

fn current_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl Policy {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            description: String::new(),
            version: "0.1.0".to_string(),
            default_action: None,
            rules: Vec::new(),
            created_at: current_time(),
        }
    }

    pub fn add_rule(&mut self, rule: PolicyRule) {
        self.rules.push(rule);
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.name.is_empty() {
            return Err(PolicyError::InvalidPolicy("Policy name is required".to_string()));
        }
        for rule in &self.rules {
            if rule.name.is_empty() {
                return Err(PolicyError::InvalidPolicy("Rule name is required".to_string()));
            }
        }
        Ok(())
    }
}

/// Policy enforcer structure
pub struct PolicyEnforcer {
    // Using RwLock for better read performance since policies are read much more than written
    pub current_policy: Arc<RwLock<Option<Policy>>>,
    compiled_rules: Arc<RwLock<Vec<CompiledRule>>>,
    pub mode: Arc<RwLock<PolicyMode>>,
    backend: Arc<RwLock<PolicyBackend>>,
    pub stats: Arc<RwLock<PolicyStats>>,
    pub violations: Arc<RwLock<Vec<PolicyViolationInfo>>>,
    pub audit_callback: Arc<RwLock<Option<PolicyAuditCallback>>>,
}

impl PolicyEnforcer {
    pub fn new() -> Self {
        Self {
            current_policy: Arc::new(RwLock::new(None)),
            compiled_rules: Arc::new(RwLock::new(Vec::new())),
            mode: Arc::new(RwLock::new(PolicyMode::Enforce)),
            backend: Arc::new(RwLock::new(PolicyBackend::Userspace)),
            stats: Arc::new(RwLock::new(PolicyStats::default())),
            violations: Arc::new(RwLock::new(Vec::new())),
            audit_callback: Arc::new(RwLock::new(None)),
        }
    }

    pub fn apply_policy(&self, policy: Policy) -> Result<(), PolicyError> {
        policy.validate()?;
        
        let mut compiled = Vec::new();
        for rule in &policy.rules {
            // Compile file patterns
            let mut file_patterns = None;
            if let Some(resources) = &rule.resources {
                let mut patterns = Vec::new();
                for res in resources {
                    // Check if it looks like a regex
                    if !res.starts_with("regex:") {
                        if let Ok(p) = Pattern::new(res) {
                            patterns.push(p);
                        }
                    }
                }
                if !patterns.is_empty() {
                    file_patterns = Some(patterns);
                }
            }

            // Compile regex patterns
            let mut regex_patterns = None;
            if let Some(resources) = &rule.resources {
                let mut patterns = Vec::new();
                for res in resources {
                    if let Some(re_str) = res.strip_prefix("regex:") {
                         if let Ok(re) = Regex::new(re_str) {
                             patterns.push(re);
                         }
                    }
                }
                if !patterns.is_empty() {
                    regex_patterns = Some(patterns);
                }
            }
            
            compiled.push(CompiledRule {
                original: rule.clone(),
                file_patterns,
                regex_patterns,
            });
        }

        {
            let mut current = self.current_policy.write().map_err(|e| PolicyError::Internal(e.to_string()))?;
            *current = Some(policy);
        }
        {
            let mut cr = self.compiled_rules.write().map_err(|e| PolicyError::Internal(e.to_string()))?;
            *cr = compiled;
        }
        
        {
            let mut stats = self.stats.write().map_err(|e| PolicyError::Internal(e.to_string()))?;
            stats.policy_updates += 1;
        }
        
        Ok(())
    }

    pub fn set_mode(&self, mode: PolicyMode) -> Result<(), PolicyError> {
        let mut current_mode = self.mode.write().map_err(|e| PolicyError::Internal(e.to_string()))?;
        *current_mode = mode;
        Ok(())
    }

    pub fn get_mode(&self) -> PolicyMode {
        match self.mode.read() {
            Ok(mode) => *mode,
            Err(_) => PolicyMode::Disabled,
        }
    }

    pub fn set_backend(&self, backend: PolicyBackend) -> Result<(), PolicyError> {
        match backend {
            PolicyBackend::Userspace => Ok(()),
            PolicyBackend::Ebpf => {
                if !Self::ebpf_supported() {
                    return Err(PolicyError::NotSupported("eBPF not available".to_string()));
                }
                *self.backend.write().map_err(|e| PolicyError::Internal(e.to_string()))? = backend;
                Ok(())
            },
            PolicyBackend::Lsm => {
                if !Self::lsm_supported() {
                    return Err(PolicyError::NotSupported("LSM not available".to_string()));
                }
                *self.backend.write().map_err(|e| PolicyError::Internal(e.to_string()))? = backend;
                Ok(())
            },
        }
    }

    fn check_common(&self, policy_type: PolicyType, resource: &str, operation: &str, 
                    check_fn: impl Fn(&CompiledRule) -> bool) -> bool {
        let mode = self.get_mode();
        if mode == PolicyMode::Disabled {
            return true;
        }
        
        // Stats update wrapper
        let update_stats = |allowed: bool, audited: bool| {
             if let Ok(mut stats) = self.stats.write() {
                 stats.checks_performed += 1;
                 if audited { stats.checks_audited += 1; }
                 else if allowed { stats.checks_allowed += 1; }
                 else { stats.checks_denied += 1; }
             }
        };

        let rules_guard = match self.compiled_rules.read() {
            Ok(g) => g,
            Err(_) => return true, // Fail safe? Or fail secure? Currently fail open on lock error.
        };

        for rule in rules_guard.iter() {
            if rule.original.policy_type == policy_type && rule.original.enabled {
                if check_fn(rule) {
                    // Match found
                    match rule.original.action {
                        PolicyAction::Allow => {
                            update_stats(true, false);
                            return true;
                        },
                        PolicyAction::Deny => {
                            update_stats(false, false);
                            self.log_violation(policy_type, PolicyAction::Deny, resource, operation, "Policy denied operation");
                            return false;
                        },
                        PolicyAction::Audit => {
                            update_stats(true, true);
                            self.log_violation(policy_type, PolicyAction::Audit, resource, operation, "Audit match");
                            return true; 
                        },
                        PolicyAction::Prompt => {
                            update_stats(true, false);
                            return true; // Assume allow for prompt in non-interactive
                        }
                    }
                }
            }
        }

        // Default behavior if no rule matches
        let default_action = if let Ok(policy_guard) = self.current_policy.read() {
            if let Some(p) = policy_guard.as_ref() {
                p.default_action.unwrap_or(PolicyAction::Deny)
            } else {
                PolicyAction::Deny
            }
        } else {
             PolicyAction::Deny
        };
        
        // Override default action based on mode
        match mode {
            PolicyMode::Audit => {
                update_stats(true, true);
                true
            },
            PolicyMode::Enforce => {
                match default_action {
                    PolicyAction::Allow => {
                        update_stats(true, false);
                        true
                    }
                    _ => {
                        update_stats(false, false);
                        self.log_violation(policy_type, PolicyAction::Deny, resource, operation, "Default deny");
                        false
                    }
                }
            },
            PolicyMode::Disabled => true,
        }
    }

    pub fn check_file(&self, path: &str, operation: FileOperation) -> bool {
        let op_name = format!("{:?}", operation); // simple debug format for now
        self.check_common(PolicyType::File, path, &op_name, |rule| {
            // Check operation
            if let Some(ops) = &rule.original.operations {
                let mut op_match = false;
                for op_str in ops {
                    if let Some(op_flag) = FileOperation::from_str(op_str) {
                        if operation.contains(op_flag) {
                            op_match = true;
                            break;
                        }
                    }
                    // Handle "any" or "*"
                    if op_str == "*" || op_str == "any" {
                        op_match = true;
                        break;
                    }
                }
                if !op_match { return false; }
            }

            // Check resource (Glob)
            if let Some(patterns) = &rule.file_patterns {
                let mut match_found = false;
                for pattern in patterns {
                    if pattern.matches(path) {
                        match_found = true;
                        break;
                    }
                }
                if !match_found {
                     // Check Regex if glob didn't match
                     if let Some(regexes) = &rule.regex_patterns {
                         for re in regexes {
                             if re.is_match(path) {
                                 match_found = true;
                                 break;
                             }
                         }
                     }
                     if !match_found { return false; }
                }
            } else if let Some(regexes) = &rule.regex_patterns {
                // Only regex defined
                let mut match_found = false;
                for re in regexes {
                     if re.is_match(path) {
                         match_found = true;
                         break;
                     }
                }
                if !match_found { return false; }
            } else if rule.original.resources.is_some() {
                 // Resources defined but no valid patterns compiled?
                 return false;
            }

            true
        })
    }

    pub fn check_network(&self, protocol: NetworkProtocol, address: Option<&str>, port: u16, operation: NetworkOperation) -> bool {
        let addr_str = address.unwrap_or("0.0.0.0");
        let op_name = format!("{:?}", operation);
        let resource = format!("{}:{}:{}", protocol_to_string(protocol), addr_str, port);

        self.check_common(PolicyType::Network, &resource, &op_name, |rule| {
            // Check protocol
            if let Some(proto) = rule.original.protocol {
                if proto != NetworkProtocol::Any && proto != protocol {
                    return false;
                }
            }

            // Check operation/direction
            if let Some(dir) = &rule.original.direction {
                if let Some(req_op) = NetworkOperation::from_str(dir) {
                     if !operation.contains(req_op) {
                         return false;
                     }
                }
            }

            // Check ports
            if let Some(ports) = &rule.original.ports {
                let mut port_match = false;
                for p_val in ports {
                    if let Some(p) = p_val.as_u64() {
                        if p == port as u64 {
                            port_match = true;
                            break;
                        }
                    } else if let Some(s) = p_val.as_str() {
                        // Handle range "8000-9000"
                        if let Some((start, end)) = s.split_once('-') {
                            if let (Ok(s), Ok(e)) = (start.parse::<u16>(), end.parse::<u16>()) {
                                if port >= s && port <= e {
                                    port_match = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                if !port_match { return false; }
            }

            // Check address (simple string match, glob, or CIDR)
            if let Some(addrs) = &rule.original.addresses {
                 let mut addr_match = false;
                 for addr_pat in addrs {
                     if addr_pat == "*" || addr_pat == "any" {
                         addr_match = true;
                         break;
                     }
                     
                     // Try CIDR match first
                     if let Ok(net) = addr_pat.parse::<IpNetwork>() {
                         if let Ok(ip) = addr_str.parse::<IpAddr>() {
                             if net.contains(ip) {
                                 addr_match = true;
                                 break;
                             }
                         }
                     }

                     // Fallback to simple string check
                     if addr_pat == addr_str {
                         addr_match = true;
                         break;
                     }
                 }
                 if !addr_match { return false; }
            }

            true
        })
    }

    pub fn check_process(&self, operation: ProcessOperation, target: &str) -> bool {
        let op_name = format!("{:?}", operation);
        self.check_common(PolicyType::Process, target, &op_name, |rule| {
            // Check targets
            if let Some(targets) = &rule.original.targets {
                let mut target_match = false;
                for t in targets {
                     if let Some(exe) = t.get("executable").and_then(|v| v.as_str()) {
                         // Simple equality or glob match
                         if exe == target || exe == "*" {
                             target_match = true;
                             break;
                         }
                         if let Ok(pat) = Pattern::new(exe) {
                             if pat.matches(target) {
                                 target_match = true;
                                 break;
                             }
                         }
                     }
                }
                if !target_match { return false; }
            }
            
            // Check operations
             if let Some(ops) = &rule.original.operations {
                let mut op_match = false;
                for op_str in ops {
                    if let Some(op_flag) = ProcessOperation::from_str(op_str) {
                        if operation.contains(op_flag) {
                            op_match = true;
                            break;
                        }
                    }
                     if op_str == "*" || op_str == "any" {
                        op_match = true;
                        break;
                    }
                }
                if !op_match { return false; }
            }
            
            true
        })
    }
    
    // ... Implementations for IPC and Capability would follow similar patterns ...

    fn log_violation(&self, policy_type: PolicyType, action: PolicyAction, resource: &str, operation: &str, message: &str) {
        let pid = std::process::id() as i32;
        let uid = unsafe { libc::getuid() };

        let violation = PolicyViolationInfo {
            policy_type,
            action,
            resource: resource.to_string(),
            operation: operation.to_string(),
            pid,
            uid,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            message: message.to_string(),
        };
        
        // Add to violations list
        if let Ok(mut violations) = self.violations.write() {
            violations.push(violation.clone());
        }
        
        if let Ok(mut stats) = self.stats.write() {
            stats.violations += 1;
        }
        
        // Call audit callback if available
        if let Ok(callback) = self.audit_callback.read() {
            if let Some(ref cb) = *callback {
                cb(&violation);
            }
        }
    }

    pub fn set_audit_handler<F>(&self, callback: F) 
    where 
        F: Fn(&PolicyViolationInfo) + Send + Sync + 'static 
    {
        let mut handler = match self.audit_callback.write() {
            Ok(h) => h,
            Err(poisoned) => poisoned.into_inner(),
        };
        *handler = Some(Box::new(callback));
    }

    pub fn get_violations(&self) -> Vec<PolicyViolationInfo> {
        match self.violations.read() {
            Ok(violations) => violations.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    pub fn get_stats(&self) -> PolicyStats {
        match self.stats.read() {
            Ok(stats) => stats.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
    
    pub fn clear_violations(&self) -> Result<(), PolicyError> {
        let mut violations = self.violations.write().map_err(|e| PolicyError::Internal(e.to_string()))?;
        violations.clear();
        Ok(())
    }

    pub fn ebpf_supported() -> bool {
        false
    }

    pub fn lsm_supported() -> bool {
        false
    }
}

/// Helper function to convert protocol to string
fn protocol_to_string(protocol: NetworkProtocol) -> String {
    match protocol {
        NetworkProtocol::Tcp => "tcp".to_string(),
        NetworkProtocol::Udp => "udp".to_string(),
        NetworkProtocol::Icmp => "icmp".to_string(),
        NetworkProtocol::Any => "any".to_string(),
    }
}

/// Load a policy from a file
pub fn policy_load_file<P: AsRef<Path>>(path: P) -> Result<Policy, PolicyError> {
    let path_ref = path.as_ref();
    let content = std::fs::read_to_string(path_ref).map_err(|e| PolicyError::FileNotFound(e.to_string()))?;
    
    // Detect format by extension
    if let Some(ext) = path_ref.extension() {
        if ext == "yaml" || ext == "yml" {
            return serde_yaml::from_str(&content).map_err(|e| PolicyError::ParseFailed(e.to_string()));
        }
    }
    
    // Default to JSON
    serde_json::from_str(&content).map_err(|e| PolicyError::ParseFailed(e.to_string()))
}

/// Parse a policy from a string (JSON)
pub fn policy_parse(json: &str) -> Result<Policy, PolicyError> {
    serde_json::from_str(json).map_err(|e| PolicyError::ParseFailed(e.to_string()))
}

/// Parse a policy from a string (YAML)
pub fn policy_parse_yaml(yaml: &str) -> Result<Policy, PolicyError> {
    serde_yaml::from_str(yaml).map_err(|e| PolicyError::ParseFailed(e.to_string()))
}

// ... existing code ...

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_policy_yaml_parsing() {
        let yaml = r#"
        name: test-policy
        rules:
          - name: allow-logs
            type: file
            action: allow
            resources:
              - "/var/log/*.log"
            operations: [read, write]
        "#;
        let policy = policy_parse_yaml(yaml).expect("Failed to parse YAML");
        assert_eq!(policy.name, "test-policy");
        assert_eq!(policy.rules.len(), 1);
        assert_eq!(policy.rules[0].resources.as_ref().unwrap()[0], "/var/log/*.log");
    }

    #[test]
    fn test_file_glob_matching() {
        let enforcer = PolicyEnforcer::new();
        let rule = PolicyRule {
            name: "test".to_string(),
            policy_type: PolicyType::File,
            action: PolicyAction::Allow,
            enabled: true,
            resources: Some(vec!["/tmp/*.txt".to_string()]),
            operations: Some(vec!["read".to_string()]),
            protocol: None, ports: None, direction: None, addresses: None, targets: None, mechanisms: None, conditions: None, condition: None
        };
        let mut policy = Policy::new("test");
        policy.add_rule(rule);
        
        enforcer.apply_policy(policy).unwrap();
        
        // Should allow
        assert!(enforcer.check_file("/tmp/test.txt", FileOperation::READ));
        // Should deny (wrong extension)
        assert!(!enforcer.check_file("/tmp/test.log", FileOperation::READ));
         // Should deny (wrong op)
        assert!(!enforcer.check_file("/tmp/test.txt", FileOperation::WRITE));
    }
    
    #[test]
    fn test_network_matching() {
        let enforcer = PolicyEnforcer::new();
        let rule = PolicyRule {
            name: "web".to_string(),
            policy_type: PolicyType::Network,
            action: PolicyAction::Allow,
            enabled: true,
            resources: None, operations: None,
            protocol: Some(NetworkProtocol::Tcp),
            ports: Some(vec![serde_json::json!(80), serde_json::json!("8000-8010")]),
            direction: Some("connect".to_string()),
            addresses: None, targets: None, mechanisms: None, conditions: None, condition: None
        };
        let mut policy = Policy::new("net");
        policy.add_rule(rule);
        enforcer.apply_policy(policy).unwrap();
        
        assert!(enforcer.check_network(NetworkProtocol::Tcp, None, 80, NetworkOperation::CONNECT));
        assert!(enforcer.check_network(NetworkProtocol::Tcp, None, 8005, NetworkOperation::CONNECT));
        assert!(!enforcer.check_network(NetworkProtocol::Tcp, None, 9000, NetworkOperation::CONNECT));
        assert!(!enforcer.check_network(NetworkProtocol::Udp, None, 80, NetworkOperation::CONNECT));
    }
}

// -----------------------------------------------------------------------------
// C API (FFI)
// -----------------------------------------------------------------------------

use std::ffi::CStr;
use std::os::raw::{c_char, c_int};

/// Create a new policy enforcer instance.
/// Returns a pointer to the enforcer, or NULL on failure.
#[no_mangle]
pub extern "C" fn policy_enforcer_new() -> *mut PolicyEnforcer {
    Box::into_raw(Box::new(PolicyEnforcer::new()))
}

/// Free a policy enforcer instance.
#[no_mangle]
pub unsafe extern "C" fn policy_enforcer_free(enforcer: *mut PolicyEnforcer) {
    if !enforcer.is_null() {
        let _ = Box::from_raw(enforcer);
    }
}

/// Load a policy from a file.
/// Returns a pointer to the policy, or NULL on failure.
#[no_mangle]
pub unsafe extern "C" fn policy_load(path: *const c_char) -> *mut Policy {
    if path.is_null() {
        return std::ptr::null_mut();
    }
    let c_str = CStr::from_ptr(path);
    let path_str = match c_str.to_str() {
        Ok(s) => s,
        Err(_) => return std::ptr::null_mut(),
    };

    match policy_load_file(path_str) {
        Ok(policy) => Box::into_raw(Box::new(policy)),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Free a policy instance.
#[no_mangle]
pub unsafe extern "C" fn policy_free(policy: *mut Policy) {
    if !policy.is_null() {
        let _ = Box::from_raw(policy);
    }
}

/// Apply a policy to the enforcer.
/// Returns 0 on success, -1 on failure.
#[no_mangle]
pub unsafe extern "C" fn policy_enforcer_apply(enforcer: *mut PolicyEnforcer, policy: *const Policy) -> c_int {
    if enforcer.is_null() || policy.is_null() {
        return -1;
    }
    let enforcer = &*enforcer;
    let policy = &*policy;
    
    // We need to clone the policy because apply_policy takes ownership or we'd need to change the API.
    // In Rust API, apply_policy takes Policy by value.
    // For C API, we clone it to keep the original pointer valid if the user wants to reuse it,
    // OR we could say this consumes the policy. 
    // Let's clone for safety and ease of use in C.
    match enforcer.apply_policy(policy.clone()) {
        Ok(_) => 0,
        Err(_) => -1,
    }
}

/// Check if a file operation is allowed.
/// Returns 1 (true) if allowed, 0 (false) if denied/error.
#[no_mangle]
pub unsafe extern "C" fn policy_check_file(enforcer: *mut PolicyEnforcer, path: *const c_char, operation: *const c_char) -> c_int {
    if enforcer.is_null() || path.is_null() || operation.is_null() {
        return 0;
    }
    let enforcer = &*enforcer;
    
    let path_str = match CStr::from_ptr(path).to_str() {
        Ok(s) => s,
        Err(_) => return 0,
    };
    
    let op_str = match CStr::from_ptr(operation).to_str() {
        Ok(s) => s,
        Err(_) => return 0,
    };
    
    let op = match FileOperation::from_str(op_str) {
        Some(o) => o,
        None => return 0, // Invalid operation
    };

    if enforcer.check_file(path_str, op) {
        1
    } else {
        0
    }
}

/// Check if a network operation is allowed.
/// Returns 1 (true) if allowed, 0 (false) if denied/error.
#[no_mangle]
pub unsafe extern "C" fn policy_check_network(
    enforcer: *mut PolicyEnforcer, 
    protocol: *const c_char, 
    address: *const c_char, 
    port: u16, 
    direction: *const c_char
) -> c_int {
    if enforcer.is_null() || protocol.is_null() || direction.is_null() {
        return 0;
    }
    let enforcer = &*enforcer;
    
    let proto_str = match CStr::from_ptr(protocol).to_str() {
        Ok(s) => s,
        Err(_) => return 0,
    };
    
    let proto = match proto_str.to_lowercase().as_str() {
        "tcp" => NetworkProtocol::Tcp,
        "udp" => NetworkProtocol::Udp,
        "icmp" => NetworkProtocol::Icmp,
        _ => NetworkProtocol::Any,
    };
    
    let addr_str = if !address.is_null() {
        match CStr::from_ptr(address).to_str() {
            Ok(s) => Some(s),
            Err(_) => None,
        }
    } else {
        None
    };
    
    let dir_str = match CStr::from_ptr(direction).to_str() {
        Ok(s) => s,
        Err(_) => return 0,
    };
    
    let op = match NetworkOperation::from_str(dir_str) {
        Some(o) => o,
        None => return 0,
    };

    if enforcer.check_network(proto, addr_str, port, op) {
        1
    } else {
        0
    }
}

/// Retrieve policy statistics.
/// Writes stats to the provided pointer.
/// Returns 0 on success, -1 on failure.
#[repr(C)]
pub struct CPolicyStats {
    pub checks_performed: u64,
    pub checks_allowed: u64,
    pub checks_denied: u64,
    pub checks_audited: u64,
    pub policy_updates: u64,
    pub violations: u64,
}

#[no_mangle]
pub unsafe extern "C" fn policy_get_stats(enforcer: *mut PolicyEnforcer, stats: *mut CPolicyStats) -> c_int {
    if enforcer.is_null() || stats.is_null() {
        return -1;
    }
    let enforcer = &*enforcer;
    let internal_stats = enforcer.get_stats();
    
    (*stats).checks_performed = internal_stats.checks_performed;
    (*stats).checks_allowed = internal_stats.checks_allowed;
    (*stats).checks_denied = internal_stats.checks_denied;
    (*stats).checks_audited = internal_stats.checks_audited;
    (*stats).policy_updates = internal_stats.policy_updates;
    (*stats).violations = internal_stats.violations;
    
    0
}

#[repr(C)]
pub struct CPolicyViolationInfo {
    pub policy_type: c_int,
    pub action: c_int,
    pub resource: *const c_char,
    pub operation: *const c_char,
    pub pid: i32,
    pub uid: u32,
    pub timestamp: u64,
    pub message: *const c_char,
}

pub type CAuditCallback = unsafe extern "C" fn(*const CPolicyViolationInfo);

struct CallbackWrapper {
    cb: CAuditCallback,
}

// We need to implement Send/Sync for the wrapper to be used in the Enforcer
unsafe impl Send for CallbackWrapper {}
unsafe impl Sync for CallbackWrapper {}

#[no_mangle]
pub unsafe extern "C" fn policy_set_audit_handler(enforcer: *mut PolicyEnforcer, callback: CAuditCallback) -> c_int {
    if enforcer.is_null() {
        return -1;
    }
    let enforcer = &*enforcer;
    
    let wrapper = CallbackWrapper { cb: callback };
    
    enforcer.set_audit_handler(move |info| {
        // Convert Rust strings to C strings temporarily
        let resource_c = std::ffi::CString::new(info.resource.as_str()).unwrap_or_default();
        let operation_c = std::ffi::CString::new(info.operation.as_str()).unwrap_or_default();
        let message_c = std::ffi::CString::new(info.message.as_str()).unwrap_or_default();
        
        let c_info = CPolicyViolationInfo {
            policy_type: info.policy_type as i32, // Assuming enum matches or we map it
            action: info.action as i32,
            resource: resource_c.as_ptr(),
            operation: operation_c.as_ptr(),
            pid: info.pid,
            uid: info.uid,
            timestamp: info.timestamp,
            message: message_c.as_ptr(),
        };
        
        (wrapper.cb)(&c_info);
    });
    
    0
}

