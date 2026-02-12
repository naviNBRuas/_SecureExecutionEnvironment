//! Security-focused audit logging with integrity verification
//! Provides tamper-evident logging with hash chaining and querying capabilities

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Digest};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Event types for audit logging
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum AuditEventType {
    UserLogin = 0,
    UserLogout = 1,
    FileAccess = 2,
    NetworkConnection = 3,
    PolicyViolation = 4,
    KeyUsage = 5,
    ProcessStart = 6,
    ProcessEnd = 7,
    ConfigurationChange = 8,
    Custom = 9,
}

impl From<u8> for AuditEventType {
    fn from(value: u8) -> Self {
        match value {
            0 => AuditEventType::UserLogin,
            1 => AuditEventType::UserLogout,
            2 => AuditEventType::FileAccess,
            3 => AuditEventType::NetworkConnection,
            4 => AuditEventType::PolicyViolation,
            5 => AuditEventType::KeyUsage,
            6 => AuditEventType::ProcessStart,
            7 => AuditEventType::ProcessEnd,
            8 => AuditEventType::ConfigurationChange,
            9 => AuditEventType::Custom,
            _ => AuditEventType::Custom, // Default to custom for unknown values
        }
    }
}

/// Log format options
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditFormat {
    Json,
    Protobuf,
    Cef,
    Syslog,
}

/// Audit configuration
#[derive(Debug, Clone)]
pub struct AuditConfig {
    pub output_path: Option<String>,
    pub format: AuditFormat,
    pub enable_hash_chain: bool,
    pub max_file_size: usize,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            output_path: None,
            format: AuditFormat::Json,
            enable_hash_chain: true,
            max_file_size: 10 * 1024 * 1024, // 10 MB
        }
    }
}

/// Audit event structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    #[serde(rename = "ts")]
    pub timestamp_ns: u64,
    #[serde(rename = "type")]
    pub event_type: AuditEventType,
    #[serde(rename = "user")]
    pub user: String,
    #[serde(rename = "process")]
    pub process: String,
    #[serde(rename = "pid")]
    pub pid: i32,
    #[serde(rename = "msg")]
    pub message: String,
    #[serde(rename = "details", default)]
    pub details_json: Option<serde_json::Value>,
    #[serde(rename = "hash", default)]
    pub hash: String,
}

impl AuditEvent {
    /// Create a new audit event with the current timestamp
    pub fn new(event_type: AuditEventType, message: impl Into<String>) -> Self {
        let timestamp_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;

        let user = std::env::var("USER").unwrap_or_else(|_| "unknown".to_string());
        let process = "audit_process".to_string(); // Could be improved to get actual process name

        Self {
            timestamp_ns,
            event_type,
            user,
            process,
            pid: std::process::id() as i32,
            message: message.into(),
            details_json: None,
            hash: String::new(),
        }
    }

    /// Set details for the event
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details_json = Some(details);
        self
    }

    /// Compute the hash for this event based on previous hash and event content
    pub fn compute_hash(&self, prev_hash: &[u8]) -> Vec<u8> {
        let mut hasher = Sha256::new();
        
        // Hash previous hash
        hasher.update(prev_hash);
        
        // Hash event fields
        hasher.update(&(self.event_type as u8).to_le_bytes());
        hasher.update(&self.timestamp_ns.to_le_bytes());
        hasher.update(self.user.as_bytes());
        hasher.update(self.process.as_bytes());
        hasher.update(&self.pid.to_le_bytes());
        hasher.update(self.message.as_bytes());
        
        if let Some(ref details) = self.details_json {
            hasher.update(serde_json::to_string(details).unwrap_or_default().as_bytes());
        }
        
        hasher.finalize().to_vec()
    }
}

use thiserror::Error;

/// Audit error types
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("Success")]
    Ok,
    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("Write failed: {0}")]
    WriteFailed(String),
    #[error("Verification failed: {0}")]
    VerificationFailed(String),
    #[error("Query failed: {0}")]
    QueryFailed(String),
    #[error("Internal error: {0}")]
    Internal(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

impl AuditError {
    /// Get error message string
    pub fn as_str(&self) -> String {
        self.to_string()
    }
}

/// Query structure for filtering audit logs
pub struct AuditQuery {
    context: Arc<AuditContextInner>,
    start_time: Option<DateTime<Utc>>,
    end_time: Option<DateTime<Utc>>,
    field_filter: Option<String>,
    value_filter: Option<String>,
}

impl AuditQuery {
    /// Set a time range filter
    pub fn timerange(
        mut self,
        start: Option<DateTime<Utc>>,
        end: Option<DateTime<Utc>>,
    ) -> Result<Self, AuditError> {
        self.start_time = start;
        self.end_time = end;
        Ok(self)
    }

    /// Set a field/value filter
    pub fn filter(mut self, field: impl Into<String>, value: impl Into<String>) -> Result<Self, AuditError> {
        self.field_filter = Some(field.into());
        self.value_filter = Some(value.into());
        Ok(self)
    }

    /// Execute the query and return results
    pub fn execute(&self) -> Result<AuditResult, AuditError> {
        let output_path = self.context.config.lock().output_path.clone()
            .ok_or_else(|| AuditError::InvalidConfig("No output path configured".to_string()))?;

        let file = File::open(&output_path).map_err(|e| AuditError::QueryFailed(e.to_string()))?;
        let reader = BufReader::new(file);

        let mut entries = Vec::new();
        
        for line in reader.lines() {
            let line = line.map_err(|e| AuditError::QueryFailed(e.to_string()))?;
            
            // Parse the JSON line
            let event: serde_json::Value = serde_json::from_str(&line)
                .unwrap_or(serde_json::Value::Null);
                
            if event.is_null() {
                continue;
            }

            // Apply time filter
            if let Some(start) = self.start_time {
                if let Some(ts_val) = event.get("ts").and_then(|v| v.as_u64()) {
                    let event_time = DateTime::<Utc>::from_timestamp((ts_val / 1_000_000_000) as i64, (ts_val % 1_000_000_000) as u32)
                        .unwrap_or(Utc::now());
                    if event_time < start {
                        continue;
                    }
                }
            }
            
            if let Some(end) = self.end_time {
                if let Some(ts_val) = event.get("ts").and_then(|v| v.as_u64()) {
                    let event_time = DateTime::<Utc>::from_timestamp((ts_val / 1_000_000_000) as i64, (ts_val % 1_000_000_000) as u32)
                        .unwrap_or(Utc::now());
                    if event_time > end {
                        continue;
                    }
                }
            }

            // Apply field/value filter
            if let (Some(field), Some(value)) = (&self.field_filter, &self.value_filter) {
                if field == "event_type" {
                    // Handle special case for event type
                    if let Some(type_str) = event.get("type").and_then(|v| v.as_str()) {
                         if type_str != value {
                             continue;
                         }
                    } else {
                        // type field missing or not a string
                        continue;
                    }
                } else {
                    // Generic field filtering
                    if let Some(field_val) = event.get(field).and_then(|v| v.as_str()) {
                        if field_val != value.as_str() {
                            continue;
                        }
                    } else if let Some(field_val) = event.get(field).and_then(|v| v.as_number()) {
                        if field_val.to_string() != *value {
                            continue;
                        }
                    }
                }
            }

            entries.push(line);
        }

        Ok(AuditResult { entries })
    }
}

/// Result structure for queries
pub struct AuditResult {
    entries: Vec<String>,
}

impl AuditResult {
    /// Get the count of results
    pub fn count(&self) -> usize {
        self.entries.len()
    }

    /// Get a specific entry by index
    pub fn get_entry(&self, index: usize) -> Option<&str> {
        self.entries.get(index).map(|s| s.as_str())
    }
}

/// Internal structure to hold the audit context state
struct AuditContextInner {
    config: Mutex<AuditConfig>,
    log_file: Mutex<Option<File>>,
    last_hash: Mutex<[u8; 32]>,
    initialized: Mutex<bool>,
}

/// Main audit context structure
pub struct AuditContext {
    inner: Arc<AuditContextInner>,
}

impl AuditContext {
    /// Create a new audit context
    pub fn new() -> Result<Self, AuditError> {
        let last_hash = [0u8; 32];

        Ok(Self {
            inner: Arc::new(AuditContextInner {
                config: Mutex::new(AuditConfig::default()),
                log_file: Mutex::new(None),
                last_hash: Mutex::new(last_hash),
                initialized: Mutex::new(false),
            }),
        })
    }

    /// Check if context is initialized
    fn is_initialized(&self) -> bool {
        *self.inner.initialized.lock()
    }

    /// Set configuration for the audit context
    pub fn set_config(&mut self, config: AuditConfig) -> Result<(), AuditError> {
        let mut config_guard = self.inner.config.lock();
        *config_guard = config.clone();

        // Close existing file if any
        *self.inner.log_file.lock() = None;

        // Open new file if output path is specified
        if let Some(ref path) = config.output_path {
            let path_obj = Path::new(path);
            
            // Recover last hash if file exists and chaining is enabled
            if config.enable_hash_chain && path_obj.exists() {
                if let Ok(file) = File::open(path) {
                    let reader = BufReader::new(file);
                    let mut last_valid_hash = [0u8; 32];
                    let mut found = false;
                    
                    // Read file to find last valid entry
                    // Optimization: For large files, seeking to end and reading backwards would be better
                    // but requires careful handling of partial lines. For <10MB, reading forward is acceptable.
                    for line in reader.lines() {
                        if let Ok(line) = line {
                            if line.trim().is_empty() { continue; }
                            if let Ok(event) = serde_json::from_str::<AuditEvent>(&line) {
                                if !event.hash.is_empty() {
                                    last_valid_hash = parse_hash(&event.hash).try_into().unwrap_or([0u8; 32]);
                                    found = true;
                                }
                            }
                        }
                    }
                    
                    if found {
                         *self.inner.last_hash.lock() = last_valid_hash;
                    }
                }
            }

            let file = OpenOptions::new()
                .append(true)
                .create(true)
                .open(path)
                .map_err(|e| AuditError::WriteFailed(format!("Failed to open log file: {}", e)))?;

            *self.inner.log_file.lock() = Some(file);
        }

        *self.inner.initialized.lock() = true;
        Ok(())
    }

    /// Log an event with formatted message
    pub fn log_event(&self, event_type: AuditEventType, message: &str) -> Result<(), AuditError> {
        if !self.is_initialized() {
            return Err(AuditError::InvalidConfig("Context not initialized".to_string()));
        }

        let mut event = AuditEvent::new(event_type, message);

        let mut log_file_guard = self.inner.log_file.lock();
        let mut last_hash_guard = self.inner.last_hash.lock();

        if self.inner.config.lock().enable_hash_chain {
            let computed_hash = event.compute_hash(&*last_hash_guard);
            event.hash = format_hash(&computed_hash);
            *last_hash_guard = computed_hash.try_into().unwrap_or([0u8; 32]);
        }

        // Rotate log if needed
        if let Some(ref mut file) = *log_file_guard {
            if let Ok(metadata) = file.metadata() {
                if metadata.len() as usize >= self.inner.config.lock().max_file_size {
                    drop(log_file_guard); // Release lock before rotating
                    self.rotate_log()?;
                    log_file_guard = self.inner.log_file.lock(); // Reacquire lock
                }
            }
        }

        // Write event to file
        if let Some(ref mut file) = *log_file_guard {
            let json_str = serde_json::to_string(&event).map_err(|e| AuditError::WriteFailed(e.to_string()))?;
            writeln!(file, "{}", json_str).map_err(|e| AuditError::WriteFailed(e.to_string()))?;
            file.flush().map_err(|e| AuditError::WriteFailed(e.to_string()))?;
        }

        Ok(())
    }

    /// Log a custom event with category and details
    pub fn log_custom(
        &self,
        category: Option<&str>,
        message: &str,
        details_json: Option<&str>,
    ) -> Result<(), AuditError> {
        if !self.is_initialized() {
            return Err(AuditError::InvalidConfig("Context not initialized".to_string()));
        }

        let mut event = AuditEvent::new(AuditEventType::Custom, message);

        // Add category to details if provided
        if let Some(category) = category {
            if let Some(details) = details_json {
                // Try to parse as JSON object and merge with category
                if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(details) {
                    if let serde_json::Value::Object(ref mut obj) = parsed {
                        obj.insert("category".to_string(), serde_json::Value::String(category.to_string()));
                        event.details_json = Some(parsed);
                    }
                } else {
                    // If not valid JSON, treat as string data
                    let mut obj = serde_json::Map::new();
                    obj.insert("category".to_string(), serde_json::Value::String(category.to_string()));
                    obj.insert("data".to_string(), serde_json::Value::String(details.to_string()));
                    event.details_json = Some(serde_json::Value::Object(obj));
                }
            } else {
                // Just add category
                let mut obj = serde_json::Map::new();
                obj.insert("category".to_string(), serde_json::Value::String(category.to_string()));
                event.details_json = Some(serde_json::Value::Object(obj));
            }
        } else if let Some(details) = details_json {
            // Parse details as JSON
            event.details_json = serde_json::from_str(details).ok();
        }

        let mut log_file_guard = self.inner.log_file.lock();
        let mut last_hash_guard = self.inner.last_hash.lock();

        if self.inner.config.lock().enable_hash_chain {
            let computed_hash = event.compute_hash(&*last_hash_guard);
            event.hash = format_hash(&computed_hash);
            *last_hash_guard = computed_hash.try_into().unwrap_or([0u8; 32]);
        }

        // Rotate log if needed
        if let Some(ref mut file) = *log_file_guard {
            if let Ok(metadata) = file.metadata() {
                if metadata.len() as usize >= self.inner.config.lock().max_file_size {
                    drop(log_file_guard); // Release lock before rotating
                    self.rotate_log()?;
                    log_file_guard = self.inner.log_file.lock(); // Reacquire lock
                }
            }
        }

        // Write event to file
        if let Some(ref mut file) = *log_file_guard {
            let json_str = serde_json::to_string(&event).map_err(|e| AuditError::WriteFailed(e.to_string()))?;
            writeln!(file, "{}", json_str).map_err(|e| AuditError::WriteFailed(e.to_string()))?;
            file.flush().map_err(|e| AuditError::WriteFailed(e.to_string()))?;
        }

        Ok(())
    }

    /// Create a new query
    pub fn query(&self) -> AuditQuery {
        AuditQuery {
            context: self.inner.clone(),
            start_time: None,
            end_time: None,
            field_filter: None,
            value_filter: None,
        }
    }

    /// Verify the integrity of a log file
    pub fn verify_integrity<P: AsRef<Path>>(
        &self,
        log_file_path: P,
    ) -> Result<bool, AuditError> {
        let file = File::open(log_file_path).map_err(|e| AuditError::InvalidConfig(e.to_string()))?;
        let reader = BufReader::new(file);

        let mut prev_hash = vec![0u8; 32]; // Starting hash
        let mut integrity_ok = true;

        for line in reader.lines() {
            let line = line.map_err(|e| AuditError::InvalidConfig(e.to_string()))?;
            if line.trim().is_empty() {
                continue;
            }

            // Parse the event from JSON
            let event: AuditEvent = match serde_json::from_str(&line) {
                Ok(e) => e,
                Err(_) => {
                    integrity_ok = false;
                    break;
                }
            };

            // Compute expected hash
            let computed_hash = event.compute_hash(&prev_hash);

            // Compare with stored hash
            let stored_hash = parse_hash(&event.hash);
            if computed_hash != stored_hash {
                integrity_ok = false;
                break;
            }

            // Update prev_hash for next iteration
            prev_hash = computed_hash;
        }

        Ok(integrity_ok)
    }

    /// Rotate the log file
    fn rotate_log(&self) -> Result<(), AuditError> {
        let config_guard = self.inner.config.lock();
        let output_path = config_guard.output_path.clone();
        drop(config_guard);

        if let Some(ref path) = output_path {
            // Close current file
            *self.inner.log_file.lock() = None;

            // Rotate: .log -> .log.1, .log.1 -> .log.2, etc. (limit to 5)
            for i in (1..=5).rev() {
                let old_name = if i == 1 {
                    format!("{}", path)
                } else {
                    format!("{}.{}", path, i - 1)
                };
                
                let new_name = format!("{}.{}", path, i);
                
                // Attempt to rename (will fail if old file doesn't exist)
                let _ = std::fs::rename(&old_name, &new_name);
            }

            // Open new file
            let file = OpenOptions::new()
                .append(true)
                .create(true)
                .open(path)
                .map_err(|e| AuditError::WriteFailed(e.to_string()))?;

            *self.inner.log_file.lock() = Some(file);
        }

        Ok(())
    }
}

/// Helper function to format a hash as hex string
fn format_hash(hash: &[u8]) -> String {
    hash.iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

/// Helper function to parse a hex string into bytes
fn parse_hash(hex_str: &str) -> Vec<u8> {
    (0..hex_str.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16).unwrap_or(0))
        .collect()
}

/// Export compliance report (placeholder implementation)
pub fn export_compliance_report(
    _context: &AuditContext,
    _standard: &str,
    _output_path: &str,
) -> Result<(), AuditError> {
    // Not implemented in this version
    Err(AuditError::Internal("Not implemented".to_string()))
}

/// Get the version of the audit logger
pub fn version() -> &'static str {
    "1.0.0"
}

// C FFI bindings would go here
// For now, keeping it simple without FFI until the core functionality is working