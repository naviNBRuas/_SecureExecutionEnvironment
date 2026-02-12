//! OCI runtime interface adapter
//! Provides container runtime interface compatibility

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs;
use std::os::raw::{c_char, c_int};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use serde::{Deserialize, Serialize};
use serde_json;

/// OCI runtime version constants
pub const OCI_RUNTIME_VERSION_MAJOR: u32 = 0;
pub const OCI_RUNTIME_VERSION_MINOR: u32 = 1;
pub const OCI_RUNTIME_VERSION_PATCH: u32 = 0;

/// OCI container states
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OciState {
    Creating,
    Created,
    Running,
    Stopped,
    Paused,
}

impl Default for OciState {
    fn default() -> Self {
        OciState::Creating
    }
}

/// Container status from runtime (runc state output)
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct OciStateInfo {
    id: String,
    pid: Option<i32>,
    status: String,
    bundle: String,
}

impl OciState {
    fn from_str(s: &str) -> Self {
        match s {
            "creating" => OciState::Creating,
            "created" => OciState::Created,
            "running" => OciState::Running,
            "stopped" => OciState::Stopped,
            "paused" => OciState::Paused,
            _ => OciState::Stopped, // Default/Fallback
        }
    }
}

/// OCI runtime configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciConfig {
    pub runtime_binary: String,
    pub root_path: Option<String>,
    pub state_path: Option<String>,
    pub enable_security_features: bool,
    pub enable_monitoring: bool,
}

impl Default for OciConfig {
    fn default() -> Self {
        OciConfig {
            runtime_binary: "/usr/bin/runc".to_string(),
            root_path: None,
            state_path: None,
            enable_security_features: true,
            enable_monitoring: false,
        }
    }
}

/// OCI container specification
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciSpec {
    pub root: serde_json::Value,
}

impl OciSpec {
    /// Load spec from a JSON file
    pub fn load_from_file<P: AsRef<std::path::Path>>(path: P) -> Result<OciSpec, OciError> {
        let content = fs::read_to_string(path)?;
        let root: serde_json::Value = serde_json::from_str(&content)
            .map_err(|_| OciError::InvalidSpec)?;
        Ok(OciSpec { root })
    }

    /// Parse spec from JSON string
    pub fn parse_json(json: &str) -> Result<OciSpec, OciError> {
        let root: serde_json::Value = serde_json::from_str(json)
            .map_err(|_| OciError::InvalidSpec)?;
        Ok(OciSpec { root })
    }
}

/// Container status (Rust native)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciStatus {
    pub id: String,
    pub state: OciState,
    pub pid: Option<i32>,
    pub bundle_path: String,
}

/// Container status (C FFI)
#[repr(C)]
pub struct OciStatusC {
    pub id: *mut c_char,
    pub state: OciState,
    pub pid: c_int,
    pub bundle_path: *mut c_char,
}

/// OCI error types
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OciError {
    InvalidSpec,
    ContainerExists,
    ContainerNotFound,
    RuntimeFailed(String),
    Internal,
    IoError(String),
    InvalidInput,
}

impl From<std::io::Error> for OciError {
    fn from(err: std::io::Error) -> Self {
        OciError::IoError(err.to_string())
    }
}

impl std::fmt::Display for OciError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OciError::InvalidSpec => write!(f, "Invalid specification"),
            OciError::ContainerExists => write!(f, "Container exists"),
            OciError::ContainerNotFound => write!(f, "Container not found"),
            OciError::RuntimeFailed(msg) => write!(f, "Runtime execution failed: {}", msg),
            OciError::Internal => write!(f, "Internal error"),
            OciError::IoError(msg) => write!(f, "IO Error: {}", msg),
            OciError::InvalidInput => write!(f, "Invalid input"),
        }
    }
}

impl std::error::Error for OciError {}

/// Container definition
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct OciContainer {
    id: String,
    bundle_path: String,
    spec: Arc<OciSpec>,
    pid: Option<i32>,
    state: OciState,
}

/// Main OCI runtime adapter
pub struct OciRuntimeAdapter {
    config: Arc<Mutex<OciConfig>>,
    containers: Arc<Mutex<HashMap<String, OciContainer>>>,
}

impl OciRuntimeAdapter {
    /// Create a new OCI runtime adapter
    pub fn new() -> Result<Self, OciError> {
        let config = Arc::new(Mutex::new(OciConfig::default()));
        let containers = Arc::new(Mutex::new(HashMap::new()));
        
        Ok(OciRuntimeAdapter {
            config,
            containers,
        })
    }

    /// Check if the runtime binary exists and is executable
    pub fn check_runtime(&self) -> Result<String, OciError> {
        let config = self.config.lock().map_err(|_| OciError::Internal)?;
        let binary = &config.runtime_binary;
        
        let output = Command::new(binary)
            .arg("--version")
            .output()
            .map_err(|e| OciError::IoError(format!("Failed to execute runtime binary '{}': {}", binary, e)))?;

        if !output.status.success() {
             return Err(OciError::RuntimeFailed("Runtime binary returned non-zero exit code on version check".to_string()));
        }

        let version_info = String::from_utf8_lossy(&output.stdout).to_string();
        Ok(version_info)
    }

    /// Set the configuration for the runtime
    pub fn set_config(&self, config: OciConfig) -> Result<(), OciError> {
        let mut cfg = self.config.lock().map_err(|_| OciError::Internal)?;
        *cfg = config;
        Ok(())
    }

    fn run_oci_command(&self, args: &[&str]) -> Result<String, OciError> {
        let config = self.config.lock().map_err(|_| OciError::Internal)?;
        let binary = config.runtime_binary.clone();
        drop(config); // Unlock early

        let output = Command::new(&binary)
            .args(args)
            .output()
            .map_err(|e| OciError::RuntimeFailed(format!("Failed to spawn command: {}", e)))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            // If the command failed because the container doesn't exist (e.g. during state check),
            // we should handle it gracefully in the caller, but here we just report failure.
            return Err(OciError::RuntimeFailed(stderr));
        }

        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    fn refresh_container_state(&self, id: &str) -> Result<OciContainer, OciError> {
        let mut containers = self.containers.lock().map_err(|_| OciError::Internal)?;
        let mut container = containers.get_mut(id).ok_or(OciError::ContainerNotFound)?.clone();
        
        // Drop lock before calling runtime
        drop(containers);

        match self.run_oci_command(&["state", id]) {
            Ok(output) => {
                if let Ok(state_info) = serde_json::from_str::<OciStateInfo>(&output) {
                    container.pid = state_info.pid;
                    container.state = OciState::from_str(&state_info.status);
                    
                    // Update the cache
                    let mut containers = self.containers.lock().map_err(|_| OciError::Internal)?;
                    if let Some(c) = containers.get_mut(id) {
                        c.pid = container.pid;
                        c.state = container.state;
                    }
                }
            },
            Err(_) => {
                // If fetching state fails, it might be gone.
                // We leave the last known state or mark as stopped/error?
                // For now, if we can't talk to runtime about it, we assume it's possibly stopped or invalid.
                // We won't update the cache if we can't verify.
            }
        }
        
        Ok(container)
    }

    /// Create a new container
    pub fn create_container(&self, id: &str, spec: Arc<OciSpec>, bundle: &str) -> Result<OciContainer, OciError> {
        let containers = self.containers.lock().map_err(|_| OciError::Internal)?;
        
        if containers.contains_key(id) {
            return Err(OciError::ContainerExists);
        }

        // Validate bundle path exists
        if !Path::new(bundle).exists() {
            return Err(OciError::IoError(format!("Bundle path does not exist: {}", bundle)));
        }

        // Release lock before slow IO
        drop(containers);

        self.run_oci_command(&["create", "--bundle", bundle, id])?;

        let container = OciContainer {
            id: id.to_string(),
            bundle_path: bundle.to_string(),
            spec,
            pid: None, 
            state: OciState::Created,
        };

        // Re-acquire lock
        let mut containers = self.containers.lock().map_err(|_| OciError::Internal)?;
        containers.insert(id.to_string(), container.clone());
        Ok(container)
    }

    /// Start a container
    pub fn start_container(&self, id: &str) -> Result<(), OciError> {
        let mut containers = self.containers.lock().map_err(|_| OciError::Internal)?;
        
        let container = containers.get_mut(id).ok_or(OciError::ContainerNotFound)?;
        
        if container.state != OciState::Created {
            // In a real world scenario, we might want to check if it's already running.
             if container.state == OciState::Running {
                 return Ok(());
             }
        }
        // Release lock
        drop(containers);

        self.run_oci_command(&["start", id])?;

        // Update state
        self.refresh_container_state(id)?;
        
        Ok(())
    }

    /// Kill a container with the specified signal
    pub fn kill_container(&self, id: &str, signal: i32) -> Result<(), OciError> {
        // Check existence first
        {
            let containers = self.containers.lock().map_err(|_| OciError::Internal)?;
            if !containers.contains_key(id) {
                return Err(OciError::ContainerNotFound);
            }
        }

        let signal_str = signal.to_string();
        self.run_oci_command(&["kill", id, &signal_str])?;

        // Update state based on the signal
        if signal == 9 || signal == 15 { // SIGKILL or SIGTERM
             self.refresh_container_state(id)?;
        }
        
        Ok(())
    }

    /// Delete a container
    pub fn delete_container(&self, id: &str) -> Result<(), OciError> {
        // We might want to force delete regardless of internal map state, 
        // but let's stick to our map as source of truth for "managed" containers.
        {
            let containers = self.containers.lock().map_err(|_| OciError::Internal)?;
            if !containers.contains_key(id) {
                return Err(OciError::ContainerNotFound);
            }
        }

        self.run_oci_command(&["delete", id])?;

        let mut containers = self.containers.lock().map_err(|_| OciError::Internal)?;
        containers.remove(id);
        Ok(())
    }

    /// Pause a container
    pub fn pause_container(&self, id: &str) -> Result<(), OciError> {
        {
            let containers = self.containers.lock().map_err(|_| OciError::Internal)?;
            if !containers.contains_key(id) {
                return Err(OciError::ContainerNotFound);
            }
        }
        
        self.run_oci_command(&["pause", id])?;

        self.refresh_container_state(id)?;
        Ok(())
    }

    /// Resume a container
    pub fn resume_container(&self, id: &str) -> Result<(), OciError> {
        {
            let containers = self.containers.lock().map_err(|_| OciError::Internal)?;
            if !containers.contains_key(id) {
                return Err(OciError::ContainerNotFound);
            }
        }
        
        self.run_oci_command(&["resume", id])?;

        self.refresh_container_state(id)?;
        Ok(())
    }

    /// Get container status
    pub fn get_status(&self, id: &str) -> Result<OciStatus, OciError> {
        // First try to refresh state from runtime
        let container = self.refresh_container_state(id)?;
        
        Ok(OciStatus {
            id: container.id.clone(),
            state: container.state,
            pid: container.pid,
            bundle_path: container.bundle_path.clone(),
        })
    }

    /// List all containers
    pub fn list_containers(&self) -> Result<Vec<OciStatus>, OciError> {
        let containers = self.containers.lock().map_err(|_| OciError::Internal)?;
        // We clone keys to avoid holding lock while refreshing each
        let ids: Vec<String> = containers.keys().cloned().collect();
        drop(containers);

        let mut statuses = Vec::new();
        for id in ids {
             // Best effort refresh
             if let Ok(container) = self.refresh_container_state(&id) {
                 statuses.push(OciStatus {
                    id: container.id.clone(),
                    state: container.state,
                    pid: container.pid,
                    bundle_path: container.bundle_path.clone(),
                });
             }
        }
        
        Ok(statuses)
    }
}

/// Get error message for an OCI error
pub fn oci_strerror(error: &OciError) -> String {
    format!("{}", error)
}

/// Get the version of the OCI runtime adapter
pub fn version() -> String {
    format!("{}.{}.{}", OCI_RUNTIME_VERSION_MAJOR, OCI_RUNTIME_VERSION_MINOR, OCI_RUNTIME_VERSION_PATCH)
}

// -----------------------------------------------------------------------------
// C API (FFI)
// -----------------------------------------------------------------------------

use std::cell::RefCell;

thread_local! {
    static LAST_ERROR: RefCell<String> = RefCell::new(String::new());
}

fn set_last_error(err: OciError) {
    LAST_ERROR.with(|e| {
        *e.borrow_mut() = err.to_string();
    });
}

#[no_mangle]
pub extern "C" fn oci_get_last_error(buffer: *mut c_char, length: usize) -> c_int {
    if buffer.is_null() || length == 0 {
        return -1;
    }

    LAST_ERROR.with(|e| {
        let err_str = e.borrow();
        let err_bytes = err_str.as_bytes();
        let copy_len = std::cmp::min(length - 1, err_bytes.len());
        
        unsafe {
            std::ptr::copy_nonoverlapping(err_bytes.as_ptr(), buffer as *mut u8, copy_len);
            *buffer.add(copy_len) = 0; // Null terminate
        }
        
        copy_len as c_int
    })
}

#[no_mangle]
pub extern "C" fn oci_runtime_new() -> *mut OciRuntimeAdapter {
    match OciRuntimeAdapter::new() {
        Ok(adapter) => Box::into_raw(Box::new(adapter)),
        Err(e) => {
            set_last_error(e);
            std::ptr::null_mut()
        },
    }
}

#[no_mangle]
pub unsafe extern "C" fn oci_runtime_free(runtime: *mut OciRuntimeAdapter) {
    if !runtime.is_null() {
        let _ = Box::from_raw(runtime);
    }
}

#[no_mangle]
pub extern "C" fn oci_spec_load(path: *const c_char) -> *mut OciSpec {
    if path.is_null() {
        return std::ptr::null_mut();
    }
    let c_str = unsafe { CStr::from_ptr(path) };
    let path_str = match c_str.to_str() {
        Ok(s) => s,
        Err(_) => {
             set_last_error(OciError::InvalidInput);
             return std::ptr::null_mut();
        },
    };

    match OciSpec::load_from_file(path_str) {
        Ok(spec) => Box::into_raw(Box::new(spec)),
        Err(e) => {
            set_last_error(e);
            std::ptr::null_mut()
        },
    }
}

#[no_mangle]
pub unsafe extern "C" fn oci_spec_free(spec: *mut OciSpec) {
    if !spec.is_null() {
        let _ = Box::from_raw(spec);
    }
}

#[no_mangle]
pub unsafe extern "C" fn oci_runtime_create(
    runtime: *mut OciRuntimeAdapter,
    id: *const c_char,
    spec: *mut OciSpec,
    bundle_path: *const c_char,
) -> *mut OciContainer {
    if runtime.is_null() || id.is_null() || spec.is_null() || bundle_path.is_null() {
        set_last_error(OciError::InvalidInput);
        return std::ptr::null_mut();
    }

    let runtime = &*runtime;
    let id_str = match CStr::from_ptr(id).to_str() {
        Ok(s) => s,
        Err(_) => {
            set_last_error(OciError::InvalidInput);
            return std::ptr::null_mut();
        },
    };
    let bundle_str = match CStr::from_ptr(bundle_path).to_str() {
        Ok(s) => s,
        Err(_) => {
            set_last_error(OciError::InvalidInput);
            return std::ptr::null_mut();
        },
    };
    
    // We clone the spec because the Rust side needs an Arc, but C side passed a pointer.
    let spec_ref = &*spec;
    let spec_arc = Arc::new(spec_ref.clone());

    match runtime.create_container(id_str, spec_arc, bundle_str) {
        Ok(container) => Box::into_raw(Box::new(container)),
        Err(e) => {
            set_last_error(e);
            std::ptr::null_mut()
        },
    }
}

#[no_mangle]
pub unsafe extern "C" fn oci_runtime_start(
    runtime: *mut OciRuntimeAdapter,
    id: *const c_char
) -> c_int {
    if runtime.is_null() || id.is_null() {
        set_last_error(OciError::InvalidInput);
        return -1;
    }
    let runtime = &*runtime;
    let id_str = match CStr::from_ptr(id).to_str() {
        Ok(s) => s,
        Err(_) => {
            set_last_error(OciError::InvalidInput);
            return -1;
        },
    };

    match runtime.start_container(id_str) {
        Ok(_) => 0,
        Err(e) => {
            set_last_error(e);
            -1
        },
    }
}

#[no_mangle]
pub unsafe extern "C" fn oci_runtime_kill(
    runtime: *mut OciRuntimeAdapter,
    id: *const c_char,
    signal: c_int
) -> c_int {
    if runtime.is_null() || id.is_null() {
        set_last_error(OciError::InvalidInput);
        return -1;
    }
    let runtime = &*runtime;
    let id_str = match CStr::from_ptr(id).to_str() {
        Ok(s) => s,
        Err(_) => {
            set_last_error(OciError::InvalidInput);
            return -1;
        },
    };

    match runtime.kill_container(id_str, signal) {
        Ok(_) => 0,
        Err(e) => {
            set_last_error(e);
            -1
        },
    }
}

#[no_mangle]
pub unsafe extern "C" fn oci_runtime_delete(
    runtime: *mut OciRuntimeAdapter,
    id: *const c_char
) -> c_int {
    if runtime.is_null() || id.is_null() {
        set_last_error(OciError::InvalidInput);
        return -1;
    }
    let runtime = &*runtime;
    let id_str = match CStr::from_ptr(id).to_str() {
        Ok(s) => s,
        Err(_) => {
            set_last_error(OciError::InvalidInput);
            return -1;
        },
    };

    match runtime.delete_container(id_str) {
        Ok(_) => 0,
        Err(e) => {
            set_last_error(e);
            -1
        },
    }
}

#[no_mangle]
pub unsafe extern "C" fn oci_runtime_pause(
    runtime: *mut OciRuntimeAdapter,
    id: *const c_char
) -> c_int {
    if runtime.is_null() || id.is_null() {
        set_last_error(OciError::InvalidInput);
        return -1;
    }
    let runtime = &*runtime;
    let id_str = match CStr::from_ptr(id).to_str() {
        Ok(s) => s,
        Err(_) => {
            set_last_error(OciError::InvalidInput);
            return -1;
        },
    };

    match runtime.pause_container(id_str) {
        Ok(_) => 0,
        Err(e) => {
            set_last_error(e);
            -1
        },
    }
}

#[no_mangle]
pub unsafe extern "C" fn oci_runtime_resume(
    runtime: *mut OciRuntimeAdapter,
    id: *const c_char
) -> c_int {
    if runtime.is_null() || id.is_null() {
        set_last_error(OciError::InvalidInput);
        return -1;
    }
    let runtime = &*runtime;
    let id_str = match CStr::from_ptr(id).to_str() {
        Ok(s) => s,
        Err(_) => {
            set_last_error(OciError::InvalidInput);
            return -1;
        },
    };

    match runtime.resume_container(id_str) {
        Ok(_) => 0,
        Err(e) => {
            set_last_error(e);
            -1
        },
    }
}

#[no_mangle]
pub unsafe extern "C" fn oci_runtime_status_get(
    runtime: *mut OciRuntimeAdapter,
    id: *const c_char,
    status_out: *mut OciStatusC
) -> c_int {
    if runtime.is_null() || id.is_null() || status_out.is_null() {
        set_last_error(OciError::InvalidInput);
        return -1;
    }
    let runtime = &*runtime;
    let id_str = match CStr::from_ptr(id).to_str() {
        Ok(s) => s,
        Err(_) => {
            set_last_error(OciError::InvalidInput);
            return -1;
        },
    };

    match runtime.get_status(id_str) {
        Ok(status) => {
            // Convert to C-compatible strings
            let id_cstr = CString::new(status.id).map_err(|_| ()).unwrap_or(CString::default());
            let bundle_cstr = CString::new(status.bundle_path).map_err(|_| ()).unwrap_or(CString::default());

            (*status_out).id = id_cstr.into_raw();
            (*status_out).state = status.state;
            (*status_out).pid = status.pid.unwrap_or(-1);
            (*status_out).bundle_path = bundle_cstr.into_raw();
            0
        },
        Err(e) => {
            set_last_error(e);
            -1
        },
    }
}

/// Helper to free strings inside OciStatusC if they were allocated by Rust
#[no_mangle]
pub unsafe extern "C" fn oci_status_free_members(status: *mut OciStatusC) {
    if !status.is_null() {
        let s = &mut *status;
        if !s.id.is_null() {
             let _ = CString::from_raw(s.id);
             s.id = std::ptr::null_mut();
        }
        if !s.bundle_path.is_null() {
            let _ = CString::from_raw(s.bundle_path);
            s.bundle_path = std::ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_oci_runtime_creation() {
        let result = OciRuntimeAdapter::new();
        assert!(result.is_ok());
    }

    #[test]
    fn test_config_default() {
        let config = OciConfig::default();
        assert_eq!(config.runtime_binary, "/usr/bin/runc");
        assert!(config.enable_security_features);
        assert!(!config.enable_monitoring);
    }

    #[test]
    fn test_spec_parsing() {
        let json = r#"{"ociVersion": "1.0.0", "process": {"args": ["/bin/sh"]}}"#;
        let spec_result = OciSpec::parse_json(json);
        assert!(spec_result.is_ok());
        
        let spec = spec_result.unwrap();
        assert!(spec.root.as_object().unwrap().contains_key("ociVersion"));
    }

    #[test]
    fn test_check_runtime_failure() {
        // This test expects to fail finding a runtime if we set a bogus path
        let adapter = OciRuntimeAdapter::new().unwrap();
        adapter.set_config(OciConfig {
            runtime_binary: "/invalid/binary/path".to_string(),
            ..OciConfig::default()
        }).unwrap();
        
        let result = adapter.check_runtime();
        assert!(result.is_err());
    }
}