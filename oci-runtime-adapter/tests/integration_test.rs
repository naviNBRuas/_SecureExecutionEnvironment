use oci_runtime_adapter::{OciRuntimeAdapter, OciConfig, OciSpec, OciState};
use std::sync::{Arc, Mutex};
use std::fs;
use std::path::PathBuf;

#[test]
fn test_container_lifecycle() {
    // Setup paths
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mock_runc_path = manifest_dir.join("tests/mock_runc.py");
    let bundle_path = manifest_dir.join("tests/bundle");
    
    // Create bundle dir if not exists
    if !bundle_path.exists() {
        fs::create_dir_all(&bundle_path).unwrap();
    }

    // Initialize adapter with mock runtime
    let adapter = OciRuntimeAdapter::new().unwrap();
    let config = OciConfig {
        runtime_binary: mock_runc_path.to_string_lossy().to_string(),
        ..OciConfig::default()
    };
    adapter.set_config(config).unwrap();

    // Verify runtime check
    let version = adapter.check_runtime();
    assert!(version.is_ok(), "Runtime check failed: {:?}", version.err());
    assert!(version.unwrap().contains("runc version 1.0.0-mock"));

    // Create container
    let container_id = "test_container_1";
    let spec = Arc::new(OciSpec { root: serde_json::json!({"ociVersion": "1.0.0"}) });
    
    let create_result = adapter.create_container(container_id, spec, bundle_path.to_str().unwrap());
    assert!(create_result.is_ok(), "Failed to create container: {:?}", create_result.err());
    
    let status = adapter.get_status(container_id).unwrap();
    assert_eq!(status.state, OciState::Created);

    // Start container
    let start_result = adapter.start_container(container_id);
    assert!(start_result.is_ok(), "Failed to start container: {:?}", start_result.err());

    let status = adapter.get_status(container_id).unwrap();
    assert_eq!(status.state, OciState::Running);
    assert_eq!(status.pid, Some(12345)); // Mock returns this PID

    // Pause container
    let pause_result = adapter.pause_container(container_id);
    assert!(pause_result.is_ok());
    
    let status = adapter.get_status(container_id).unwrap();
    assert_eq!(status.state, OciState::Paused);

    // Resume container
    let resume_result = adapter.resume_container(container_id);
    assert!(resume_result.is_ok());

    let status = adapter.get_status(container_id).unwrap();
    assert_eq!(status.state, OciState::Running);

    // Kill container
    let kill_result = adapter.kill_container(container_id, 9); // SIGKILL
    assert!(kill_result.is_ok());

    let status = adapter.get_status(container_id).unwrap();
    assert_eq!(status.state, OciState::Stopped);

    // Delete container
    let delete_result = adapter.delete_container(container_id);
    assert!(delete_result.is_ok());

    let status_check = adapter.get_status(container_id);
    assert!(status_check.is_err()); // Should be not found

    // Cleanup
    let _ = fs::remove_dir_all(&bundle_path);
    let _ = fs::remove_dir_all(manifest_dir.join("mock_runc_state"));
}
