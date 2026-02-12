use audit_logger::{AuditContext, AuditConfig, AuditEventType};
use std::fs;
use std::thread;
use std::sync::Arc;
use tempfile::tempdir;

#[test]
fn test_basic_logging() {
    let dir = tempdir().unwrap();
    let file_path = dir.path().join("audit.log");
    let file_path_str = file_path.to_str().unwrap().to_string();

    let mut context = AuditContext::new().unwrap();
    let config = AuditConfig {
        output_path: Some(file_path_str.clone()),
        enable_hash_chain: true,
        ..AuditConfig::default()
    };
    context.set_config(config).unwrap();

    context.log_event(AuditEventType::UserLogin, "test login").unwrap();
    context.log_event(AuditEventType::UserLogout, "test logout").unwrap();

    assert!(file_path.exists());
    let content = fs::read_to_string(&file_path).unwrap();
    let lines: Vec<&str> = content.trim().split('\n').collect();
    assert_eq!(lines.len(), 2);
    
    assert!(lines[0].contains("UserLogin"));
    assert!(lines[0].contains("test login"));
    assert!(lines[1].contains("UserLogout"));
}

#[test]
fn test_integrity_check_success() {
    let dir = tempdir().unwrap();
    let file_path = dir.path().join("integrity.log");
    let file_path_str = file_path.to_str().unwrap().to_string();

    let mut context = AuditContext::new().unwrap();
    let config = AuditConfig {
        output_path: Some(file_path_str.clone()),
        enable_hash_chain: true,
        ..AuditConfig::default()
    };
    context.set_config(config).unwrap();

    for i in 0..5 {
        context.log_event(AuditEventType::ProcessStart, &format!("process {}", i)).unwrap();
    }

    let valid = context.verify_integrity(&file_path_str).unwrap();
    assert!(valid, "Integrity check should pass");
}

#[test]
fn test_integrity_check_failure() {
    let dir = tempdir().unwrap();
    let file_path = dir.path().join("tampered.log");
    let file_path_str = file_path.to_str().unwrap().to_string();

    let mut context = AuditContext::new().unwrap();
    let config = AuditConfig {
        output_path: Some(file_path_str.clone()),
        enable_hash_chain: true,
        ..AuditConfig::default()
    };
    context.set_config(config).unwrap();

    context.log_event(AuditEventType::FileAccess, "access 1").unwrap();
    context.log_event(AuditEventType::FileAccess, "access 2").unwrap();

    // Tamper with the file
    let mut content = fs::read_to_string(&file_path).unwrap();
    content = content.replace("access 1", "access X");
    fs::write(&file_path, content).unwrap();

    let valid = context.verify_integrity(&file_path_str).unwrap();
    assert!(!valid, "Integrity check should fail after tampering");
}

#[test]
fn test_log_rotation() {
    let dir = tempdir().unwrap();
    let file_path = dir.path().join("rotation.log");
    let file_path_str = file_path.to_str().unwrap().to_string();

    let mut context = AuditContext::new().unwrap();
    let config = AuditConfig {
        output_path: Some(file_path_str.clone()),
        enable_hash_chain: true,
        max_file_size: 100, // Small size to force rotation
        ..AuditConfig::default()
    };
    context.set_config(config).unwrap();

    // Write enough logs to trigger rotation
    // Each log is roughly 200+ bytes
    for i in 0..10 {
        context.log_event(AuditEventType::Custom, &format!("log entry {}", i)).unwrap();
    }

    // Check if rotated files exist
    let entries = fs::read_dir(dir.path()).unwrap();
    let count = entries.count();
    assert!(count > 1, "Should have rotated files");
}

#[test]
fn test_concurrent_access() {
    let dir = tempdir().unwrap();
    let file_path = dir.path().join("concurrent.log");
    let file_path_str = file_path.to_str().unwrap().to_string();

    let mut context = AuditContext::new().unwrap();
    let config = AuditConfig {
        output_path: Some(file_path_str.clone()),
        enable_hash_chain: true,
        ..AuditConfig::default()
    };
    context.set_config(config).unwrap();
    
    let context = Arc::new(context);
    let mut handles = vec![];

    for i in 0..10 {
        let ctx = context.clone();
        handles.push(thread::spawn(move || {
            ctx.log_event(AuditEventType::Custom, &format!("thread {}", i)).unwrap();
        }));
    }

    for handle in handles {
        handle.join().unwrap();
    }

    let content = fs::read_to_string(&file_path).unwrap();
    let lines: Vec<&str> = content.trim().split('\n').collect();
    assert_eq!(lines.len(), 10);
}

#[test]
fn test_query_filter() {
    let dir = tempdir().unwrap();
    let file_path = dir.path().join("query.log");
    let file_path_str = file_path.to_str().unwrap().to_string();

    let mut context = AuditContext::new().unwrap();
    let config = AuditConfig {
        output_path: Some(file_path_str.clone()),
        enable_hash_chain: true,
        ..AuditConfig::default()
    };
    context.set_config(config).unwrap();

    context.log_event(AuditEventType::UserLogin, "alice").unwrap();
    context.log_event(AuditEventType::FileAccess, "secret.txt").unwrap();
    context.log_event(AuditEventType::UserLogout, "alice").unwrap();

    let query = context.query();
    let result = query.filter("event_type", "UserLogin").unwrap().execute().unwrap();
    
    assert_eq!(result.count(), 1);
    assert!(result.get_entry(0).unwrap().contains("UserLogin"));
}
