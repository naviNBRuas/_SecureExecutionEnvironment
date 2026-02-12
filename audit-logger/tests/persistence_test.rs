use audit_logger::{AuditContext, AuditConfig, AuditEventType};
use std::fs;
use tempfile::tempdir;

#[test]
fn test_persistence_across_restarts() {
    let dir = tempdir().unwrap();
    let file_path = dir.path().join("persistence.log");
    let file_path_str = file_path.to_str().unwrap().to_string();

    // Session 1
    {
        let mut context = AuditContext::new().unwrap();
        let config = AuditConfig {
            output_path: Some(file_path_str.clone()),
            enable_hash_chain: true,
            ..AuditConfig::default()
        };
        context.set_config(config).unwrap();
        context.log_event(AuditEventType::UserLogin, "session 1").unwrap();
    } // context dropped

    // Session 2 (Simulated Restart)
    {
        let mut context = AuditContext::new().unwrap();
        let config = AuditConfig {
            output_path: Some(file_path_str.clone()),
            enable_hash_chain: true,
            ..AuditConfig::default()
        };
        context.set_config(config).unwrap();
        context.log_event(AuditEventType::UserLogout, "session 2").unwrap();
    }

    // Verify integrity
    let context = AuditContext::new().unwrap();
    let valid = context.verify_integrity(&file_path_str).unwrap();
    
    // Debug output if validation fails
    if !valid {
        let content = fs::read_to_string(&file_path).unwrap();
        println!("Log content:
{}", content);
    }

    assert!(valid, "Integrity check failed after restart and append");
}
