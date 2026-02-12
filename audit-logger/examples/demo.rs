use audit_logger::{AuditContext, AuditConfig, AuditEventType};

fn main() {
    println!("Setting up audit logger...");
    let mut context = AuditContext::new().expect("Failed to create context");
    
    let config = AuditConfig {
        output_path: Some("audit_test.log".to_string()),
        enable_hash_chain: true,
        ..AuditConfig::default()
    };
    
    context.set_config(config).expect("Failed to set config");
    
    println!("Logging events...");
    context.log_event(AuditEventType::UserLogin, "User 'admin' logged in").expect("Failed to log");
    context.log_event(AuditEventType::FileAccess, "Accessed /etc/shadow").expect("Failed to log");
    
    // Test custom event
    context.log_custom(
        Some("security"), 
        "Suspicious activity detected", 
        Some(r#"{"severity": "high", "source_ip": "192.168.1.100"}"#)
    ).expect("Failed to log custom");

    // Verify integrity
    println!("Verifying integrity...");
    let valid = context.verify_integrity("audit_test.log").expect("Failed to verify");
    println!("Integrity check: {}", valid);
    
    // Query
    println!("Querying...");
    let query = context.query();
    let result = query.execute().expect("Failed to execute query");
    println!("Found {} entries", result.count());
    for i in 0..result.count() {
        if let Some(entry) = result.get_entry(i) {
            println!("Entry {}: {}", i, entry);
        }
    }
    
    // Clean up
    std::fs::remove_file("audit_test.log").unwrap_or_default();
}
