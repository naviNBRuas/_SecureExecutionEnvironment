use security_monitor::{SecurityMonitor, EventType, Severity};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("Creating security monitor...");
    let monitor = SecurityMonitor::new()?;
    
    println!("Starting security monitor...");
    monitor.start()?;
    
    // Record some events
    let event1 = security_monitor::Event {
        event_type: EventType::ProcessCreate,
        timestamp_ns: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos() as u64,
        pid: 1234,
        tid: 1234,
        uid: 1000,
        gid: 1000,
        process_name: "example_process".to_string(),
        details: "Process created".to_string(),
        extra_data: None,
    };
    
    monitor.record_event(event1)?;
    
    let event2 = security_monitor::Event {
        event_type: EventType::NetworkConnect,
        timestamp_ns: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos() as u64,
        pid: 1234,
        tid: 1234,
        uid: 1000,
        gid: 1000,
        process_name: "example_process".to_string(),
        details: "Connected to external service".to_string(),
        extra_data: None,
    };
    
    monitor.record_event(event2)?;
    
    // Generate an alert
    let alert_id = monitor.generate_alert(
        Severity::High,
        "Suspicious Network Activity",
        "Process attempted connection to known malicious IP",
        None
    )?;
    
    println!("Generated alert with ID: {}", alert_id);
    
    // Get statistics
    let stats = monitor.get_stats()?;
    println!("Total events recorded: {}", stats.total_events);
    println!("Process events: {}", stats.process_events);
    println!("Network events: {}", stats.network_events);
    println!("Alerts generated: {}", stats.alerts_generated);
    
    // Get all events
    let events = monitor.get_events(None)?;
    println!("Total events retrieved: {}", events.len());
    
    // Get all alerts
    let alerts = monitor.get_alerts(None)?;
    println!("Total alerts retrieved: {}", alerts.len());
    
    println!("Stopping security monitor...");
    monitor.stop()?;
    
    Ok(())
}