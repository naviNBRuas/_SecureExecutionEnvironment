use security_monitor::{SecurityMonitor, EventType, Severity, Config};

#[test]
fn test_security_monitor_creation() {
    let monitor = SecurityMonitor::new().expect("Failed to create security monitor");
    assert!(!monitor.is_running());
}

#[test]
fn test_security_monitor_config() {
    let monitor = SecurityMonitor::new().expect("Failed to create security monitor");
    
    let config = Config {
        monitor_processes: true,
        monitor_network: true,
        monitor_filesystem: false,
        monitor_syscalls: false,
        enable_anomaly_detection: false,
        enable_ml_models: false,
        ml_model_path: None,
        anomaly_sensitivity: 0.5,
        event_buffer_size: 5000,
        worker_threads: 1,
        sampling_rate: 1.0,
    };
    
    assert!(monitor.set_config(config).is_ok());
    
    let retrieved_config = monitor.get_config().unwrap();
    assert_eq!(retrieved_config.monitor_filesystem, false);
    assert_eq!(retrieved_config.event_buffer_size, 5000);
}

#[test]
fn test_security_monitor_lifecycle() {
    let monitor = SecurityMonitor::new().expect("Failed to create security monitor");
    
    // Test starting
    assert!(monitor.start().is_ok());
    assert!(monitor.is_running());
    
    // Test stopping
    assert!(monitor.stop().is_ok());
    assert!(!monitor.is_running());
}

#[test]
fn test_event_recording() {
    let monitor = SecurityMonitor::new().expect("Failed to create security monitor");
    
    let event = security_monitor::Event {
        event_type: EventType::ProcessCreate,
        timestamp_ns: 1234567890,
        pid: 1234,
        tid: 1234,
        uid: 1000,
        gid: 1000,
        process_name: "test_process".to_string(),
        details: "Test event details".to_string(),
        extra_data: None,
    };
    
    assert!(monitor.record_event(event).is_ok());
    
    let events = monitor.get_events(None).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, EventType::ProcessCreate);
}

#[test]
fn test_alert_generation() {
    let monitor = SecurityMonitor::new().expect("Failed to create security monitor");
    
    let alert_id = monitor.generate_alert(
        Severity::High,
        "Test Alert",
        "This is a test alert message",
        None
    ).unwrap();
    
    assert!(alert_id > 0);
    
    let alerts = monitor.get_alerts(None).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].severity, Severity::High);
    assert_eq!(alerts[0].title, "Test Alert");
}

#[test]
fn test_stats_tracking() {
    let monitor = SecurityMonitor::new().expect("Failed to create security monitor");
    
    let event = security_monitor::Event {
        event_type: EventType::NetworkConnect,
        timestamp_ns: 1234567890,
        pid: 1234,
        tid: 1234,
        uid: 1000,
        gid: 1000,
        process_name: "test_process".to_string(),
        details: "Test network event".to_string(),
        extra_data: None,
    };
    
    assert!(monitor.record_event(event).is_ok());
    
    let stats = monitor.get_stats().unwrap();
    assert_eq!(stats.total_events, 1);
    assert_eq!(stats.network_events, 1);
}

#[test]
fn test_get_metrics_reads_real_system_stats() {
    let monitor = SecurityMonitor::new().expect("Failed to create security monitor");

    let metrics = monitor.get_metrics(0, 1_000_000_000).unwrap();
    // On any Linux host (including CI) /proc/meminfo is readable and MemTotal > MemAvailable,
    // so used memory should be a real positive number, not the old hardcoded 0.
    assert!(metrics.memory_usage_bytes > 0);
    assert!(metrics.cpu_usage_percent >= 0.0 && metrics.cpu_usage_percent <= 100.0);
}