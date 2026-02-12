use security_monitor::{SecurityMonitor, Event, EventType, Severity, Config};
use std::sync::{Arc, Mutex};
use std::thread;

#[test]
fn test_advanced_concurrency_and_callbacks() {
    let monitor = SecurityMonitor::new().expect("Failed to create monitor");
    
    // Config
    let config = Config {
        worker_threads: 4,
        ..Config::default()
    };
    monitor.set_config(config).unwrap();
    
    // Shared state for callbacks
    let event_count = Arc::new(Mutex::new(0));
    let alert_count = Arc::new(Mutex::new(0));
    
    let ec = event_count.clone();
    monitor.subscribe_events(EventType::ProcessCreate, move |_event| {
        let mut count = ec.lock().unwrap();
        *count += 1;
    }).unwrap();
    
    let ac = alert_count.clone();
    monitor.set_alert_handler(move |_alert| {
        let mut count = ac.lock().unwrap();
        *count += 1;
    }).unwrap();
    
    monitor.start().expect("Failed to start monitor");
    
    // Spawn threads to generate events concurrently
    let mut handles = vec![];
    for i in 0..10 {
        let monitor_ref = monitor.clone();
        handles.push(thread::spawn(move || {
            for _ in 0..100 {
                let event = Event {
                    event_type: EventType::ProcessCreate,
                    timestamp_ns: 0,
                    pid: 1000 + i,
                    tid: 0,
                    uid: 0,
                    gid: 0,
                    process_name: "test".to_string(),
                    details: "stress test".to_string(),
                    extra_data: None,
                };
                monitor_ref.record_event(event).unwrap();
            }
        }));
    }
    
    // Wait for event generators
    for handle in handles {
        handle.join().unwrap();
    }
    
    // Generate some alerts
    monitor.generate_alert(Severity::High, "Test", "Msg", None).unwrap();
    monitor.generate_alert(Severity::Low, "Test", "Msg", None).unwrap();
    
    // Verify counts
    // Note: Event processing in callbacks is synchronous in the current implementation of `record_event`,
    // so we don't need to sleep/wait for processing queue.
    
    assert_eq!(*event_count.lock().unwrap(), 1000);
    assert_eq!(*alert_count.lock().unwrap(), 2);
    
    // Verify internal stats
    let stats = monitor.get_stats().unwrap();
    assert_eq!(stats.process_events, 1000);
    assert_eq!(stats.alerts_generated, 2);
    
    monitor.stop().expect("Failed to stop monitor");
}

#[test]
fn test_real_process_tree() {
    let monitor = SecurityMonitor::new().expect("Failed to create monitor");
    
    // Use our own PID
    let pid = std::process::id() as i32;
    
    if let Ok(Some(node)) = monitor.get_process_tree(pid) {
        println!("Found process: {} ({})", node.name, node.pid);
        assert_eq!(node.pid, pid);
        // Name might be "test_advanced_c" or "cargo" or something, hard to assert exact name
        assert!(!node.name.is_empty());
    } else {
        // This might fail if /proc is not available (e.g. non-Linux), but we checked earlier.
        // Or if we don't have permissions.
        // We'll warn but not fail if it's strictly an environment issue, 
        // but for "production ready" on Linux it should work.
        if cfg!(target_os = "linux") {
             panic!("Failed to read process tree for self");
        }
    }
}
