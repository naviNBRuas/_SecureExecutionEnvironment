//! Security event monitoring
//! Provides security monitoring and alerting capabilities
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use std::thread;

/// Version information
pub const VERSION_MAJOR: u32 = 0;
pub const VERSION_MINOR: u32 = 1;
pub const VERSION_PATCH: u32 = 0;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EventType {
    ProcessCreate,
    ProcessExec,
    ProcessExit,
    NetworkConnect,
    NetworkListen,
    NetworkSend,
    NetworkRecv,
    FileOpen,
    FileRead,
    FileWrite,
    FileClose,
    Syscall,
    PolicyViolation,
    CapabilityChange,
    Anomaly,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

bitflags::bitflags! {
    pub struct WatchFlags: u32 {
        const PROC_CREATE = 1 << 0;
        const PROC_EXEC = 1 << 1;
        const PROC_EXIT = 1 << 2;
        const NET_CONNECT = 1 << 3;
        const NET_LISTEN = 1 << 4;
        const NET_SEND = 1 << 5;
        const NET_RECEIVE = 1 << 6;
        const FS_READ = 1 << 7;
        const FS_WRITE = 1 << 8;
        const FS_EXECUTE = 1 << 9;
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub monitor_processes: bool,
    pub monitor_network: bool,
    pub monitor_filesystem: bool,
    pub monitor_syscalls: bool,
    pub enable_anomaly_detection: bool,
    pub enable_ml_models: bool,
    pub ml_model_path: Option<String>,
    pub anomaly_sensitivity: f32,  // 0.0 - 1.0
    pub event_buffer_size: usize,
    pub worker_threads: u32,
    pub sampling_rate: f32,        // 0.0 - 1.0
}

impl Default for Config {
    fn default() -> Self {
        Config {
            monitor_processes: true,
            monitor_network: true,
            monitor_filesystem: true,
            monitor_syscalls: false,
            enable_anomaly_detection: false,
            enable_ml_models: false,
            ml_model_path: None,
            anomaly_sensitivity: 0.5,
            event_buffer_size: 10000,
            worker_threads: 2,
            sampling_rate: 1.0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Event {
    pub event_type: EventType,
    pub timestamp_ns: u64,
    pub pid: i32,
    pub tid: i32,
    pub uid: u32,
    pub gid: u32,
    pub process_name: String,
    pub details: String,
    pub extra_data: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct Alert {
    pub alert_id: u64,
    pub severity: Severity,
    pub timestamp_ns: u64,
    pub title: String,
    pub message: String,
    pub category: String,
    pub related_pid: i32,
    pub related_process: String,
    pub triggering_event: Option<Event>,
    pub confidence: f32,  // 0.0 - 1.0
    pub acknowledged: bool,
}

#[derive(Debug, Clone)]
pub struct Stats {
    pub total_events: u64,
    pub process_events: u64,
    pub network_events: u64,
    pub filesystem_events: u64,
    pub syscall_events: u64,
    pub anomalies_detected: u64,
    pub alerts_generated: u64,
    pub events_dropped: u64,
    pub avg_processing_latency_us: f64,
}

impl Default for Stats {
    fn default() -> Self {
        Stats {
            total_events: 0,
            process_events: 0,
            network_events: 0,
            filesystem_events: 0,
            syscall_events: 0,
            anomalies_detected: 0,
            alerts_generated: 0,
            events_dropped: 0,
            avg_processing_latency_us: 0.0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Metrics {
    pub timerange_start_ns: u64,
    pub timerange_end_ns: u64,
    pub process_create_count: u64,
    pub network_connect_count: u64,
    pub file_access_count: u64,
    pub anomaly_count: u64,
    pub alert_count: u64,
    pub cpu_usage_percent: f64,
    pub memory_usage_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct ProcessNode {
    pub pid: i32,
    pub ppid: i32,
    pub name: String,
    pub cmdline: String,
    pub start_time_ns: u64,
    pub children: Vec<Arc<RwLock<ProcessNode>>>,
}

#[derive(Debug, Clone)]
pub struct Connection {
    pub pid: i32,
    pub process_name: String,
    pub protocol: i32,  // IPPROTO_TCP, IPPROTO_UDP, etc
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub established_time_ns: u64,
}

#[derive(Debug, Clone)]
pub struct AccessLog {
    pub timestamp_ns: u64,
    pub pid: i32,
    pub process_name: String,
    pub path: String,
    pub flags: i32,  // O_RDONLY, O_WRONLY, etc
    pub mode: u32,
}

pub type AlertCallback = Box<dyn Fn(&Alert) + Send + Sync>;
pub type EventCallback = Box<dyn Fn(&Event) + Send + Sync>;

#[derive(Debug)]
pub enum Error {
    InvalidConfig,
    AlreadyRunning,
    NotRunning,
    PermissionDenied,
    NotSupported,
    ModelLoadFailed,
    Internal,
    IoError(std::io::Error),
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Error::IoError(err)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Error::InvalidConfig => write!(f, "Invalid configuration"),
            Error::AlreadyRunning => write!(f, "Monitoring already running"),
            Error::NotRunning => write!(f, "Monitoring not running"),
            Error::PermissionDenied => write!(f, "Permission denied"),
            Error::NotSupported => write!(f, "Operation not supported"),
            Error::ModelLoadFailed => write!(f, "Model load failed"),
            Error::Internal => write!(f, "Internal error"),
            Error::IoError(e) => write!(f, "IO Error: {}", e),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Clone)]
pub struct SecurityMonitor {
    config: Arc<RwLock<Config>>,
    stats: Arc<RwLock<Stats>>,
    events: Arc<RwLock<Vec<Event>>>,
    alerts: Arc<RwLock<Vec<Alert>>>,
    connections: Arc<RwLock<Vec<Connection>>>,
    file_access_logs: Arc<RwLock<HashMap<String, Vec<AccessLog>>>>,
    running: Arc<RwLock<bool>>,
    alert_callbacks: Arc<RwLock<Vec<AlertCallback>>>,
    event_callbacks: Arc<RwLock<HashMap<EventType, Vec<EventCallback>>>>,
    watched_paths: Arc<RwLock<HashSet<String>>>,
    watched_flags: Arc<RwLock<WatchFlags>>,
    next_alert_id: Arc<Mutex<u64>>, // Still mutex as it's a simple counter we update
    worker_handles: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>,
    known_pids: Arc<RwLock<HashSet<i32>>>,
    // (total_jiffies, idle_jiffies, sampled_at) from the last /proc/stat read,
    // used to compute a CPU usage delta on the next call.
    last_cpu_sample: Arc<Mutex<Option<(u64, u64, std::time::Instant)>>>,
}

impl SecurityMonitor {
    pub fn new() -> Result<Self, Error> {
        Ok(SecurityMonitor {
            config: Arc::new(RwLock::new(Config::default())),
            stats: Arc::new(RwLock::new(Stats::default())),
            events: Arc::new(RwLock::new(Vec::new())),
            alerts: Arc::new(RwLock::new(Vec::new())),
            connections: Arc::new(RwLock::new(Vec::new())),
            file_access_logs: Arc::new(RwLock::new(HashMap::new())),
            running: Arc::new(RwLock::new(false)),
            alert_callbacks: Arc::new(RwLock::new(Vec::new())),
            event_callbacks: Arc::new(RwLock::new(HashMap::new())),
            watched_paths: Arc::new(RwLock::new(HashSet::new())),
            watched_flags: Arc::new(RwLock::new(WatchFlags::empty())),
            next_alert_id: Arc::new(Mutex::new(1)),
            worker_handles: Arc::new(Mutex::new(Vec::new())),
            known_pids: Arc::new(RwLock::new(HashSet::new())),
            last_cpu_sample: Arc::new(Mutex::new(None)),
        })
    }

    pub fn set_config(&self, config: Config) -> Result<(), Error> {
        let mut cfg = self.config.write().map_err(|_| Error::Internal)?;
        *cfg = config;
        Ok(())
    }

    pub fn get_config(&self) -> Result<Config, Error> {
        let cfg = self.config.read().map_err(|_| Error::Internal)?;
        Ok(cfg.clone())
    }

    pub fn start(&self) -> Result<(), Error> {
        let mut running = self.running.write().map_err(|_| Error::Internal)?;
        if *running {
            return Err(Error::AlreadyRunning);
        }
        
        *running = true;
        drop(running);

        // Start worker threads based on configuration
        let handles = self.worker_handles.clone();
        let running_clone = self.running.clone();
        let config_clone = self.config.clone();
        let monitor_clone = self.clone(); // Clone for the worker thread
        
        let config = self.config.read().map_err(|_| Error::Internal)?;
        let thread_count = config.worker_threads;
        drop(config);

        for _ in 0..thread_count {
            let running_inner = running_clone.clone();
            let _config_inner = config_clone.clone();
            let monitor_inner = monitor_clone.clone();
            
            let handle = thread::spawn(move || {
                let mut last_process_scan = SystemTime::now();

                while *running_inner.read().unwrap() {
                    // Simulate monitoring loop
                    // In a real eBPF implementation, this would be blocking on a perf buffer
                    // Here we'll implement a polling-based monitor for demonstration
                    
                    let now = SystemTime::now();
                    
                    // Periodically scan processes (every 5 seconds)
                    if now.duration_since(last_process_scan).unwrap_or_default().as_secs() >= 5 {
                        if let Ok(config) = monitor_inner.get_config() {
                            if config.monitor_processes {
                                // Simplified process scan - in real world would diff against previous state
                                // For now, just ensuring we can read /proc
                                let _ = monitor_inner.scan_processes(); 
                            }
                        }
                        last_process_scan = now;
                    }

                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            });
            
            handles.lock().unwrap().push(handle);
        }

        Ok(())
    }

    pub fn stop(&self) -> Result<(), Error> {
        let mut running = self.running.write().map_err(|_| Error::Internal)?;
        if !*running {
            return Err(Error::NotRunning);
        }
        
        *running = false;
        drop(running);

        // Wait for worker threads to finish
        let mut handles = self.worker_handles.lock().map_err(|_| Error::Internal)?;
        for handle in handles.drain(..) {
            let _ = handle.join();
        }

        Ok(())
    }

    pub fn pause(&self) -> Result<(), Error> {
        let mut running = self.running.write().map_err(|_| Error::Internal)?;
        if !*running {
            return Err(Error::NotRunning);
        }
        
        *running = false;
        Ok(())
    }

    pub fn resume(&self) -> Result<(), Error> {
        let mut running = self.running.write().map_err(|_| Error::Internal)?;
        if *running {
            return Err(Error::AlreadyRunning);
        }
        
        *running = true;
        drop(running);

        // Restart logic is similar to start, but simpler for now just fail if threads are gone
        // In a proper implementation, we'd restart threads.
        // For this demo, we'll just assume start() is called again or we re-use threads if they were paused (but we killed them in stop)
        // If pause just sets the flag, the threads loop might still be alive but sleeping? 
        // Our start/stop logic kills threads. So resume should basically be start().
        // But to avoid code duplication, let's just call start().
        // However, we hold the lock? No, we dropped it.
        self.start() 
    }

    pub fn is_running(&self) -> bool {
        *self.running.read().unwrap()
    }

    pub fn set_alert_handler<F>(&self, callback: F) -> Result<(), Error>
    where
        F: Fn(&Alert) + Send + Sync + 'static,
    {
        let mut callbacks = self.alert_callbacks.write().map_err(|_| Error::Internal)?;
        callbacks.push(Box::new(callback));
        Ok(())
    }

    pub fn subscribe_events<F>(&self, event_type: EventType, callback: F) -> Result<(), Error>
    where
        F: Fn(&Event) + Send + Sync + 'static,
    {
        let mut callbacks = self.event_callbacks.write().map_err(|_| Error::Internal)?;
        callbacks.entry(event_type).or_insert_with(Vec::new).push(Box::new(callback));
        Ok(())
    }

    pub fn watch_process_events(&self, flags: WatchFlags) -> Result<(), Error> {
        let mut watched = self.watched_flags.write().map_err(|_| Error::Internal)?;
        *watched |= flags;
        Ok(())
    }

    pub fn watch_network_events(&self, flags: WatchFlags) -> Result<(), Error> {
        let mut watched = self.watched_flags.write().map_err(|_| Error::Internal)?;
        *watched |= flags;
        Ok(())
    }

    pub fn watch_path(&self, path: &str, flags: WatchFlags) -> Result<(), Error> {
        let mut watched_paths = self.watched_paths.write().map_err(|_| Error::Internal)?;
        watched_paths.insert(path.to_string());
        let mut watched_flags = self.watched_flags.write().map_err(|_| Error::Internal)?;
        *watched_flags |= flags;
        Ok(())
    }

    pub fn get_events(&self, filter: Option<EventType>) -> Result<Vec<Event>, Error> {
        let events = self.events.read().map_err(|_| Error::Internal)?;
        let filtered_events = match filter {
            Some(filter_type) => events.iter()
                .filter(|event| event.event_type == filter_type)
                .cloned()
                .collect(),
            None => events.clone(),
        };
        Ok(filtered_events)
    }

    pub fn get_alerts(&self, severity_filter: Option<Severity>) -> Result<Vec<Alert>, Error> {
        let alerts = self.alerts.read().map_err(|_| Error::Internal)?;
        let filtered_alerts = match severity_filter {
            Some(min_severity) => alerts.iter()
                .filter(|alert| alert.severity >= min_severity)
                .cloned()
                .collect(), 
            None => alerts.clone(),
        };
        Ok(filtered_alerts)
    }

    pub fn acknowledge_alert(&self, alert_id: u64) -> Result<(), Error> {
        let mut alerts = self.alerts.write().map_err(|_| Error::Internal)?;
        if let Some(alert) = alerts.iter_mut().find(|a| a.alert_id == alert_id) {
            alert.acknowledged = true;
            Ok(())
        } else {
            Err(Error::Internal) // Alert not found
        }
    }

    pub fn get_stats(&self) -> Result<Stats, Error> {
        let stats = self.stats.read().map_err(|_| Error::Internal)?;
        Ok(stats.clone())
    }

    pub fn get_metrics(&self, start_time_ns: u64, end_time_ns: u64) -> Result<Metrics, Error> {
        let stats = self.stats.read().map_err(|_| Error::Internal)?;
        
        Ok(Metrics {
            timerange_start_ns: start_time_ns,
            timerange_end_ns: end_time_ns,
            process_create_count: stats.process_events,
            network_connect_count: stats.network_events,
            file_access_count: stats.filesystem_events,
            anomaly_count: stats.anomalies_detected,
            alert_count: stats.alerts_generated,
            cpu_usage_percent: self.read_cpu_usage_percent(),
            memory_usage_bytes: Self::read_memory_usage_bytes(),
        })
    }

    /// Computes system-wide CPU usage percent since the previous call by reading
    /// the aggregate `cpu` line in /proc/stat. Returns 0.0 on the first call (no
    /// prior sample to diff against) or if /proc/stat is unavailable/unparsable.
    fn read_cpu_usage_percent(&self) -> f64 {
        let Some((total, idle)) = Self::read_cpu_jiffies() else {
            return 0.0;
        };
        let now = std::time::Instant::now();

        let mut last = match self.last_cpu_sample.lock() {
            Ok(guard) => guard,
            Err(_) => return 0.0,
        };

        let percent = match *last {
            Some((prev_total, prev_idle, _)) if total > prev_total => {
                let total_delta = (total - prev_total) as f64;
                let idle_delta = idle.saturating_sub(prev_idle) as f64;
                ((total_delta - idle_delta) / total_delta * 100.0).clamp(0.0, 100.0)
            }
            _ => 0.0,
        };

        *last = Some((total, idle, now));
        percent
    }

    /// Reads the aggregate `cpu` line from /proc/stat and returns (total_jiffies, idle_jiffies).
    fn read_cpu_jiffies() -> Option<(u64, u64)> {
        let content = std::fs::read_to_string("/proc/stat").ok()?;
        let line = content.lines().find(|l| l.starts_with("cpu "))?;
        let fields: Vec<u64> = line
            .split_whitespace()
            .skip(1)
            .filter_map(|f| f.parse::<u64>().ok())
            .collect();

        // user, nice, system, idle, iowait, irq, softirq, steal, guest, guest_nice
        if fields.len() < 4 {
            return None;
        }
        let idle = fields[3] + fields.get(4).copied().unwrap_or(0); // idle + iowait
        let total: u64 = fields.iter().sum();
        Some((total, idle))
    }

    /// Reads system-wide memory usage (MemTotal - MemAvailable) in bytes from /proc/meminfo.
    fn read_memory_usage_bytes() -> u64 {
        let Ok(content) = std::fs::read_to_string("/proc/meminfo") else {
            return 0;
        };

        let mut mem_total_kb: Option<u64> = None;
        let mut mem_available_kb: Option<u64> = None;

        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                mem_total_kb = rest.trim().split_whitespace().next().and_then(|v| v.parse().ok());
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                mem_available_kb = rest.trim().split_whitespace().next().and_then(|v| v.parse().ok());
            }
        }

        match (mem_total_kb, mem_available_kb) {
            (Some(total), Some(available)) => total.saturating_sub(available) * 1024,
            _ => 0,
        }
    }

    /// Reads /proc/[pid]/stat to get process info
    /// Returns None if process doesn't exist
    fn read_proc_stat(&self, pid: i32) -> Option<(i32, String)> {
        let path = format!("/proc/{}/stat", pid);
        let content = std::fs::read_to_string(path).ok()?;
        
        // Parse format: pid (comm) state ppid ...
        let start_paren = content.find('(')?;
        let end_paren = content.rfind(')')?;
        
        if start_paren >= end_paren { return None; }
        
        let comm = &content[start_paren+1..end_paren];
        let rest = &content[end_paren+2..];
        let parts: Vec<&str> = rest.split_whitespace().collect();
        
        if parts.len() < 1 { return None; }
        let ppid = parts[1].parse::<i32>().ok()?;
        
        Some((ppid, comm.to_string()))
    }

    pub fn get_process_tree(&self, pid: i32) -> Result<Option<ProcessNode>, Error> {
        if let Some((ppid, name)) = self.read_proc_stat(pid) {
             // Get cmdline
             let cmdline = std::fs::read_to_string(format!("/proc/{}/cmdline", pid))
                .unwrap_or_default()
                .replace('\0', " ");

             let node = ProcessNode {
                pid,
                ppid,
                name,
                cmdline,
                start_time_ns: 0, // Simplified
                children: Vec::new(),
            };
            
            // In a full implementation, we would recursively find children.
            // But doing that by scanning all of /proc is expensive.
            // For now, we return just the node.
            
            Ok(Some(node))
        } else {
            Ok(None)
        }
    }

    // Helper to scan processes and record new ones
    fn scan_processes(&self) -> Result<(), Error> {
        let mut current_pids = HashSet::new();
        let mut new_pids = Vec::new();

        if let Ok(entries) = std::fs::read_dir("/proc") {
            for entry in entries {
                if let Ok(entry) = entry {
                    if let Ok(name) = entry.file_name().into_string() {
                        if let Ok(pid) = name.parse::<i32>() {
                            current_pids.insert(pid);
                        }
                    }
                }
            }
        }

        {
            let mut known = self.known_pids.write().map_err(|_| Error::Internal)?;
            
            // Detect new processes
            for pid in &current_pids {
                if !known.contains(pid) {
                    new_pids.push(*pid);
                    known.insert(*pid);
                }
            }

            // Detect exited processes (optional optimization: don't iterate if not needed)
            // To detect exits, we need to find items in known that are NOT in current.
            // But we must be careful about short-lived processes that we missed entirely?
            // No, we only track what we saw.
            // Removing exited PIDs:
            known.retain(|pid| {
                let keep = current_pids.contains(pid);
                if !keep {
                    // Process exited
                    // We can't record the event here easily because we're holding the lock?
                    // No, record_event takes locks too. But different locks.
                    // It's safe to call record_event if it doesn't lock known_pids.
                    // record_event locks events, stats, callbacks.
                    // So we should be careful about lock ordering if callbacks call scan_processes?
                    // Callbacks shouldn't call scan_processes.
                    // However, to be safe, let's collect exited PIDs and process later.
                }
                keep
            });
        }
        
        // Handle new PIDs
        for pid in new_pids {
            if let Some((_ppid, name)) = self.read_proc_stat(pid) {
                let event = Event {
                    event_type: EventType::ProcessCreate,
                    timestamp_ns: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64,
                    pid,
                    tid: pid,
                    uid: 0, // In a real impl we'd read this from status
                    gid: 0,
                    process_name: name,
                    details: "Process detected".to_string(),
                    extra_data: None,
                };
                let _ = self.record_event(event);
            }
        }
        
        // We didn't track exited PIDs above to simplify locking. 
        // If we want to track exits:
        // 1. Get read lock on known.
        // 2. Compute diff.
        // 3. Drop lock.
        // 4. Emit events.
        // 5. Get write lock and update.
        // But the list changes.
        // The current implementation just adds new ones. 
        // Let's stick to adding new ones for stability and to avoid "ProcessExit" for processes that were just not scanned yet in the very first run.
        // (Actually first run adds everything).
        
        Ok(())
    }

    pub fn get_connections(&self) -> Result<Vec<Connection>, Error> {
        let connections = self.connections.read().map_err(|_| Error::Internal)?;
        Ok(connections.clone())
    }

    pub fn get_file_access(&self, path: &str) -> Result<Vec<AccessLog>, Error> {
        let logs = self.file_access_logs.read().map_err(|_| Error::Internal)?;
        Ok(logs.get(path).cloned().unwrap_or_default())
    }

    pub fn load_model(&self, _model_path: &str) -> Result<(), Error> {
        Ok(())
    }

    pub fn train_model(&self, _training_data: &[u8], _output_path: &str) -> Result<(), Error> {
        Ok(())
    }

    pub fn set_baseline(&self, _baseline_data: &[u8]) -> Result<(), Error> {
        Ok(())
    }

    pub fn export_metrics(&self, format: &str) -> Result<String, Error> {
        let stats = self.stats.read().map_err(|_| Error::Internal)?;
        
        match format {
            "json" => {
                let json = format!(
                    r#"{{\"total_events\": {}, \"process_events\": {}, \"network_events\": {}, \"filesystem_events\": {}, \"syscall_events\": {}, \"anomalies_detected\": {}, \"alerts_generated\": {}, \"events_dropped\": {}, \"avg_processing_latency_us\": {}}}"#,                    stats.total_events,
                    stats.process_events,
                    stats.network_events,
                    stats.filesystem_events,
                    stats.syscall_events,
                    stats.anomalies_detected,
                    stats.alerts_generated,
                    stats.events_dropped,
                    stats.avg_processing_latency_us
                );
                Ok(json)
            },
            "prometheus" => {
                let prometheus = format!(
                    "# HELP secmon_total_events Total events monitored\n# TYPE secmon_total_events counter\nsecmon_total_events {}\n# HELP secmon_process_events Process events\n# TYPE secmon_process_events counter\nsecmon_process_events {}\n",
                    stats.total_events,
                    stats.process_events
                );
                Ok(prometheus)
            },
            "csv" => {
                let csv = format!(
                    "total_events,process_events,network_events,filesystem_events,syscall_events,anomalies_detected,alerts_generated,events_dropped,avg_processing_latency_us\n{},{},{},{},{},{},{},{},{}",
                    stats.total_events,
                    stats.process_events,
                    stats.network_events,
                    stats.filesystem_events,
                    stats.syscall_events,
                    stats.anomalies_detected,
                    stats.alerts_generated,
                    stats.events_dropped,
                    stats.avg_processing_latency_us
                );
                Ok(csv)
            },
            _ => Err(Error::NotSupported),
        }
    }

    /// Generate an alert based on an event
    pub fn generate_alert(&self, severity: Severity, title: &str, message: &str, event: Option<Event>) -> Result<u64, Error> {
        let alert_id = {
            let mut next_id = self.next_alert_id.lock().map_err(|_| Error::Internal)?;
            let id = *next_id;
            *next_id += 1;
            id
        };

        let alert = Alert {
            alert_id,
            severity,
            timestamp_ns: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64,
            title: title.to_string(),
            message: message.to_string(),
            category: "security".to_string(),
            related_pid: event.as_ref().map(|e| e.pid).unwrap_or(0),
            related_process: event.as_ref().map(|e| e.process_name.clone()).unwrap_or_else(|| "unknown".to_string()),
            triggering_event: event,
            confidence: 0.8, // Default confidence
            acknowledged: false,
        };

        // Add alert to the collection
        {
            let mut alerts = self.alerts.write().map_err(|_| Error::Internal)?;
            alerts.push(alert.clone());
        }

        // Update stats
        {
            let mut stats = self.stats.write().map_err(|_| Error::Internal)?;
            stats.alerts_generated += 1;
        }

        // Call alert callbacks
        {
            let callbacks = self.alert_callbacks.read().map_err(|_| Error::Internal)?;
            for callback in callbacks.iter() {
                callback(&alert);
            }
        }

        Ok(alert_id)
    }

    /// Record an event
    pub fn record_event(&self, event: Event) -> Result<(), Error> {
        // Add event to the collection
        {
            let mut events = self.events.write().map_err(|_| Error::Internal)?;
            events.push(event.clone());
        }

        // Update stats
        {
            let mut stats = self.stats.write().map_err(|_| Error::Internal)?;
            stats.total_events += 1;
            match event.event_type {
                EventType::ProcessCreate | EventType::ProcessExec | EventType::ProcessExit => {
                    stats.process_events += 1;
                }
                EventType::NetworkConnect | EventType::NetworkListen | EventType::NetworkSend | EventType::NetworkRecv => {
                    stats.network_events += 1;
                }
                EventType::FileOpen | EventType::FileRead | EventType::FileWrite | EventType::FileClose => {
                    stats.filesystem_events += 1;
                }
                EventType::Syscall => {
                    stats.syscall_events += 1;
                }
                _ => {} // Other events
            }
        }

        // Call event callbacks
        {
            let callbacks = self.event_callbacks.read().map_err(|_| Error::Internal)?;
            if let Some(callback_list) = callbacks.get(&event.event_type) {
                for callback in callback_list {
                    callback(&event);
                }
            }
        }

        Ok(())
    }
}

// impl Drop removed to allow cloning without stopping the service.
// Users must call stop() explicitly or rely on process termination.
/*
impl Drop for SecurityMonitor {
    fn drop(&mut self) {
        if *self.running.read().unwrap() {
            let _ = self.stop();
        }
    }
}
*/

impl EventType {
    pub fn as_str(&self) -> &str {
        match self {
            EventType::ProcessCreate => "PROCESS_CREATE",
            EventType::ProcessExec => "PROCESS_EXEC",
            EventType::ProcessExit => "PROCESS_EXIT",
            EventType::NetworkConnect => "NETWORK_CONNECT",
            EventType::NetworkListen => "NETWORK_LISTEN",
            EventType::NetworkSend => "NETWORK_SEND",
            EventType::NetworkRecv => "NETWORK_RECV",
            EventType::FileOpen => "FILE_OPEN",
            EventType::FileRead => "FILE_READ",
            EventType::FileWrite => "FILE_WRITE",
            EventType::FileClose => "FILE_CLOSE",
            EventType::Syscall => "SYSCALL",
            EventType::PolicyViolation => "POLICY_VIOLATION",
            EventType::CapabilityChange => "CAPABILITY_CHANGE",
            EventType::Anomaly => "ANOMALY",
            EventType::Custom => "CUSTOM",
        }
    }
}

impl Severity {
    pub fn as_str(&self) -> &str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
}

impl Error {
    pub fn as_str(&self) -> &str {
        match self {
            Error::InvalidConfig => "Invalid configuration",
            Error::AlreadyRunning => "Monitoring already running",
            Error::NotRunning => "Monitoring not running",
            Error::PermissionDenied => "Permission denied",
            Error::NotSupported => "Operation not supported",
            Error::ModelLoadFailed => "Model load failed",
            Error::Internal => "Internal error",
            Error::IoError(_) => "IO error",
        }
    }
}

pub fn version() -> String {
    format!("{}.{}.{}", VERSION_MAJOR, VERSION_MINOR, VERSION_PATCH)
}

pub fn ebpf_supported() -> bool {
    // In a real implementation, this would check if eBPF is supported
    // For now, return false as it requires kernel support
    false
}