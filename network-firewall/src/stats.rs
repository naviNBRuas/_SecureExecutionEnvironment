use std::time::SystemTime;

/// Firewall statistics
#[derive(Debug, Clone)]
#[repr(C)]
pub struct FirewallStats {
    pub packets_processed: u64,
    pub packets_allowed: u64,
    pub packets_blocked: u64,
    pub connections_tracked: u32,
    pub active_rules: usize,
    pub timestamp: u64,
}

impl Default for FirewallStats {
    fn default() -> Self {
        Self {
            packets_processed: 0,
            packets_allowed: 0,
            packets_blocked: 0,
            connections_tracked: 0,
            active_rules: 0,
            timestamp: SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        }
    }
}
