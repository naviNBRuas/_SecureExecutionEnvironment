use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use parking_lot::RwLock;

use pnet::packet::ethernet::EthernetPacket;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::tcp::TcpPacket;
use pnet::packet::udp::UdpPacket;
use pnet::packet::Packet;

use crate::errors::FirewallError;
use crate::rules::{FirewallAction, FirewallRule, Protocol};
use crate::stats::FirewallStats;

// Simple structure to track connections
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct ConnectionKey {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    protocol: Protocol,
}

#[derive(Debug, Clone)]
struct ConnectionState {
    #[allow(dead_code)]
    created_at: u64,
    last_seen: u64,
    // Could add state (SYN_SENT, ESTABLISHED) here
}

/// Main firewall structure
pub struct NetworkFirewall {
    rules: Arc<RwLock<Vec<FirewallRule>>>,
    interfaces: Arc<RwLock<Vec<String>>>,
    stats: Arc<RwLock<FirewallStats>>,
    enabled: Arc<RwLock<bool>>,
    connections: Arc<RwLock<HashMap<ConnectionKey, ConnectionState>>>,
}

impl NetworkFirewall {
    /// Create a new network firewall
    pub fn new() -> Result<Self, FirewallError> {
        Ok(Self {
            rules: Arc::new(RwLock::new(Vec::new())),
            interfaces: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(RwLock::new(FirewallStats::default())),
            enabled: Arc::new(RwLock::new(true)),
            connections: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Add a new rule to the firewall
    pub fn add_rule(&self, rule: FirewallRule) -> Result<(), FirewallError> {
        let mut rules = self.rules.write();
        rules.push(rule);
        
        // Sort by priority (lower number = higher priority)
        rules.sort_by(|a, b| a.priority.cmp(&b.priority));
        
        // Update stats
        let mut stats = self.stats.write();
        stats.active_rules = rules.len();
        
        Ok(())
    }

    /// Remove a rule by ID
    pub fn remove_rule(&self, rule_id: &str) -> Result<(), FirewallError> {
        let mut rules = self.rules.write();
        let initial_len = rules.len();
        rules.retain(|rule| rule.id != rule_id);
        
        if rules.len() == initial_len {
            return Err(FirewallError::RuleNotFound);
        }
        
        // Update stats
        let mut stats = self.stats.write();
        stats.active_rules = rules.len();
        
        Ok(())
    }

    /// Get a rule by ID
    pub fn get_rule(&self, rule_id: &str) -> Option<FirewallRule> {
        let rules = self.rules.read();
        rules.iter().find(|rule| rule.id == rule_id).cloned()
    }

    /// List all rules
    pub fn list_rules(&self) -> Vec<FirewallRule> {
        let rules = self.rules.read();
        rules.clone()
    }

    /// Enable the firewall
    pub fn enable(&self) -> Result<(), FirewallError> {
        let mut enabled = self.enabled.write();
        *enabled = true;
        Ok(())
    }

    /// Disable the firewall
    pub fn disable(&self) -> Result<(), FirewallError> {
        let mut enabled = self.enabled.write();
        *enabled = false;
        Ok(())
    }

    /// Check if firewall is enabled
    pub fn is_enabled(&self) -> bool {
        *self.enabled.read()
    }

    /// Process a packet against the firewall rules
    pub fn process_packet(&self, packet_data: &[u8]) -> Result<FirewallAction, FirewallError> {
        if !self.is_enabled() {
            return Ok(FirewallAction::Allow);
        }

        // Update packet count in stats
        {
            let mut stats = self.stats.write();
            stats.packets_processed += 1;
        }

        // Parse the Ethernet frame
        if let Some(eth_packet) = EthernetPacket::new(packet_data) {
            // Parse IP packet
            if let Some(ip_packet) = Ipv4Packet::new(eth_packet.payload()) {
                let src_ip = IpAddr::V4(ip_packet.get_source());
                let dst_ip = IpAddr::V4(ip_packet.get_destination());
                let protocol = Protocol::from(ip_packet.get_next_level_protocol());

                if protocol == Protocol::Tcp {
                    if let Some(tcp_packet) = TcpPacket::new(ip_packet.payload()) {
                        let src_port = tcp_packet.get_source();
                        let dst_port = tcp_packet.get_destination();
                        
                        self.track_connection(src_ip, dst_ip, src_port, dst_port, protocol);

                        let action = self.evaluate_rules(src_ip, dst_ip, Some(src_port), Some(dst_port), protocol);
                        self.update_stats_for_action(action);
                        return Ok(action);
                    }
                } else if protocol == Protocol::Udp {
                    if let Some(udp_packet) = UdpPacket::new(ip_packet.payload()) {
                        let src_port = udp_packet.get_source();
                        let dst_port = udp_packet.get_destination();
                        
                        self.track_connection(src_ip, dst_ip, src_port, dst_port, protocol);

                        let action = self.evaluate_rules(src_ip, dst_ip, Some(src_port), Some(dst_port), protocol);
                        self.update_stats_for_action(action);
                        return Ok(action);
                    }
                } else {
                    // ICMP or others without ports
                    let action = self.evaluate_rules(src_ip, dst_ip, None, None, protocol);
                    self.update_stats_for_action(action);
                    return Ok(action);
                }
            }
        }

        // If packet couldn't be parsed, deny by default
        self.update_stats_for_action(FirewallAction::Deny);
        Ok(FirewallAction::Deny)
    }

    fn track_connection(&self, src_ip: IpAddr, dst_ip: IpAddr, src_port: u16, dst_port: u16, protocol: Protocol) {
        let key = ConnectionKey {
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
        };
        
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let mut connections = self.connections.write();
        
        connections.entry(key)
            .and_modify(|state| state.last_seen = now)
            .or_insert(ConnectionState {
                created_at: now,
                last_seen: now,
            });
            
        // Clean up old connections occasionally? 
        // For now, let's just update the count in stats
        let count = connections.len() as u32;
        drop(connections); // Release lock before getting stats lock
        
        let mut stats = self.stats.write();
        stats.connections_tracked = count;
    }

    /// Evaluate packet against rules
    fn evaluate_rules(
        &self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: Option<u16>,
        dst_port: Option<u16>,
        protocol: Protocol,
    ) -> FirewallAction {
        let rules = self.rules.read();
        
        for rule in rules.iter() {
            if !rule.enabled {
                continue;
            }

            // Check if rule is expired
            if let Some(expiry) = rule.expires_at {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                if now > expiry {
                    continue;
                }
            }

            // Check if rule matches the packet
            if self.rule_matches(rule, src_ip, dst_ip, src_port, dst_port, protocol) {
                return rule.action.clone();
            }
        }

        // Default action if no rules match
        FirewallAction::Allow
    }

    /// Check if a rule matches the given parameters
    fn rule_matches(
        &self,
        rule: &FirewallRule,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: Option<u16>,
        dst_port: Option<u16>,
        protocol: Protocol,
    ) -> bool {
        // Check IP addresses
        if let Some(rule_src_ip) = rule.source_ip {
            if rule_src_ip != src_ip {
                return false;
            }
        }

        if let Some(rule_dst_ip) = rule.dest_ip {
            if rule_dst_ip != dst_ip {
                return false;
            }
        }

        // Check ports
        if let Some(rule_src_port) = rule.source_port {
            if let Some(pkt_src_port) = src_port {
                if rule_src_port != pkt_src_port {
                    return false;
                }
            } else {
                return false; // Rule specifies port but packet doesn't have one
            }
        }

        if let Some(rule_dst_port) = rule.dest_port {
            if let Some(pkt_dst_port) = dst_port {
                if rule_dst_port != pkt_dst_port {
                    return false;
                }
            } else {
                return false; // Rule specifies port but packet doesn't have one
            }
        }

        // Check protocol
        if let Some(rule_protocol) = rule.protocol {
            if rule_protocol != protocol {
                return false;
            }
        }
        
        // Check Direction (simplistic view)
        // If we are just a library, we don't know "Incoming" vs "Outgoing" context easily unless passed in.
        // The original code assumed bidirectional for everything mostly.
        // We will assume "Bidirectional" or match if direction matches.
        // For now, ignoring direction check as it requires interface context not passed in process_packet.
        
        true
    }

    /// Update statistics based on action
    fn update_stats_for_action(&self, action: FirewallAction) {
        let mut stats = self.stats.write();
        match action {
            FirewallAction::Allow => stats.packets_allowed += 1,
            FirewallAction::Deny => stats.packets_blocked += 1,
            _ => {} // Other actions don't affect counters
        }
    }

    /// Get firewall statistics
    pub fn get_stats(&self) -> FirewallStats {
        let stats = self.stats.read();
        stats.clone()
    }

    /// Reset firewall statistics
    pub fn reset_stats(&self) -> Result<(), FirewallError> {
        let mut stats = self.stats.write();
        *stats = FirewallStats::default();
        Ok(())
    }

    /// Add an interface to monitor
    pub fn add_interface(&self, interface_name: &str) -> Result<(), FirewallError> {
        let mut interfaces = self.interfaces.write();
        if !interfaces.contains(&interface_name.to_string()) {
            interfaces.push(interface_name.to_string());
        }
        Ok(())
    }

    /// List monitored interfaces
    pub fn list_interfaces(&self) -> Vec<String> {
        let interfaces = self.interfaces.read();
        interfaces.clone()
    }
}
