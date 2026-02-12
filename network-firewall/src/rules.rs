use std::net::{IpAddr, SocketAddr};
use std::time::SystemTime;
use pnet::packet::ip::IpNextHeaderProtocol;

/// Action to take on matching packets
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub enum FirewallAction {
    Allow,
    Deny,
    Log,
    Redirect(SocketAddr),
}

/// Direction of traffic
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub enum TrafficDirection {
    Incoming,
    Outgoing,
    Bidirectional,
}

/// Protocol types
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(C)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Any,
}

impl From<pnet::packet::ip::IpNextHeaderProtocol> for Protocol {
    fn from(proto: IpNextHeaderProtocol) -> Self {
        match proto.0 {
            1 => Protocol::Icmp,
            6 => Protocol::Tcp,
            17 => Protocol::Udp,
            _ => Protocol::Any,
        }
    }
}

/// Firewall rule structure
#[derive(Debug, Clone, PartialEq)]
pub struct FirewallRule {
    pub id: String,
    pub name: String,
    pub description: String,
    pub source_ip: Option<IpAddr>,
    pub dest_ip: Option<IpAddr>,
    pub source_port: Option<u16>,
    pub dest_port: Option<u16>,
    pub protocol: Option<Protocol>,
    pub direction: TrafficDirection,
    pub action: FirewallAction,
    pub priority: u32, // Lower number = higher priority
    pub enabled: bool,
    pub created_at: u64,
    pub expires_at: Option<u64>,
}

impl FirewallRule {
    pub fn new(
        id: &str,
        name: &str,
        source_ip: Option<IpAddr>,
        dest_ip: Option<IpAddr>,
        source_port: Option<u16>,
        dest_port: Option<u16>,
        protocol: Option<Protocol>,
        direction: TrafficDirection,
        action: FirewallAction,
    ) -> Self {
        Self {
            id: id.to_string(),
            name: name.to_string(),
            description: String::new(),
            source_ip,
            dest_ip,
            source_port,
            dest_port,
            protocol,
            direction,
            action,
            priority: 100,
            enabled: true,
            created_at: SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            expires_at: None,
        }
    }
}
