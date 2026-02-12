//! Network traffic filtering and firewall
//! Provides packet filtering and network security controls

pub mod rules;
pub mod stats;
pub mod errors;
pub mod engine;
pub mod c_api;

pub use rules::{FirewallRule, FirewallAction, Protocol, TrafficDirection};
pub use stats::FirewallStats;
pub use errors::FirewallError;
pub use engine::NetworkFirewall;
pub use c_api::*;

/// Convenience function to create a new firewall
pub fn create_firewall() -> Result<NetworkFirewall, FirewallError> {
    NetworkFirewall::new()
}

/// Get the version of the network firewall
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
