use network_firewall::{NetworkFirewall, FirewallRule, FirewallAction, Protocol, TrafficDirection};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn test_firewall_creation() {
    let result = NetworkFirewall::new();
    assert!(result.is_ok());
    
    let firewall = result.unwrap();
    assert!(firewall.is_enabled());
}

#[test]
fn test_rule_management() {
    let firewall = NetworkFirewall::new().unwrap();
    
    // Create a rule
    let rule = FirewallRule::new(
        "test-rule",
        "Test Rule",
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
        Some(80),
        Some(8080),
        Some(Protocol::Tcp),
        TrafficDirection::Bidirectional,
        FirewallAction::Allow,
    );
    
    // Add the rule
    let result = firewall.add_rule(rule);
    assert!(result.is_ok());
    
    // List rules
    let rules = firewall.list_rules();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id, "test-rule");
    
    // Get specific rule
    let retrieved_rule = firewall.get_rule("test-rule");
    assert!(retrieved_rule.is_some());
    assert_eq!(retrieved_rule.unwrap().name, "Test Rule");
    
    // Remove the rule
    let result = firewall.remove_rule("test-rule");
    assert!(result.is_ok());
    
    // Verify rule is gone
    let rules_after = firewall.list_rules();
    assert_eq!(rules_after.len(), 0);
}

#[test]
fn test_firewall_enable_disable() {
    let firewall = NetworkFirewall::new().unwrap();
    
    // Initially enabled
    assert!(firewall.is_enabled());
    
    // Disable
    firewall.disable().unwrap();
    assert!(!firewall.is_enabled());
    
    // Enable
    firewall.enable().unwrap();
    assert!(firewall.is_enabled());
}

#[test]
fn test_statistics() {
    let firewall = NetworkFirewall::new().unwrap();
    
    let stats = firewall.get_stats();
    assert_eq!(stats.packets_processed, 0);
    assert_eq!(stats.packets_allowed, 0);
    assert_eq!(stats.packets_blocked, 0);
    
    // Reset stats
    firewall.reset_stats().unwrap();
    let new_stats = firewall.get_stats();
    assert_eq!(new_stats.packets_processed, 0);
}

#[test]
fn test_version() {
    assert!(!network_firewall::version().is_empty());
}
