# Network Firewall

**Network Policy Enforcement Layer**

A robust, userspace network firewall library written in Rust, providing packet filtering, connection tracking, and statistics. It offers both a safe Rust API and a C-compatible FFI interface.

## Features

- **Packet Filtering**: Filter based on Source/Dest IP, Ports, and Protocol (TCP/UDP/ICMP).
- **Connection Tracking**: Tracks active 5-tuple flows.
- **Statistics**: detailed counters for processed, allowed, and blocked packets.
- **Thread Safe**: Designed for concurrent access.
- **C API**: Easy integration with C/C++ applications.

## Rust Usage

Add to `Cargo.toml`:
```toml
[dependencies]
network-firewall = { path = "." }
```

```rust
use network_firewall::{NetworkFirewall, FirewallRule, FirewallAction, Protocol, TrafficDirection};
use std::net::IpAddr;

fn main() {
    let firewall = NetworkFirewall::new().unwrap();

    // Allow HTTP
    let rule = FirewallRule::new(
        "allow-http",
        "Allow HTTP Traffic",
        None, // Any Source IP
        None, // Any Dest IP
        None, // Any Source Port
        Some(80), // Dest Port 80
        Some(Protocol::Tcp),
        TrafficDirection::Bidirectional,
        FirewallAction::Allow,
    );

    firewall.add_rule(rule).unwrap();

    // Process a packet (byte slice)
    // let action = firewall.process_packet(&packet_data).unwrap();
}
```

## C Usage

Include the header:
```c
#include "network-firewall/firewall.h"

int main() {
    netfw_context_t *fw = netfw_new();
    
    // Add rule: ID, SrcIP, DstIP, SrcPort, DstPort, Proto, Action
    // Allow TCP Port 80
    netfw_add_rule_simple(fw, "allow-http", NULL, NULL, 0, 80, 1, 0);
    
    // Process packet
    // int result = netfw_process_packet(fw, data, len);
    
    netfw_free(fw);
    return 0;
}
```

## License

Apache-2.0

## Standalone Installation

```bash
git submodule add https://github.com/navinBRuas/_SecureExecutionEnvironment.git vendor/secure-execution
```

Use `vendor/secure-execution/network-firewall` for local builds and integration.

## Usage

Follow the Rust and C examples above and module headers for full API details.

## Configuration

Configure firewall rules, actions, and tracking via `FirewallRule` and related
configuration structures.

## Version

Current version: **0.1.0** (see `VERSION.md`).

## Changelog

See `CHANGELOG.md` for release history.