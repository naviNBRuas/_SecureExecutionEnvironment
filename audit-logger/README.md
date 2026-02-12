# Audit Logger

**Comprehensive Audit Trail System**

A tamper-proof audit logging system providing structured event logging, integrity verification, and querying capabilities.

## Overview

`audit-logger` provides enterprise-grade audit logging with cryptographic integrity checks (hash chaining), structured JSON output, and automatic log rotation. It is designed for security-critical applications requiring non-repudiation and auditability.

## Features

- **Tamper-Proof Logging**: Cryptographic hash chains using SHA-256.
- **Structured Events**: JSON format for easy parsing and SIEM integration.
- **Log Rotation**: Automatic rotation based on file size.
- **Integrity Verification**: Built-in tool to verify the cryptographic chain of the log file.
- **Query Interface**: programmatic API to filter and search logs.
- **Thread Safe**: Safe for concurrent use across threads.

## Quick Start (Rust)

Add to your `Cargo.toml`:

```toml
[dependencies]
audit_logger = { path = "." } # Or version from registry
```

Usage example:

```rust
use audit_logger::{AuditContext, AuditConfig, AuditEventType};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Create and configure the context
    let mut context = AuditContext::new()?;
    
    let config = AuditConfig {
        output_path: Some("audit.log".to_string()),
        enable_hash_chain: true,
        max_file_size: 10 * 1024 * 1024, // 10 MB
        ..AuditConfig::default()
    };
    
    context.set_config(config)?;
    
    // 2. Log events
    context.log_event(AuditEventType::UserLogin, "User 'admin' logged in")?;
    context.log_event(AuditEventType::FileAccess, "Accessed /etc/shadow")?;
    
    // 3. Log custom events with details
    context.log_custom(
        Some("security"), 
        "Suspicious activity detected", 
        Some(r#"{"severity": "high", "source_ip": "192.168.1.100"}"#)
    )?;

    // 4. Verify integrity later
    let valid = context.verify_integrity("audit.log")?;
    if valid {
        println!("Log integrity verified.");
    } else {
        println!("Log integrity compromised!");
    }
    
    Ok(())
}
```

## Configuration

The `AuditConfig` struct allows customizing:
- `output_path`: Path to the log file.
- `enable_hash_chain`: Enable/disable cryptographic linking of events.
- `max_file_size`: Size in bytes before rotation occurs.

## Architecture

The logger uses `SHA-256` to compute a hash of each event, including the hash of the previous event. This creates a blockchain-like structure where any modification to a past event invalidates the hashes of all subsequent events.

## License

Apache-2.0

## Standalone Installation

```bash
git submodule add https://github.com/navinBRuas/_SecureExecutionEnvironment.git vendor/secure-execution
```

Use `vendor/secure-execution/audit-logger` for local builds and integration.

## Usage

Follow the Rust example above and refer to module source for API details.

## Configuration

Configure the logger via `AuditConfig` (output path, hash chaining, rotation).

## Version

Current version: **0.1.0** (see `VERSION.md`).

## Changelog

See `CHANGELOG.md` for release history.