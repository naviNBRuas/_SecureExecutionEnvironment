# Capability-Based Security

**Fine-Grained Privilege Management**

A comprehensive library implementing capability-based security models for least-privilege execution on Linux systems. Provides mechanisms for granting and revoking specific capabilities without requiring full root privileges.

## Overview

`capability-based-security` enables fine-grained privilege control using Linux capabilities. Instead of running processes as root or unprivileged users, this library allows you to grant exactly the privileges needed for specific operations, following the principle of least privilege.

## Features

### Core Capabilities

- **Capability Set Management**: Control permitted, effective, inheritable, bounding, and ambient capability sets
- **Privilege Dropping**: Safely drop privileges after initialization
- **Capability Inheritance**: Configure capability inheritance for child processes
- **File Capabilities**: Manage filesystem-based capabilities (getcap/setcap)
- **Ambient Capabilities**: Modern capability inheritance across execve()
- **Securebits**: Control capability security flags

### Advanced Features

- **Capability Templates**: Pre-configured capability sets for common use cases
- **Dynamic Adjustment**: Modify capabilities at runtime
- **Capability Auditing**: Track and log capability usage
- **Namespace Integration**: Work with user namespaces
- **Capability Probing**: Check available capabilities
- **Violation Detection**: Detect attempts to exceed granted capabilities

## Architecture

```
┌─────────────────────────────────────────────┐
│         Application Layer                   │
│  (Your code using capability-based-security)│
└─────────────────┬───────────────────────────┘
                  │
┌─────────────────▼───────────────────────────┐
│     Capability Management API               │
│  - CapabilitySet                            │
│  - CapabilityManager                        │
│  - CapabilityTemplate                       │
└─────────────────┬───────────────────────────┘
                  │
┌─────────────────▼───────────────────────────┐
│     Capability Operations                   │
│  - Set Manipulation                         │
│  - Privilege Control                        │
│  - Inheritance Management                   │
└─────────────────┬───────────────────────────┘
                  │
┌─────────────────▼───────────────────────────┐
│      Linux Capability Interface             │
│  - capget/capset syscalls                   │
│  - libcap library                           │
│  - prctl(PR_SET_SECUREBITS)                 │
└─────────────────────────────────────────────┘
```

## Linux Capabilities Overview

Linux capabilities divide root privileges into distinct units:

| Capability | Description |
|------------|-------------|
| `CAP_CHOWN` | Change file ownership |
| `CAP_DAC_OVERRIDE` | Bypass file permission checks |
| `CAP_FOWNER` | Bypass permission checks on operations that normally require filesystem UID |
| `CAP_FSETID` | Don't clear set-user-ID and set-group-ID mode bits |
| `CAP_KILL` | Bypass permission checks for sending signals |
| `CAP_SETGID` | Make arbitrary manipulations of process GIDs |
| `CAP_SETUID` | Make arbitrary manipulations of process UIDs |
| `CAP_NET_BIND_SERVICE` | Bind to ports < 1024 |
| `CAP_NET_RAW` | Use RAW and PACKET sockets |
| `CAP_SYS_ADMIN` | Wide range of system administration operations |
| `CAP_SYS_PTRACE` | Trace arbitrary processes using ptrace() |
| `CAP_SYS_TIME` | Set system clock |
| ... and more | See capabilities(7) man page |

## Installation

### As a Git Submodule

```bash
git submodule add https://github.com/navinBRuas/_SecureExecutionEnvironment.git vendor/secure-execution
cd vendor/secure-execution/capability-based-security
make
```

### As a System Library

```bash
make install PREFIX=/usr/local
```

## Quick Start

### Basic Example (C)

```c
#include <capability-based-security/caps.h>

int main() {
    // Create a capability set
    cap_set_t *caps = cap_set_new();
    
    // Add specific capabilities
    cap_set_add(caps, CAP_NET_BIND_SERVICE);  // Bind to privileged ports
    cap_set_add(caps, CAP_NET_RAW);           // Raw socket access
    
    // Apply capabilities (requires running as root initially)
    if (cap_set_apply(caps) != 0) {
        fprintf(stderr, "Failed to apply capabilities\n");
        return 1;
    }
    
    // Drop all other privileges
    if (cap_drop_all_except(caps) != 0) {
        fprintf(stderr, "Failed to drop privileges\n");
        return 1;
    }
    
    // Now running with only specified capabilities
    printf("Running with limited capabilities\n");
    
    // Clean up
    cap_set_free(caps);
    
    return 0;
}
```

### Using Templates

```c
#include <capability-based-security/caps.h>

int main() {
    // Use a pre-defined template for web servers
    cap_set_t *caps = cap_template_load("web-server");
    
    // Apply the template
    cap_set_apply(caps);
    
    // Start web server with minimal privileges
    start_web_server();
    
    cap_set_free(caps);
    return 0;
}
```

### Python Bindings

```python
from capability_based_security import CapabilitySet, Capability

# Create capability set
caps = CapabilitySet()

# Add capabilities
caps.add(Capability.NET_BIND_SERVICE)
caps.add(Capability.NET_RAW)

# Apply to current process
caps.apply()

# Drop all other privileges
caps.drop_all_except()
```

## API Reference

### Capability Set Management

#### `cap_set_new()`
Create a new empty capability set.

#### `cap_set_add(caps, capability)`
Add a capability to the set.

#### `cap_set_remove(caps, capability)`
Remove a capability from the set.

#### `cap_set_clear(caps)`
Clear all capabilities from the set.

#### `cap_set_has(caps, capability)`
Check if a capability is in the set.

### Application

#### `cap_set_apply(caps)`
Apply capabilities to the current process.

#### `cap_set_apply_effective(caps)`
Set effective capabilities only.

#### `cap_set_apply_permitted(caps)`
Set permitted capabilities only.

#### `cap_set_apply_inheritable(caps)`
Set inheritable capabilities.

#### `cap_set_apply_ambient(caps)`
Set ambient capabilities (kernel 4.3+).

### Privilege Management

#### `cap_drop_all()`
Drop all capabilities completely.

#### `cap_drop_all_except(caps)`
Drop all capabilities except those in the set.

#### `cap_drop_bound_set(capability)`
Remove capability from bounding set.

#### `cap_set_securebits(flags)`
Configure capability security flags.

### File Capabilities

#### `cap_file_get(path)`
Get capabilities attached to a file.

#### `cap_file_set(path, caps)`
Set capabilities on a file.

#### `cap_file_remove(path)`
Remove capabilities from a file.

### Templates

#### `cap_template_load(name)`
Load a pre-defined capability template.

Available templates:
- `web-server`: Capabilities for web servers
- `database`: Capabilities for database servers
- `network-service`: General network service capabilities
- `monitoring`: System monitoring capabilities
- `backup`: Backup service capabilities

#### `cap_template_list()`
List all available templates.

### Introspection

#### `cap_get_current()`
Get current process capabilities.

#### `cap_get_proc(pid)`
Get capabilities of a process.

#### `cap_is_supported(capability)`
Check if a capability is supported on this system.

#### `cap_to_name(capability)`
Convert capability value to name string.

#### `cap_from_name(name)`
Convert capability name to value.

## Usage Examples

### Web Server with Minimal Privileges

```c
#include <capability-based-security/caps.h>
#include <unistd.h>
#include <stdio.h>

int main() {
    // Start as root, then drop privileges
    
    // Create capability set
    cap_set_t *caps = cap_set_new();
    cap_set_add(caps, CAP_NET_BIND_SERVICE);  // Bind to port 80/443
    
    // Apply capabilities
    cap_set_apply(caps);
    
    // Drop to unprivileged user
    setgid(33);  // www-data
    setuid(33);  // www-data
    
    // Drop all remaining privileges except what we granted
    cap_drop_all_except(caps);
    
    // Now can bind to privileged ports but nothing else
    // Start web server...
    
    cap_set_free(caps);
    return 0;
}
```

### Backup Service

```c
#include <capability-based-security/caps.h>

int main() {
    // Load backup template
    cap_set_t *caps = cap_template_load("backup");
    
    // Template includes:
    // - CAP_DAC_READ_SEARCH: Read any file
    // - CAP_FOWNER: Override file permissions
    // - CAP_CHOWN: Change ownership if needed
    
    cap_set_apply(caps);
    
    // Run backup operations with necessary privileges
    perform_backup("/var/backups");
    
    cap_set_free(caps);
    return 0;
}
```

### Dynamic Capability Adjustment

```c
#include <capability-based-security/caps.h>

int main() {
    // Start with minimal capabilities
    cap_set_t *caps = cap_set_new();
    cap_set_apply(caps);
    
    // Need to bind privileged port temporarily
    cap_set_t *temp_caps = cap_set_new();
    cap_set_add(temp_caps, CAP_NET_BIND_SERVICE);
    cap_set_apply_effective(temp_caps);
    
    // Bind to port
    int sock = bind_to_port(80);
    
    // Immediately drop the capability
    cap_set_clear(temp_caps);
    cap_set_apply_effective(temp_caps);
    
    // Continue with minimal privileges
    handle_connections(sock);
    
    cap_set_free(caps);
    cap_set_free(temp_caps);
    return 0;
}
```

## Integration Examples

### With process-sandbox

```c
#include <process-sandbox/sandbox.h>
#include <capability-based-security/caps.h>

sandbox_config_t config = sandbox_config_new();

// Configure capabilities for sandbox
cap_set_t *caps = cap_set_new();
cap_set_add(caps, CAP_NET_BIND_SERVICE);

sandbox_config_set_capabilities(&config, caps);
sandbox_exec(&config, "/usr/bin/service", argv, NULL);

cap_set_free(caps);
```

### With systemd

```ini
[Service]
ExecStart=/usr/bin/myservice
User=myservice
Group=myservice

# Grant only necessary capabilities
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW

# Lock down everything else
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
```

## Building

### Requirements

- Linux kernel 2.6.24+ (for basic capabilities)
- Linux kernel 4.3+ (for ambient capabilities)
- libcap-dev
- GCC 9+ or Clang 10+

### Build Commands

```bash
# Build library
make

# Run tests
make test

# Install
sudo make install
```

## Capability Templates

### Web Server Template

```json
{
  "name": "web-server",
  "capabilities": [
    "CAP_NET_BIND_SERVICE"
  ],
  "description": "Minimal capabilities for HTTP/HTTPS servers"
}
```

### Database Template

```json
{
  "name": "database",
  "capabilities": [
    "CAP_IPC_LOCK",
    "CAP_SYS_RESOURCE"
  ],
  "description": "Capabilities for database servers (memory locking, resource limits)"
}
```

### Monitoring Template

```json
{
  "name": "monitoring",
  "capabilities": [
    "CAP_SYS_PTRACE",
    "CAP_DAC_READ_SEARCH",
    "CAP_NET_ADMIN"
  ],
  "description": "System monitoring and observability tools"
}
```

## Security Best Practices

1. **Start Root, Drop Fast**: Start as root, set up capabilities, drop to unprivileged user
2. **Minimal Set**: Grant only the capabilities absolutely needed
3. **No New Privileges**: Set `PR_SET_NO_NEW_PRIVS` when possible
4. **Bounding Set**: Restrict bounding set to prevent future escalation
5. **Ambient Caps**: Use ambient capabilities for modern capability inheritance
6. **File Caps**: Prefer setuid binaries with file capabilities over setuid root
7. **Audit**: Log capability usage in production
8. **Regular Review**: Periodically review and reduce granted capabilities

## Troubleshooting

### "Operation not permitted" when setting capabilities

Must run with `CAP_SETPCAP` capability (typically requires root or special setup).

### Capabilities lost across execve()

Use ambient capabilities or file capabilities for persistence across exec.

### Capability not available

Check kernel version: `uname -r` and verify capability support: `capsh --print`

## Testing

```bash
# Run unit tests
make test-unit

# Test capability application
make test-caps

# Test with unprivileged user
make test-unprivileged
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md)

## License

MIT License - See [LICENSE](LICENSE)

## References

- [capabilities(7) man page](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [libcap documentation](https://sites.google.com/site/fullycapable/)
- [Capability-based security model](https://en.wikipedia.org/wiki/Capability-based_security)

## Standalone Installation

```bash
git submodule add https://github.com/navinBRuas/_SecureExecutionEnvironment.git vendor/secure-execution
```

Use `vendor/secure-execution/capability-based-security` for local builds and integration.

## Usage

Refer to the C and Python examples above, plus module headers for full API details.

## Configuration

Capability behavior is configured via capability sets, templates, and securebits
settings in the `caps` API.

## Version

Current version: **0.1.0** (see `VERSION.md`).

## Changelog

See `CHANGELOG.md` for release history.
