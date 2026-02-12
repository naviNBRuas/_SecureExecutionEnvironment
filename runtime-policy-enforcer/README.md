# Runtime Policy Enforcer

**Enforcement of Execution Policies at Runtime**

A dynamic policy enforcement engine that validates and controls execution behavior in real-time. Integrates with monitoring systems to enforce security policies during program execution, providing programmable security controls beyond static configurations.

## Overview

`runtime-policy-enforcer` provides a flexible framework for defining, deploying, and enforcing security policies at runtime. Unlike static security mechanisms, the runtime policy enforcer can make dynamic decisions based on program behavior, system state, and contextual information.

## Features

### Core Capabilities

- **Policy Definition Language**: Expressive DSL for defining security policies
- **Dynamic Policy Loading**: Update policies without process restart
- **Real-Time Enforcement**: Zero-delay policy evaluation and enforcement
- **Multi-Level Policies**: Support for system, application, and user-level policies
- **Policy Composition**: Combine multiple policies with precedence rules
- **Audit Logging**: Comprehensive logging of policy decisions

### Policy Types

- **Resource Policies**: Control access to files, network, IPC
- **Behavioral Policies**: Monitor and control program behavior patterns
- **Data Flow Policies**: Track and enforce data flow constraints
- **Temporal Policies**: Time-based access controls
- **Contextual Policies**: Environment and state-dependent rules
- **Capability Policies**: Dynamic capability management

### Advanced Features

- **Hot-Reload**: Update policies without interrupting service
- **Policy Versioning**: Track and rollback policy changes
- **Conflict Resolution**: Automatic resolution of policy conflicts
- **Performance Optimization**: JIT compilation of policy rules
- **Distributed Policies**: Synchronize policies across systems
- **Integration Points**: SELinux, AppArmor, eBPF hooks

## Architecture

```
┌─────────────────────────────────────────────┐
│         Application Layer                   │
│  (Monitored application process)            │
└─────────────────┬───────────────────────────┘
                  │
┌─────────────────▼───────────────────────────┐
│     Interposition Layer                     │
│  - System call hooks                        │
│  - Library function interposition           │
│  - eBPF probes                              │
└─────────────────┬───────────────────────────┘
                  │
┌─────────────────▼───────────────────────────┐
│     Policy Enforcement Engine               │
│  - Policy Evaluator                         │
│  - Decision Engine                          │
│  - Action Executor                          │
└─────────────────┬───────────────────────────┘
                  │
┌─────────────────▼───────────────────────────┐
│     Policy Management                       │
│  - Policy Store                             │
│  - Policy Compiler                          │
│  - Policy Validator                         │
└─────────────────────────────────────────────┘
```

## Installation

### As a Git Submodule

```bash
git submodule add https://github.com/navinBRuas/_SecureExecutionEnvironment.git vendor/secure-execution
cd vendor/secure-execution/runtime-policy-enforcer
make
```

### As a System Library

```bash
make install PREFIX=/usr/local
```

## Quick Start

### Basic Policy Definition (YAML)

```yaml
policy:
  name: "web-server-policy"
  version: "1.0"
  
  rules:
    # File access controls
    - name: "allow-config-read"
      type: file
      action: allow
      resources:
        - "/etc/myapp/*.conf"
      operations: [read, stat]
    
    - name: "deny-sensitive-files"
      type: file
      action: deny
      resources:
        - "/etc/shadow"
        - "/etc/passwd"
      operations: [read, write]
    
    # Network policies
    - name: "allow-http-ports"
      type: network
      action: allow
      protocol: tcp
      ports: [80, 443]
      direction: bind
    
    - name: "deny-outbound-connect"
      type: network
      action: deny
      direction: connect
      except:
        - host: "api.example.com"
          port: 443
    
    # Process policies
    - name: "deny-exec"
      type: process
      action: deny
      operations: [exec, fork]
```

### Applying Policies (C)

```c
#include <runtime-policy-enforcer/enforcer.h>

int main() {
    // Initialize policy enforcer
    policy_enforcer_t *enforcer = policy_enforcer_new();
    
    // Load policy from file
    policy_t *policy = policy_load("web-server-policy.yaml");
    if (!policy) {
        fprintf(stderr, "Failed to load policy\n");
        return 1;
    }
    
    // Apply policy to current process
    if (policy_enforcer_apply(enforcer, policy) != 0) {
        fprintf(stderr, "Failed to apply policy\n");
        return 1;
    }
    
    // From this point, all operations are checked against policy
    printf("Policy enforcement active\n");
    
    // Application code...
    run_application();
    
    // Clean up
    policy_enforcer_free(enforcer);
    policy_free(policy);
    
    return 0;
}
```

### Python API

```python
from runtime_policy_enforcer import PolicyEnforcer, Policy

# Create enforcer
enforcer = PolicyEnforcer()

# Load policy
policy = Policy.from_file('web-server-policy.yaml')

# Apply to current process
enforcer.apply(policy)

# Check if operation is allowed
if enforcer.check_file_access('/etc/config.conf', 'read'):
    with open('/etc/config.conf', 'r') as f:
        config = f.read()
```

## Policy Language Reference

### File Policies

```yaml
- name: "file-policy-example"
  type: file
  action: allow|deny|audit
  resources:
    - "/path/to/file"
    - "/path/with/**/wildcards"
    - regex: "^/var/log/.*\\.log$"
  operations: [read, write, execute, stat, delete, create]
  conditions:
    - time: "09:00-17:00"
    - user: ["alice", "bob"]
```

### Network Policies

```yaml
- name: "network-policy-example"
  type: network
  action: allow|deny|audit
  protocol: tcp|udp|icmp
  direction: bind|connect|accept
  ports: [80, 443, 8000-9000]
  addresses:
    - "192.168.1.0/24"
    - "10.0.0.0/8"
  conditions:
    - ratelimit: "100/minute"
```

### Process Policies

```yaml
- name: "process-policy-example"
  type: process
  action: allow|deny|audit
  operations: [exec, fork, clone, signal, ptrace]
  targets:
    - executable: "/usr/bin/python3"
    - args_contain: ["--safe-mode"]
  conditions:
    - parent_process: "/usr/bin/supervisor"
```

### IPC Policies

```yaml
- name: "ipc-policy-example"
  type: ipc
  action: allow|deny|audit
  mechanisms: [pipe, socket, shm, mqueue, dbus]
  operations: [create, open, send, receive]
  conditions:
    - peer_uid: 1000
```

### Data Flow Policies

```yaml
- name: "data-flow-policy"
  type: dataflow
  action: deny
  sources:
    - tag: "confidential"
  sinks:
    - type: network
      destinations: ["*"]
  except:
    - destination: "secure-server.internal"
```

## API Reference

### Policy Management

#### `policy_load(path)`
Load a policy from a file (YAML or JSON).

#### `policy_parse(string)`
Parse a policy from a string.

#### `policy_compile(policy)`
Compile policy for optimized execution.

#### `policy_validate(policy)`
Validate policy for correctness and conflicts.

#### `policy_free(policy)`
Free policy resources.

### Enforcement

#### `policy_enforcer_new()`
Create a new policy enforcer instance.

#### `policy_enforcer_apply(enforcer, policy)`
Apply a policy to the current process.

#### `policy_enforcer_apply_to_child(enforcer, policy, pid)`
Apply policy to a child process.

#### `policy_enforcer_update(enforcer, policy)`
Hot-reload a policy.

#### `policy_enforcer_disable(enforcer)`
Temporarily disable enforcement.

#### `policy_enforcer_enable(enforcer)`
Re-enable enforcement.

### Policy Checking

#### `policy_check_file(enforcer, path, operation)`
Check if file operation is allowed.

#### `policy_check_network(enforcer, proto, addr, port, direction)`
Check if network operation is allowed.

#### `policy_check_process(enforcer, operation, target)`
Check if process operation is allowed.

### Auditing

#### `policy_set_audit_handler(enforcer, callback)`
Set callback for audit events.

#### `policy_get_violations(enforcer)`
Get list of policy violations.

#### `policy_get_stats(enforcer)`
Get enforcement statistics.

## Integration Examples

### With process-sandbox

```c
#include <process-sandbox/sandbox.h>
#include <runtime-policy-enforcer/enforcer.h>

sandbox_config_t config = sandbox_config_new();
policy_enforcer_t *enforcer = policy_enforcer_new();

// Set up sandbox
sandbox_config_set_namespaces(&config, SANDBOX_NS_ALL);

// Load and apply runtime policy
policy_t *policy = policy_load("strict-policy.yaml");
sandbox_config_set_policy_enforcer(&config, enforcer, policy);

// Execute with both sandbox and runtime policy
sandbox_exec(&config, "/usr/bin/untrusted", argv, NULL);
```

### With seccomp-profiles

```c
#include <seccomp-profiles/profile.h>
#include <runtime-policy-enforcer/enforcer.h>

// Apply seccomp for syscall filtering
seccomp_profile_t *seccomp = seccomp_profile_load("strict.json");
seccomp_profile_apply(seccomp, SECCOMP_ACTION_TRAP);

// Apply runtime policy for higher-level controls
policy_enforcer_t *enforcer = policy_enforcer_new();
policy_t *policy = policy_load("app-policy.yaml");
policy_enforcer_apply(enforcer, policy);

// Now have both syscall-level and semantic-level enforcement
```

### With eBPF

The runtime policy enforcer can use eBPF for high-performance enforcement:

```c
policy_enforcer_t *enforcer = policy_enforcer_new();

// Enable eBPF backend for file operations
policy_enforcer_set_backend(enforcer, POLICY_BACKEND_EBPF);

// Policy rules are compiled to eBPF programs
policy_t *policy = policy_load("file-policy.yaml");
policy_enforcer_apply(enforcer, policy);
```

## Policy Examples

### Minimal Trust Policy

```yaml
policy:
  name: "zero-trust"
  default_action: deny
  
  rules:
    - name: "allow-essential"
      type: file
      action: allow
      resources:
        - "/lib/**"
        - "/usr/lib/**"
      operations: [read, execute]
    
    - name: "deny-network"
      type: network
      action: deny
      protocol: "*"
```

### Time-Based Access

```yaml
policy:
  name: "business-hours"
  
  rules:
    - name: "work-hours-only"
      type: file
      action: allow
      resources: ["/data/work/**"]
      conditions:
        - time: "09:00-17:00"
        - weekday: ["Mon", "Tue", "Wed", "Thu", "Fri"]
    
    - name: "after-hours-deny"
      type: file
      action: deny
      resources: ["/data/work/**"]
```

### Rate Limiting

```yaml
policy:
  name: "rate-limited-api"
  
  rules:
    - name: "api-rate-limit"
      type: network
      action: allow
      direction: connect
      hosts: ["api.example.com"]
      conditions:
        - ratelimit: "100/minute"
        - burst: 10
    
    - name: "over-limit-deny"
      type: network
      action: deny
      direction: connect
      hosts: ["api.example.com"]
      priority: 100
```

## Building

### Requirements

- Linux kernel 5.0+ (for eBPF support)
- libyaml-dev
- libjansson-dev (for JSON support)
- libelf-dev (for eBPF)
- GCC 9+ or Clang 10+

### Build Commands

```bash
# Build library
make

# Build with eBPF support
make EBPF=1

# Run tests
make test

# Install
sudo make install
```

## Performance

- **Policy evaluation overhead**: <100ns per check (compiled policies)
- **eBPF backend**: <10ns per check (in-kernel)
- **Memory overhead**: ~5MB per enforcer instance
- **Hot-reload time**: <1ms for typical policies

## Troubleshooting

### Policy violations not being enforced

Check enforcement mode:
```bash
policy-enforcer status
```

### High CPU usage

Enable policy compilation:
```bash
policy-enforcer compile my-policy.yaml
```

### eBPF backend fails

Verify kernel support:
```bash
policy-enforcer check-ebpf
```

## Security Best Practices

1. **Default Deny**: Always use deny-by-default policies
2. **Least Privilege**: Grant minimal necessary permissions
3. **Audit First**: Deploy in audit mode before enforcement
4. **Version Control**: Keep policies in version control
5. **Test Thoroughly**: Test policies in staging environment
6. **Monitor**: Continuously monitor policy violations
7. **Hot-Reload**: Use hot-reload for policy updates
8. **Defense in Depth**: Combine with other security layers

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md)

## License

MIT License - See [LICENSE](LICENSE)

## References

- [Linux Security Modules](https://www.kernel.org/doc/html/latest/security/lsm.html)
- [eBPF Documentation](https://ebpf.io/)
- [AppArmor](https://apparmor.net/)
- [SELinux](https://selinuxproject.org/)

## Standalone Installation

```bash
git submodule add https://github.com/navinBRuas/_SecureExecutionEnvironment.git vendor/secure-execution
```

Use `vendor/secure-execution/runtime-policy-enforcer` for local builds and integration.

## Usage

Follow the C and Python examples above and module headers for API details.

## Configuration

Configure policies via YAML/JSON policy definitions and apply with the policy
enforcer runtime APIs.

## Version

Current version: **0.1.0** (see `VERSION.md`).

## Changelog

See `CHANGELOG.md` for release history.
