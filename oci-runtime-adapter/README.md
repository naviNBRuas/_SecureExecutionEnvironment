# OCI Runtime Adapter

**Container Runtime Integration**

A comprehensive adapter providing integration with container runtimes (Docker, Podman, containerd) and Kubernetes, implementing the OCI Runtime Specification.

## Overview

`oci-runtime-adapter` bridges SecureExecutionEnvironment with container ecosystems, enabling all security features to be applied to containerized workloads seamlessly.

## Features

- **OCI Runtime Spec**: Full OCI runtime specification implementation
- **Docker Integration**: Native Docker API support
- **Kubernetes CRI**: Container Runtime Interface compatibility
- **Podman Support**: Rootless container support
- **Image Security**: Image scanning and signing verification
- **Resource Limits**: cgroups v2 integration
- **Network Policies**: CNI plugin integration
- **Storage Management**: Volume and overlay filesystem support

## Architecture

```
┌─────────────────────────────────────────────┐
│    Container Orchestrator (K8s/Docker)      │
└─────────────────┬───────────────────────────┘
                  │ OCI/CRI
┌─────────────────▼───────────────────────────┐
│     OCI Runtime Adapter                     │
│  - Runtime Shim                             │
│  - Security Policy Injection                │
│  - Resource Management                      │
└─────────────────┬───────────────────────────┘
                  │
┌─────────────────▼───────────────────────────┐
│  SecureExecutionEnvironment Components      │
│  (sandbox, seccomp, capabilities, policies) │
└─────────────────────────────────────────────┘
```

## Quick Start

### As OCI Runtime

```json
{
  "ociVersion": "1.0.0",
  "process": {
    "terminal": true,
    "user": {"uid": 0, "gid": 0},
    "args": ["/bin/sh"]
  },
  "root": {
    "path": "rootfs",
    "readonly": true
  },
  "secureExecutionEnvironment": {
    "sandbox": {
      "namespaces": ["pid", "net", "mount"]
    },
    "seccomp": {
      "profile": "web-server"
    },
    "capabilities": ["CAP_NET_BIND_SERVICE"]
  }
}
```

### Docker Integration

```bash
# Configure Docker to use secure runtime
docker run --runtime=secure-exec \
  --security-opt seccomp=strict \
  --security-opt capabilities=minimal \
  nginx:latest
```

### Kubernetes Integration

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: secure-app
spec:
  runtimeClassName: secure-execution
  containers:
  - name: app
    image: myapp:latest
    securityContext:
      seccompProfile:
        type: Localhost
        localhostProfile: strict.json
```

## API Reference

```c
#include <oci-runtime-adapter/runtime.h>

// Initialize OCI runtime
oci_runtime_t *runtime = oci_runtime_new();

// Load OCI spec
oci_spec_t *spec = oci_spec_load("config.json");

// Create container with security features
oci_container_t *container = oci_runtime_create(
    runtime, "container-id", spec, "/path/to/bundle");

// Start container
oci_runtime_start(runtime, "container-id");

// Monitor container
oci_status_t status_out;
if (oci_runtime_status_get(runtime, "container-id", &status_out) == 0) {
    // Check status_out.state
    oci_status_free_members(&status_out);
}

// Error handling
char error_buffer[256];
if (oci_get_last_error(error_buffer, sizeof(error_buffer)) > 0) {
    printf("Error: %s\n", error_buffer);
}
```

## Configuration

```yaml
oci-runtime-adapter:
  runtime:
    type: runc  # or crun
    binary: /usr/bin/runc
    
  security:
    enforce_seccomp: true
    default_profile: strict
    allow_privileged: false
    
  resources:
    default_cpu_quota: 100000
    default_memory_limit: 512m
    
  monitoring:
    enable: true
    security_monitor: true
```

## Building

```bash
cargo build --release

# The shared library will be available in target/release/liboci_runtime_adapter.so
# The static library will be available in target/release/liboci_runtime_adapter.a
```

## License

MIT License

## Standalone Installation

```bash
git submodule add https://github.com/navinBRuas/_SecureExecutionEnvironment.git vendor/secure-execution
```

Use `vendor/secure-execution/oci-runtime-adapter` for local builds and integration.

## Usage

Follow the OCI/Docker/Kubernetes examples above and module headers for API details.

## Configuration

Configure runtime binary, security policy injection, and resource defaults via the
YAML configuration and runtime API settings.

## Version

Current version: **0.1.0** (see `VERSION.md`).

## Changelog

See `CHANGELOG.md` for release history.
