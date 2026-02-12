# Contributing to Network Firewall

## Development Environment

- **Rust**: Latest stable toolchain
- **Dependencies**: `libpcap-dev` (required by `pnet`)

## Building

To build the Rust library and the C dynamic library:

```bash
cargo build --release
```

This will produce:
- `target/release/libnetwork_firewall.rlib` (Rust library)
- `target/release/libnetwork_firewall.so` (Linux shared object)
- `target/release/libnetwork_firewall.a` (Static library)

## Testing

Run the test suite:

```bash
cargo test
```

## Project Structure

- `src/lib.rs`: Crate root and exports
- `src/rules.rs`: Rule definitions and types
- `src/engine.rs`: Main firewall logic and packet processing
- `src/c_api.rs`: C FFI bindings
- `include/`: C header files

## Code Style

Please run `cargo fmt` before submitting changes.
