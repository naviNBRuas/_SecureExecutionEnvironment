# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-07-13

### Added
- Initial stable release. Security event monitoring and alerting system.
- `get_metrics` now returns real system-wide CPU usage (delta-sampled from `/proc/stat`) and
  memory usage (`MemTotal - MemAvailable` from `/proc/meminfo`), replacing hardcoded `0.0`/`0`
  placeholders.
- Test suite covering the crate's core behavior, including the new system stats reporting.

### Fixed
- Cargo.toml `license` now correctly reads `Apache-2.0`, matching the repository root LICENSE
  (was `MIT`, an outlier among the other 10 crates in this repo).
