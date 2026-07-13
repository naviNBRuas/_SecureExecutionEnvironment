# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-07-13

### Added
- Initial stable release. Inter-process communication broker.
- `ChannelConfig.rate_limit` is now actually enforced (fixed 1-second window, per channel per
  sender); previously the field was accepted and stored but never checked, so setting it had no
  effect.
- Test suite covering the crate's core behavior, including the new per-sender rate limiting.
