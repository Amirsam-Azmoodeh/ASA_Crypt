# Changelog

All notable changes to ASA-Crypt will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-07-02

### Added
- Initial release of ASA-Crypt
- Core cryptographic engine with BLAKE2b keystream generation
- Segmented Cuckoo filter for replay protection (by Ehsan Bakhtiari)
- HMAC-SHA256 authentication
- Nonce evolution for forward secrecy
- 12+ configurable parameters
- Pure Python implementation with no external dependencies
- Comprehensive test suite with 100% coverage
- Performance benchmarking suite
- Professional documentation (README, CONTRIBUTING, CODE_OF_CONDUCT)
- Apache 2.0 license

### Security
- Integrated replay attack prevention
- Tamper detection via HMAC
- Forward secrecy via nonce evolution
- 256-bit master key strength

### Performance
- Encryption: ~6,000 ops/sec (default config)
- Decryption: ~500 ops/sec (with replay protection)
- Cuckoo filter: ~240,000 checks/sec

### Known Limitations
- Pure Python implementation limits performance (5-10x slower than AES-GCM)
- Memory overhead from Python objects (~24MB default)
- Best performance in C/C++ port (future)

## [0.9.0] - 2026-06-20

### Added
- Beta release for testing
- Core encryption/decryption functionality
- Basic Cuckoo filter implementation

### Fixed
- Replay detection logic bug (decryption check was inverted)

### Changed
- Improved Cuckoo filter insertion algorithm
- Better error handling

## [0.1.0] - 2026-05-01

### Added
- Initial prototype
- Basic encryption/decryption
- Concept validation

---