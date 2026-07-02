"""
ASA-Crypt Benchmark Suite.

This package contains comprehensive benchmarks for measuring and comparing
the performance of ASA-Crypt across different configurations and use cases.

Available Benchmarks:
    - benchmark_comprehensive.py:
        Comprehensive benchmark measuring encryption, decryption, Cuckoo filter,
        throughput, security, and memory usage across 1,000,000+ operations.

    - benchmark_professional.py:
        Professional-grade benchmark with timeout protection and adaptive
        operations. Tests 11 different configurations with composite scoring.

    - benchmark_comparison.py:
        Compares ASA-Crypt against industry standards:
            - AES-256-GCM (hardware-accelerated)
            - ChaCha20-Poly1305 (software-optimized)
        Includes throughput, replay protection, and feature comparison.

    - benchmark_replay.py:
        Focused benchmark specifically testing replay attack detection
        with configurable Cuckoo filter parameters.

Usage:
    Run all benchmarks:
        $ python -m benchmarks.benchmark_comprehensive
        $ python -m benchmarks.benchmark_professional
        $ python -m benchmarks.benchmark_comparison
        $ python -m benchmarks.benchmark_replay

    Or use the script:
        $ ./scripts/run_benchmarks.sh

Output:
    All benchmarks save results as JSON files:
        - benchmark_results_<timestamp>.json
        - result_<config_name>_<timestamp>.json

Requirements:
    - psutil>=5.9.0 (for memory monitoring)
    - cryptography>=39.0.0 (for AES/ChaCha20 comparison)
    - tracemalloc (built-in, for memory tracking)
"""

__version__ = "1.0.0"

# Benchmark metadata
BENCHMARK_INFO = {
    "name": "ASA-Crypt Benchmark Suite",
    "version": __version__,
    "total_benchmarks": 4,
    "operations_per_benchmark": "10,000 - 1,000,000",
    "configurations_tested": 11,
    "algorithms_compared": ["ASA-Crypt", "AES-256-GCM", "ChaCha20-Poly1305"],
}

# Shared constants
DEFAULT_MESSAGE_SIZE = 256  # bytes
DEFAULT_OPERATIONS = 10000
DEFAULT_TIMEOUT = 30  # seconds
DEFAULT_KEY_SIZE = 32  # bytes

# Benchmark configuration presets
CONFIGURATIONS = {
    "default": {
        "salt_size": 16,
        "nonce_size": 16,
        "hmac_size": 16,
        "block_size": 64,
        "cuckoo_enabled": True,
        "cuckoo_num_segments": 4,
        "cuckoo_bucket_count": 256,
        "cuckoo_bucket_size": 4,
    },
    "performance": {
        "cuckoo_enabled": False,
        "salt_size": 8,
        "nonce_size": 8,
        "hmac_size": 8,
        "block_size": 512,
    },
    "balanced": {
        "cuckoo_bucket_count": 1024,
        "cuckoo_bucket_size": 6,
        "cuckoo_num_segments": 6,
        "block_size": 128,
        "cuckoo_buckets_per_tag": 3,
    },
    "security": {
        "cuckoo_bucket_count": 4096,
        "cuckoo_bucket_size": 8,
        "cuckoo_fingerprint_bits": 16,
        "cuckoo_num_segments": 16,
        "salt_size": 24,
        "nonce_size": 24,
        "hmac_size": 24,
    },
    "iot": {
        "salt_size": 8,
        "nonce_size": 8,
        "hmac_size": 8,
        "cuckoo_bucket_count": 64,
        "cuckoo_bucket_size": 2,
        "cuckoo_num_segments": 2,
    },
}

__all__ = [
    "BENCHMARK_INFO",
    "CONFIGURATIONS",
    "DEFAULT_MESSAGE_SIZE",
    "DEFAULT_OPERATIONS",
    "DEFAULT_TIMEOUT",
    "DEFAULT_KEY_SIZE",
]