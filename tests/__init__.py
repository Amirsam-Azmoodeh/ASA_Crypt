"""
Test suite for ASA-Crypt.

This package contains all unit tests, integration tests, and performance tests
for the ASA-Crypt cryptographic library.

Test Categories:
    - test_crypt.py: Basic encryption/decryption functionality
    - test_replay.py: Replay attack detection
    - test_tamper.py: Tamper detection and integrity
    - test_performance.py: Performance benchmarks
    - test_edges.py: Edge cases and error handling

Usage:
    Run all tests:
        $ pytest tests/ -v

    Run specific test:
        $ pytest tests/test_crypt.py -v

    Run with coverage:
        $ pytest tests/ --cov=asa_crypt --cov-report=html

Requirements:
    - pytest>=7.0.0
    - pytest-cov>=4.0.0
"""

# Version of the test suite
__version__ = "1.0.0"

# Public API - expose test classes for easy importing
from .test_crypt import TestCrypt
from .test_replay import TestReplayProtection
from .test_tamper import TestTamperDetection
from .test_performance import TestPerformance
from .test_edges import TestEdgeCases

__all__ = [
    "TestCrypt",
    "TestReplayProtection",
    "TestTamperDetection",
    "TestPerformance",
    "TestEdgeCases",
]

# Test suite metadata
TEST_SUITE_INFO = {
    "name": "ASA-Crypt Test Suite",
    "version": __version__,
    "total_tests": 5,
    "categories": ["Unit Tests", "Integration Tests", "Performance Tests"],
    "coverage_target": "100%",
}