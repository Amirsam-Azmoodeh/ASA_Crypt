"""
ASA-Crypt: Advanced Secure Authenticated Cryptography

A hybrid cryptographic system combining authenticated encryption with
built-in replay attack prevention using a Cuckoo filter.
"""

from .core import ASA_Crypt

__version__ = "1.0.0"
__author__ = "Amirsam Azmoodeh"
__all__ = ["ASA_Crypt"]