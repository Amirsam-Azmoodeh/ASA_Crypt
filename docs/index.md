# ASA-Crypt Documentation

Welcome to the ASA-Crypt documentation!

## Quick Links

- [API Reference](api.md)
- [Examples](examples.md)
- [GitHub Repository](https://github.com/Amirsam-Azmoodeh/ASA-Crypt)

## Overview

ASA-Crypt is a hybrid cryptographic system that combines authenticated encryption with built-in replay attack prevention using a Cuckoo filter.

## Features

- 🔐 Authenticated Encryption
- 🛡️ Built-in Replay Protection
- 🧠 Forward Secrecy
- ⚙️ Extreme Configurability
- 🐍 Pure Python Implementation

## Getting Started

```python
from asa_crypt import ASA_Crypt
import os

key = os.urandom(32)
crypt = ASA_Crypt(key)

encrypted = crypt.encrypt("Hello, World!")
decrypted = crypt.decrypt(encrypted)
print(decrypted)  # Hello, World!