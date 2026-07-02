# Security Policy

## Supported Versions

| Version | Supported          |
|---------|-------------------|
| 1.0.x   | ✅                |
| < 1.0   | ❌                |

## Reporting a Vulnerability

**Please DO NOT report security vulnerabilities through public GitHub issues.**

Instead, please send an email to [amirsamazmoodeh@gmail.com](mailto:amirsamazmoodeh@gmail.com) with:

- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

You should receive a response within 48 hours. If the issue is confirmed, we will release a patch as soon as possible.

## Security Considerations

### Cryptographic Strength

- **Key Size**: 256 bits (BLAKE2s keyed hashing)
- **Authentication**: HMAC-SHA256 (128-bit truncation)
- **Nonce Size**: 128 bits (random)
- **Salt Size**: 128 bits (random)

### Attack Vectors

1. **Replay Attacks**: Mitigated by Cuckoo filter
2. **Tampering**: Mitigated by HMAC verification
3. **Key Recovery**: 256-bit key space is infeasible to brute-force
4. **Side-Channel**: Constant-time HMAC comparison implemented

### Best Practices

1. **Key Management**: Store keys securely (e.g., hardware security module)
2. **Key Rotation**: Rotate keys periodically
3. **Nonce Reuse**: Random nonces prevent reuse
4. **Message Size**: Limit message sizes to prevent DoS

## Responsible Disclosure

We follow responsible disclosure practices. Please give us reasonable time to fix vulnerabilities before public disclosure.

## Acknowledgments

We thank the security community for their contributions to making ASA-Crypt more secure.