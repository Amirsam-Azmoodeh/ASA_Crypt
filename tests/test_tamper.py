"""Tests for tamper detection."""

import os
import unittest
import base64
from asa_crypt import ASA_Crypt


class TestTamperDetection(unittest.TestCase):
    """Test tamper detection capabilities."""

    def setUp(self):
        """Set up test fixtures."""
        self.key = os.urandom(32)
        self.crypt = ASA_Crypt(self.key)
        self.plaintext = "Test message for tamper detection"

    def test_bit_flip_detection(self):
        """Test that bit flips are detected."""
        encrypted = self.crypt.encrypt(self.plaintext)
        decoded = bytearray(base64.b64decode(encrypted))

        # Flip a bit in the ciphertext
        position = 6 + self.crypt.salt_size + self.crypt.nonce_size + 10
        if position < len(decoded):
            decoded[position] ^= 0x01

        tampered = base64.b64encode(bytes(decoded)).decode('ascii')
        result = self.crypt.decrypt(tampered)
        self.assertIsNone(result)

    def test_hmac_tamper_detection(self):
        """Test that HMAC tampering is detected."""
        encrypted = self.crypt.encrypt(self.plaintext)
        decoded = bytearray(base64.b64decode(encrypted))

        # Tamper with the tag (last hmac_size bytes)
        tag_pos = len(decoded) - self.crypt.hmac_size
        if tag_pos < len(decoded):
            decoded[tag_pos] ^= 0xFF

        tampered = base64.b64encode(bytes(decoded)).decode('ascii')
        result = self.crypt.decrypt(tampered)
        self.assertIsNone(result)

    def test_header_tamper_detection(self):
        """Test that header tampering is detected."""
        encrypted = self.crypt.encrypt(self.plaintext)
        decoded = bytearray(base64.b64decode(encrypted))

        # Tamper with header
        for i in range(6):
            decoded[i] ^= 0xFF

        tampered = base64.b64encode(bytes(decoded)).decode('ascii')
        result = self.crypt.decrypt(tampered)
        self.assertIsNone(result)

    def test_salt_tamper_detection(self):
        """Test that salt tampering is detected."""
        encrypted = self.crypt.encrypt(self.plaintext)
        decoded = bytearray(base64.b64decode(encrypted))

        # Tamper with salt
        salt_pos = 6
        if salt_pos < len(decoded):
            decoded[salt_pos] ^= 0xFF

        tampered = base64.b64encode(bytes(decoded)).decode('ascii')
        result = self.crypt.decrypt(tampered)
        self.assertIsNone(result)

    def test_nonce_tamper_detection(self):
        """Test that nonce tampering is detected."""
        encrypted = self.crypt.encrypt(self.plaintext)
        decoded = bytearray(base64.b64decode(encrypted))

        # Tamper with nonce
        nonce_pos = 6 + self.crypt.salt_size
        if nonce_pos < len(decoded):
            decoded[nonce_pos] ^= 0xFF

        tampered = base64.b64encode(bytes(decoded)).decode('ascii')
        result = self.crypt.decrypt(tampered)
        self.assertIsNone(result)

    def test_multiple_tamper_positions(self):
        """Test tamper detection at various positions."""
        encrypted = self.crypt.encrypt(self.plaintext)
        decoded = bytearray(base64.b64decode(encrypted))

        positions = [10, 50, 100, 200, 300]
        for pos in positions:
            if pos < len(decoded):
                # Backup original value
                original = decoded[pos]
                decoded[pos] ^= 0xFF

                tampered = base64.b64encode(bytes(decoded)).decode('ascii')
                result = self.crypt.decrypt(tampered)
                self.assertIsNone(result, f"Tamper at position {pos} not detected")

                # Restore
                decoded[pos] = original

    def test_invalid_hmac_size(self):
        """Test with invalid HMAC size."""
        encrypted = self.crypt.encrypt(self.plaintext)
        decoded = bytearray(base64.b64decode(encrypted))

        # Truncate the tag
        decoded = decoded[:-1]
        tampered = base64.b64encode(bytes(decoded)).decode('ascii')
        result = self.crypt.decrypt(tampered)
        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()

'''
.......
----------------------------------------------------------------------
Ran 7 tests in 0.004s

OK
'''