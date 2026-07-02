"""Unit tests for ASA-Crypt encryption/decryption."""

import os
import unittest
from asa_crypt import ASA_Crypt


class TestCrypt(unittest.TestCase):
    """Test encryption and decryption functionality."""

    def setUp(self):
        """Set up test fixtures."""
        self.key = os.urandom(32)
        self.crypt = ASA_Crypt(self.key)
        self.plaintext = "Hello, World!"

    def test_encrypt_decrypt(self):
        """Test basic encryption and decryption."""
        encrypted = self.crypt.encrypt(self.plaintext)
        self.assertIsNotNone(encrypted)
        self.assertIsInstance(encrypted, str)

        decrypted = self.crypt.decrypt(encrypted)
        self.assertEqual(decrypted, self.plaintext)

    def test_encrypt_decrypt_random_messages(self):
        """Test encryption/decryption with random messages."""
        messages = [
            "Short",
            "Medium length message",
            "A" * 1024,
            "Hello 123 !@#$%^&*()",
            "😂 Emoji test 🎉",
            "",
        ]

        for msg in messages:
            encrypted = self.crypt.encrypt(msg)
            decrypted = self.crypt.decrypt(encrypted)
            self.assertEqual(decrypted, msg)

    def test_encrypt_empty_message(self):
        """Test encryption of empty string."""
        encrypted = self.crypt.encrypt("")
        self.assertIsNotNone(encrypted)
        decrypted = self.crypt.decrypt(encrypted)
        self.assertEqual(decrypted, "")

    def test_decrypt_invalid_input(self):
        """Test decryption with invalid input."""
        # Invalid Base64
        result = self.crypt.decrypt("invalid!!!")
        self.assertIsNone(result)

        # Wrong key
        wrong_crypt = ASA_Crypt(os.urandom(32))
        encrypted = self.crypt.encrypt("test")
        result = wrong_crypt.decrypt(encrypted)
        self.assertIsNone(result)

    def test_header_validation(self):
        """Test header validation."""
        # Tamper with header
        encrypted = self.crypt.encrypt("test")
        decoded = bytearray(encrypted.encode())
        # Change first byte
        decoded[0] = (decoded[0] + 1) % 256
        tampered = decoded.decode()
        result = self.crypt.decrypt(tampered)
        self.assertIsNone(result)


    def test_size_limits(self):
        """Test message size limits."""
        # Small max_size - باید به اندازه‌ی کافی بزرگ باشه
        # 6 + salt_size(16) + nonce_size(16) + plaintext(50) + hmac_size(16) = 104
        crypt = ASA_Crypt(self.key, max_size=150)
        encrypted = crypt.encrypt("A" * 50)
        self.assertIsNotNone(encrypted)
        decrypted = crypt.decrypt(encrypted)
        self.assertEqual(decrypted, "A" * 50)

        # Too large (should fail)
        encrypted = crypt.encrypt("A" * 200)
        self.assertIsNotNone(encrypted)
        decrypted = crypt.decrypt(encrypted)
        self.assertIsNone(decrypted)

    def test_different_keys(self):
        """Test that different keys produce different ciphertexts."""
        key1 = os.urandom(32)
        key2 = os.urandom(32)
        crypt1 = ASA_Crypt(key1)
        crypt2 = ASA_Crypt(key2)

        plaintext = "Test message"
        enc1 = crypt1.encrypt(plaintext)
        enc2 = crypt2.encrypt(plaintext)

        self.assertNotEqual(enc1, enc2)

        # Can't decrypt with wrong key
        dec = crypt2.decrypt(enc1)
        self.assertIsNone(dec)


if __name__ == "__main__":
    unittest.main()

'''
.......
----------------------------------------------------------------------
Ran 7 tests in 0.008s

OK
'''