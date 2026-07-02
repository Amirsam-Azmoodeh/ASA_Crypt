"""Edge case tests for ASA-Crypt."""

import os
import unittest
from asa_crypt import ASA_Crypt


class TestEdgeCases(unittest.TestCase):
    """Test edge cases and error handling."""

    def setUp(self):
        """Set up test fixtures."""
        self.key = os.urandom(32)

    def test_very_long_message(self):
        """Test with very long messages."""
        crypt = ASA_Crypt(self.key, max_size=1000000)
        plaintext = "A" * 100000
        encrypted = crypt.encrypt(plaintext)
        decrypted = crypt.decrypt(encrypted)
        self.assertEqual(decrypted, plaintext)

    def test_unicode_characters(self):
        """Test with various Unicode characters."""
        crypt = ASA_Crypt(self.key)
        messages = [
            "Hello 🌍",
            "مرحبا بالعالم",
            "你好世界",
            "😀😁😂🤣😃😄😅😆😉😊",
            "Δημοκρατία",
            "Россия",
            "日本",
            "한국",
        ]

        for msg in messages:
            encrypted = crypt.encrypt(msg)
            decrypted = crypt.decrypt(encrypted)
            self.assertEqual(decrypted, msg)

    def test_special_characters(self):
        """Test with special characters."""
        crypt = ASA_Crypt(self.key)
        msg = "!@#$%^&*()_+-=[]{}|;':\",./<>?\\`~"
        encrypted = crypt.encrypt(msg)
        decrypted = crypt.decrypt(encrypted)
        self.assertEqual(decrypted, msg)

    def test_minimum_size_limit(self):
        """Test minimum size limit."""
        # NOTE: min_size روی طول پیام رمز شده اعمال میشه
        # 6 + salt_size(16) + nonce_size(16) + plaintext_len + hmac_size(16)
        # برای plaintext 10: 6 + 16 + 16 + 10 + 16 = 64
        # برای plaintext 5:  6 + 16 + 16 + 5 + 16 = 59
        
        # min_size=60: پیام 5 بایتی (کل 59) باید رد بشه
        crypt = ASA_Crypt(self.key, min_size=60)
        plaintext = "A" * 5
        encrypted = crypt.encrypt(plaintext)
        decrypted = crypt.decrypt(encrypted)
        self.assertIsNone(decrypted)  # 59 < 60 → رد میشه

        # min_size=50: پیام 10 بایتی (کل 64) باید قبول بشه
        crypt = ASA_Crypt(self.key, min_size=50)
        plaintext = "A" * 10
        encrypted = crypt.encrypt(plaintext)
        decrypted = crypt.decrypt(encrypted)
        self.assertEqual(decrypted, plaintext)  # 64 >= 50 → قبول میشه

    def test_maximum_size_limit(self):
        """Test maximum size limit."""
        # NOTE: max_size روی طول پیام رمز شده اعمال میشه
        # 6 + salt_size(16) + nonce_size(16) + plaintext_len + hmac_size(16)
        # برای plaintext 30: 6 + 16 + 16 + 30 + 16 = 84
        # برای plaintext 50: 6 + 16 + 16 + 50 + 16 = 104
        
        # max_size=100: پیام 30 بایتی (کل 84) باید قبول بشه
        crypt = ASA_Crypt(self.key, max_size=100)
        plaintext = "A" * 30
        encrypted = crypt.encrypt(plaintext)
        decrypted = crypt.decrypt(encrypted)
        self.assertEqual(decrypted, plaintext)  # 84 <= 100 → قبول

        # max_size=100: پیام 50 بایتی (کل 104) باید رد بشه
        crypt = ASA_Crypt(self.key, max_size=100)
        plaintext = "A" * 50
        encrypted = crypt.encrypt(plaintext)
        decrypted = crypt.decrypt(encrypted)
        self.assertIsNone(decrypted)  # 104 > 100 → رد

    def test_missing_parts(self):
        """Test with missing message parts."""
        crypt = ASA_Crypt(self.key)
        encrypted = crypt.encrypt("test")

        # Remove header
        decoded = bytearray(encrypted.encode())
        decoded = decoded[3:]
        tampered = decoded.decode()
        result = crypt.decrypt(tampered)
        self.assertIsNone(result)

        # Remove salt
        decoded = bytearray(encrypted.encode())
        salt_pos = 6
        decoded = decoded[:salt_pos] + decoded[salt_pos + 8:]
        tampered = decoded.decode()
        result = crypt.decrypt(tampered)
        self.assertIsNone(result)

    def test_different_block_sizes(self):
        """Test with different block sizes."""
        block_sizes = [64, 128, 256, 512]
        plaintext = "A" * 1024

        for block_size in block_sizes:
            crypt = ASA_Crypt(self.key, block_size=block_size)
            encrypted = crypt.encrypt(plaintext)
            decrypted = crypt.decrypt(encrypted)
            self.assertEqual(decrypted, plaintext)

    def test_different_salt_nonce_sizes(self):
        """Test with different salt/nonce sizes."""
        configs = [
            (8, 8, 8),
            (16, 16, 16),
            (24, 24, 24),
            (32, 32, 16),
        ]

        for salt_size, nonce_size, hmac_size in configs:
            crypt = ASA_Crypt(
                self.key,
                salt_size=salt_size,
                nonce_size=nonce_size,
                hmac_size=hmac_size,
            )
            plaintext = "Test with custom sizes"
            encrypted = crypt.encrypt(plaintext)
            decrypted = crypt.decrypt(encrypted)
            self.assertEqual(decrypted, plaintext)

    def test_cuckoo_filter_parameters(self):
        """Test with various Cuckoo filter configurations."""
        configs = [
            (64, 2, 2),
            (128, 4, 4),
            (256, 4, 4),
            (512, 4, 8),
            (1024, 8, 8),
        ]

        for bucket_count, bucket_size, segments in configs:
            crypt = ASA_Crypt(
                self.key,
                cuckoo_bucket_count=bucket_count,
                cuckoo_bucket_size=bucket_size,
                cuckoo_num_segments=segments,
            )

            for i in range(10):
                msg = f"Test {i}"
                encrypted = crypt.encrypt(msg)
                decrypted = crypt.decrypt(encrypted)
                self.assertEqual(decrypted, msg)


if __name__ == "__main__":
    unittest.main()

'''
.........
----------------------------------------------------------------------
Ran 9 tests in 0.086s

OK
'''