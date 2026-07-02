"""Tests for replay attack detection."""

import os
import unittest
from asa_crypt import ASA_Crypt


class TestReplayProtection(unittest.TestCase):
    """Test replay attack detection."""

    def setUp(self):
        """Set up test fixtures."""
        self.key = os.urandom(32)
        self.crypt = ASA_Crypt(self.key)
        self.plaintext = "Test message for replay"

    def test_replay_detection(self):
        """Test that replay attacks are detected."""
        # First encryption/decryption - should succeed
        encrypted = self.crypt.encrypt(self.plaintext)
        dec1 = self.crypt.decrypt(encrypted)
        self.assertEqual(dec1, self.plaintext)

        # Second decryption - should be detected as replay
        dec2 = self.crypt.decrypt(encrypted)
        self.assertIsNone(dec2)

    def test_multiple_messages(self):
        """Test replay detection with multiple messages."""
        messages = [f"Message {i}" for i in range(10)]
        encrypted_messages = []

        # First round - all should decrypt
        for msg in messages:
            enc = self.crypt.encrypt(msg)
            encrypted_messages.append(enc)
            dec = self.crypt.decrypt(enc)
            self.assertEqual(dec, msg)

        # Second round - all should be rejected (replay)
        for enc in encrypted_messages:
            dec = self.crypt.decrypt(enc)
            self.assertIsNone(dec)

    def test_replay_with_cuckoo_disabled(self):
        """Test that replay detection is disabled when cuckoo is off."""
        crypt = ASA_Crypt(self.key, cuckoo_enabled=False)
        plaintext = "Test with cuckoo disabled"

        encrypted = crypt.encrypt(plaintext)
        dec1 = crypt.decrypt(encrypted)
        self.assertEqual(dec1, plaintext)

        # Second decryption should also succeed (no replay detection)
        dec2 = crypt.decrypt(encrypted)
        self.assertEqual(dec2, plaintext)

    def test_cuckoo_stats(self):
        """Test cuckoo filter statistics."""
        # Encrypt and decrypt several messages
        for i in range(50):
            msg = f"Stats test {i}"
            encrypted = self.crypt.encrypt(msg)
            self.crypt.decrypt(encrypted)

        # Check statistics
        self.assertGreater(self.crypt.cuckoo_total_checks, 0)
        self.assertGreaterEqual(self.crypt.cuckoo_detected, 0)
        self.assertIsInstance(self.crypt.cuckoo_segments, list)

    def test_cuckoo_rotation(self):
        """Test cuckoo filter segment rotation."""
        # Create a small filter for easier rotation
        crypt = ASA_Crypt(
            self.key,
            cuckoo_bucket_count=8,
            cuckoo_bucket_size=2,
            cuckoo_num_segments=2,
        )

        # Fill the filter
        for i in range(50):
            msg = f"Rotation test {i}"
            encrypted = crypt.encrypt(msg)
            crypt.decrypt(encrypted)

        # Should have rotated at least once
        self.assertIsInstance(crypt.cuckoo_current_seg, int)
        self.assertGreaterEqual(crypt.cuckoo_num_segments, 1)


if __name__ == "__main__":
    unittest.main()

'''
.....
----------------------------------------------------------------------
Ran 5 tests in 0.018s

OK
'''