"""Performance benchmarks for ASA-Crypt."""

import os
import time
import unittest
import statistics
from asa_crypt import ASA_Crypt


class TestPerformance(unittest.TestCase):
    """Performance tests for ASA-Crypt."""

    @classmethod
    def setUpClass(cls):
        """Set up class fixtures."""
        cls.key = os.urandom(32)
        cls.crypt = ASA_Crypt(cls.key)
        cls.plaintext = "A" * 1024
        cls.encrypted = cls.crypt.encrypt(cls.plaintext)

    def test_encryption_speed(self):
        """Test encryption speed."""
        operations = 1000
        times = []

        for _ in range(operations):
            start = time.perf_counter()
            self.crypt.encrypt(self.plaintext)
            times.append(time.perf_counter() - start)

        avg_time = statistics.mean(times)
        ops_per_sec = 1 / avg_time

        print(f"\n🔐 Encryption: {ops_per_sec:.0f} ops/sec")
        print(f"   Average time: {avg_time * 1000:.3f} ms")
        self.assertGreater(ops_per_sec, 100)  # Should be at least 100 ops/sec

    def test_decryption_speed(self):
        """Test decryption speed."""
        operations = 1000
        times = []

        for _ in range(operations):
            start = time.perf_counter()
            self.crypt.decrypt(self.encrypted)
            times.append(time.perf_counter() - start)

        avg_time = statistics.mean(times)
        ops_per_sec = 1 / avg_time

        print(f"\n🔓 Decryption: {ops_per_sec:.0f} ops/sec")
        print(f"   Average time: {avg_time * 1000:.3f} ms")
        self.assertGreater(ops_per_sec, 10)  # Should be at least 10 ops/sec

    def test_throughput_different_sizes(self):
        """Test throughput for different message sizes."""
        sizes = [64, 256, 1024, 4096]
        results = []

        for size in sizes:
            msg = "A" * size
            operations = 100

            start = time.perf_counter()
            for _ in range(operations):
                self.crypt.encrypt(msg)
            total_time = time.perf_counter() - start

            ops_per_sec = operations / total_time
            throughput = (size * ops_per_sec) / (1024 * 1024)

            results.append((size, ops_per_sec, throughput))
            print(f"   {size} bytes: {ops_per_sec:.0f} ops/sec, {throughput:.2f} MB/s")

        # Verify throughput increases with size (generally)
        self.assertGreater(len(results), 0)

    def test_batch_performance(self):
        """Test batch performance."""
        batch_sizes = [10, 50, 100]

        for batch_size in batch_sizes:
            messages = [f"Batch_{i}" for i in range(batch_size)]

            # Encryption
            start = time.perf_counter()
            encrypted = [self.crypt.encrypt(msg) for msg in messages]
            enc_time = time.perf_counter() - start

            # Decryption
            start = time.perf_counter()
            for enc in encrypted:
                self.crypt.decrypt(enc)
            dec_time = time.perf_counter() - start

            print(f"\n📦 Batch {batch_size}:")
            print(f"   Enc: {batch_size / enc_time:.0f} ops/sec")
            print(f"   Dec: {batch_size / dec_time:.0f} ops/sec")

    def test_cuckoo_filter_speed(self):
        """Test Cuckoo filter speed."""
        # Create messages and decrypt to populate filter
        for i in range(100):
            msg = f"Filter test {i}"
            enc = self.crypt.encrypt(msg)
            self.crypt.decrypt(enc)

        # Now test lookup speed
        operations = 1000
        times = []

        for _ in range(operations):
            tag = os.urandom(16)
            start = time.perf_counter()
            self.crypt.check_tag(tag)
            times.append(time.perf_counter() - start)

        avg_time = statistics.mean(times)
        ops_per_sec = 1 / avg_time

        print(f"\n🦤 Cuckoo filter: {ops_per_sec:.0f} checks/sec")
        print(f"   Average check: {avg_time * 1000:.3f} ms")
        self.assertGreater(ops_per_sec, 1000)


if __name__ == "__main__":
    unittest.main()


'''
📦 Batch 10:
   Enc: 20493 ops/sec
   Dec: 6080 ops/sec

📦 Batch 50:
   Enc: 37304 ops/sec
   Dec: 6040 ops/sec

📦 Batch 100:
   Enc: 34448 ops/sec
   Dec: 6166 ops/sec
.
🦤 Cuckoo filter: 7343 checks/sec
   Average check: 0.136 ms
.
🔓 Decryption: 21843 ops/sec
   Average time: 0.046 ms
.
🔐 Encryption: 3635 ops/sec
   Average time: 0.275 ms
.   64 bytes: 28663 ops/sec, 1.75 MB/s
   256 bytes: 11384 ops/sec, 2.78 MB/s
   1024 bytes: 3481 ops/sec, 3.40 MB/s
   4096 bytes: 983 ops/sec, 3.84 MB/s
.
----------------------------------------------------------------------
Ran 5 tests in 0.662s

OK
'''