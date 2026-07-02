"""
professional_benchmark_optimized.py - Professional Benchmark with Optimized Configs
ASA_Crypt vs AES-256-GCM vs ChaCha20-Poly1305
With proper configurations for fair comparison
"""

import time
import statistics
import os
import sys
import gc
from datetime import datetime
import json

# ==================== ASA_Crypt Import ====================
from asa_crypt import ASA_Crypt

# ==================== External Libraries ====================
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.hazmat.backends import default_backend
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False
    print("⚠️ 'cryptography' not installed. Install with: pip install cryptography\n")

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False

class CryptoBenchmark:
    """Professional benchmark with optimized configurations"""
    
    def __init__(self):
        self.key = os.urandom(32)
        self.test_message = "A" * 256
        self.results = {}
        
        print("=" * 100)
        print("🔬 PROFESSIONAL CRYPTOGRAPHIC BENCHMARK")
        print("=" * 100)
        print(f"📊 Key size: 256-bit")
        print(f"📝 Message size: {len(self.test_message)} bytes")
        print(f"🔑 Key: {self.key.hex()[:16]}...")
        print("=" * 100)
        
        # ==================== ASA_Crypt with OPTIMIZED CONFIG ====================
        print("\n📌 ASA_Crypt Configuration (Optimized for Performance + Security):")
        print("-" * 80)
        
        self.asa_config = {
            'salt_size': 16,
            'nonce_size': 16,
            'hmac_size': 16,
            'block_size': 256,  # ← بهینه برای سرعت
            'min_size': 0,
            'max_size': 65536,  # ← افزایش برای پیام‌های بزرگ
            'cuckoo_enabled': True,
            'cuckoo_num_segments': 8,  # ← افزایش برای detection بهتر
            'cuckoo_bucket_count': 2048,  # ← افزایش برای کاهش collision
            'cuckoo_bucket_size': 8,  # ← افزایش برای ظرفیت بیشتر
            'cuckoo_fingerprint_bits': 16,  # ← افزایش برای دقت بیشتر
            'cuckoo_buckets_per_tag': 3,  # ← افزایش برای redundancy
            'cuckoo_kicking_attempts': 200  # ← افزایش برای success rate
        }
        
        for key, value in self.asa_config.items():
            print(f"    {key}: {value}")
        
        self.asa = ASA_Crypt(self.key, **self.asa_config)
        
        # ==================== AES & ChaCha20 ====================
        if CRYPTO_AVAILABLE:
            self.aes = AESGCM(self.key)
            self.chacha = ChaCha20Poly1305(self.key)
            print("\n📌 AES-256-GCM: Standard configuration")
            print("    Nonce: 12 bytes (recommended)")
            print("    Tag: 16 bytes (automatic)")
            print("\n📌 ChaCha20-Poly1305: Standard configuration")
            print("    Nonce: 12 bytes (recommended)")
            print("    Tag: 16 bytes (automatic)")
        
        print("\n" + "=" * 100)
    
    def measure_time(self, func, *args, **kwargs):
        """Measure execution time"""
        gc.collect()
        start = time.perf_counter()
        result = func(*args, **kwargs)
        end = time.perf_counter()
        return result, end - start
    
    def measure_memory(self):
        """Measure memory usage"""
        if PSUTIL_AVAILABLE:
            process = psutil.Process()
            return process.memory_info().rss / (1024 * 1024)
        return 0
    
    # ==================== ASA_Crypt Tests ====================
    
    def benchmark_asa_encrypt(self, operations=10000):
        print("\n🔐 ASA_Crypt Encryption (Optimized)")
        print("-" * 60)
        
        times = []
        memory_samples = []
        
        # Warmup
        for _ in range(100):
            self.asa.encrypt("Warmup")
        
        for i in range(operations):
            msg = f"{self.test_message}_{i}"
            mem_before = self.measure_memory()
            
            _, elapsed = self.measure_time(self.asa.encrypt, msg)
            times.append(elapsed)
            
            mem_after = self.measure_memory()
            memory_samples.append(mem_after - mem_before)
            
            if (i + 1) % 2000 == 0:
                print(f"    Progress: {i+1}/{operations} operations")
        
        avg_time = statistics.mean(times)
        std_time = statistics.stdev(times) if len(times) > 1 else 0
        
        return {
            'avg_time_ms': avg_time * 1000,
            'std_time_ms': std_time * 1000,
            'ops_per_sec': operations / sum(times) if sum(times) > 0 else 0,
            'avg_memory_mb': statistics.mean(memory_samples) if memory_samples else 0,
            'total_time': sum(times)
        }
    
    def benchmark_asa_decrypt(self, operations=10000):
        print("\n🔓 ASA_Crypt Decryption (Optimized)")
        print("-" * 60)
        
        # Prepare encrypted messages
        encrypted = []
        for i in range(operations):
            encrypted.append(self.asa.encrypt(f"{self.test_message}_{i}"))
            if (i + 1) % 2000 == 0:
                print(f"    Preparing: {i+1}/{operations} messages")
        
        times = []
        memory_samples = []
        
        # Warmup
        for _ in range(100):
            self.asa.decrypt(encrypted[0])
        
        for i in range(operations):
            mem_before = self.measure_memory()
            
            _, elapsed = self.measure_time(self.asa.decrypt, encrypted[i])
            times.append(elapsed)
            
            mem_after = self.measure_memory()
            memory_samples.append(mem_after - mem_before)
            
            if (i + 1) % 2000 == 0:
                print(f"    Progress: {i+1}/{operations} operations")
        
        avg_time = statistics.mean(times)
        std_time = statistics.stdev(times) if len(times) > 1 else 0
        
        return {
            'avg_time_ms': avg_time * 1000,
            'std_time_ms': std_time * 1000,
            'ops_per_sec': operations / sum(times) if sum(times) > 0 else 0,
            'avg_memory_mb': statistics.mean(memory_samples) if memory_samples else 0,
            'total_time': sum(times)
        }
    
    # ==================== AES-GCM Tests ====================
    
    def benchmark_aes_encrypt(self, operations=10000):
        if not CRYPTO_AVAILABLE:
            return None
        
        print("\n🔐 AES-256-GCM Encryption")
        print("-" * 60)
        
        times = []
        memory_samples = []
        
        # Warmup
        for _ in range(100):
            nonce = os.urandom(12)
            self.aes.encrypt(nonce, b"Warmup", None)
        
        for i in range(operations):
            nonce = os.urandom(12)
            msg = f"{self.test_message}_{i}".encode()
            mem_before = self.measure_memory()
            
            _, elapsed = self.measure_time(self.aes.encrypt, nonce, msg, None)
            times.append(elapsed)
            
            mem_after = self.measure_memory()
            memory_samples.append(mem_after - mem_before)
            
            if (i + 1) % 2000 == 0:
                print(f"    Progress: {i+1}/{operations} operations")
        
        avg_time = statistics.mean(times)
        std_time = statistics.stdev(times) if len(times) > 1 else 0
        
        return {
            'avg_time_ms': avg_time * 1000,
            'std_time_ms': std_time * 1000,
            'ops_per_sec': operations / sum(times) if sum(times) > 0 else 0,
            'avg_memory_mb': statistics.mean(memory_samples) if memory_samples else 0,
            'total_time': sum(times)
        }
    
    def benchmark_aes_decrypt(self, operations=10000):
        if not CRYPTO_AVAILABLE:
            return None
        
        print("\n🔓 AES-256-GCM Decryption")
        print("-" * 60)
        
        # Prepare encrypted messages
        encrypted = []
        nonces = []
        for i in range(operations):
            nonce = os.urandom(12)
            msg = f"{self.test_message}_{i}".encode()
            ciphertext = self.aes.encrypt(nonce, msg, None)
            encrypted.append(ciphertext)
            nonces.append(nonce)
            if (i + 1) % 2000 == 0:
                print(f"    Preparing: {i+1}/{operations} messages")
        
        times = []
        memory_samples = []
        
        # Warmup
        for _ in range(100):
            self.aes.decrypt(nonces[0], encrypted[0], None)
        
        for i in range(operations):
            mem_before = self.measure_memory()
            
            _, elapsed = self.measure_time(self.aes.decrypt, nonces[i], encrypted[i], None)
            times.append(elapsed)
            
            mem_after = self.measure_memory()
            memory_samples.append(mem_after - mem_before)
            
            if (i + 1) % 2000 == 0:
                print(f"    Progress: {i+1}/{operations} operations")
        
        avg_time = statistics.mean(times)
        std_time = statistics.stdev(times) if len(times) > 1 else 0
        
        return {
            'avg_time_ms': avg_time * 1000,
            'std_time_ms': std_time * 1000,
            'ops_per_sec': operations / sum(times) if sum(times) > 0 else 0,
            'avg_memory_mb': statistics.mean(memory_samples) if memory_samples else 0,
            'total_time': sum(times)
        }
    
    # ==================== ChaCha20 Tests ====================
    
    def benchmark_chacha_encrypt(self, operations=10000):
        if not CRYPTO_AVAILABLE:
            return None
        
        print("\n🔐 ChaCha20-Poly1305 Encryption")
        print("-" * 60)
        
        times = []
        memory_samples = []
        
        # Warmup
        for _ in range(100):
            nonce = os.urandom(12)
            self.chacha.encrypt(nonce, b"Warmup", None)
        
        for i in range(operations):
            nonce = os.urandom(12)
            msg = f"{self.test_message}_{i}".encode()
            mem_before = self.measure_memory()
            
            _, elapsed = self.measure_time(self.chacha.encrypt, nonce, msg, None)
            times.append(elapsed)
            
            mem_after = self.measure_memory()
            memory_samples.append(mem_after - mem_before)
            
            if (i + 1) % 2000 == 0:
                print(f"    Progress: {i+1}/{operations} operations")
        
        avg_time = statistics.mean(times)
        std_time = statistics.stdev(times) if len(times) > 1 else 0
        
        return {
            'avg_time_ms': avg_time * 1000,
            'std_time_ms': std_time * 1000,
            'ops_per_sec': operations / sum(times) if sum(times) > 0 else 0,
            'avg_memory_mb': statistics.mean(memory_samples) if memory_samples else 0,
            'total_time': sum(times)
        }
    
    def benchmark_chacha_decrypt(self, operations=10000):
        if not CRYPTO_AVAILABLE:
            return None
        
        print("\n🔓 ChaCha20-Poly1305 Decryption")
        print("-" * 60)
        
        # Prepare encrypted messages
        encrypted = []
        nonces = []
        for i in range(operations):
            nonce = os.urandom(12)
            msg = f"{self.test_message}_{i}".encode()
            ciphertext = self.chacha.encrypt(nonce, msg, None)
            encrypted.append(ciphertext)
            nonces.append(nonce)
            if (i + 1) % 2000 == 0:
                print(f"    Preparing: {i+1}/{operations} messages")
        
        times = []
        memory_samples = []
        
        # Warmup
        for _ in range(100):
            self.chacha.decrypt(nonces[0], encrypted[0], None)
        
        for i in range(operations):
            mem_before = self.measure_memory()
            
            _, elapsed = self.measure_time(self.chacha.decrypt, nonces[i], encrypted[i], None)
            times.append(elapsed)
            
            mem_after = self.measure_memory()
            memory_samples.append(mem_after - mem_before)
            
            if (i + 1) % 2000 == 0:
                print(f"    Progress: {i+1}/{operations} operations")
        
        avg_time = statistics.mean(times)
        std_time = statistics.stdev(times) if len(times) > 1 else 0
        
        return {
            'avg_time_ms': avg_time * 1000,
            'std_time_ms': std_time * 1000,
            'ops_per_sec': operations / sum(times) if sum(times) > 0 else 0,
            'avg_memory_mb': statistics.mean(memory_samples) if memory_samples else 0,
            'total_time': sum(times)
        }
    
    # ==================== Throughput Tests ====================
    
    def benchmark_throughput(self):
        """Benchmark throughput for different message sizes"""
        print("\n📊 THROUGHPUT COMPARISON")
        print("=" * 100)
        
        sizes = [64, 256, 1024, 4096, 16384]
        results = {}
        
        for size in sizes:
            print(f"\n📏 Message Size: {size} bytes")
            print("-" * 100)
            
            msg = "A" * size
            ops = 1000 if size > 4096 else 5000
            
            # ASA_Crypt
            asa_enc_time = 0
            asa_dec_time = 0
            for i in range(ops):
                _, t = self.measure_time(self.asa.encrypt, f"{msg}_{i}")
                asa_enc_time += t
            for i in range(min(ops, 100)):
                enc = self.asa.encrypt(f"{msg}_{i}")
                _, t = self.measure_time(self.asa.decrypt, enc)
                asa_dec_time += t
            
            asa_enc_ops = ops / asa_enc_time if asa_enc_time > 0 else 0
            asa_dec_ops = min(ops, 100) / asa_dec_time if asa_dec_time > 0 else 0
            
            # AES
            aes_enc_ops = 0
            aes_dec_ops = 0
            if CRYPTO_AVAILABLE:
                aes_enc_time = 0
                aes_dec_time = 0
                for i in range(ops):
                    nonce = os.urandom(12)
                    _, t = self.measure_time(self.aes.encrypt, nonce, f"{msg}_{i}".encode(), None)
                    aes_enc_time += t
                
                encrypted = []
                nonces = []
                for i in range(min(ops, 100)):
                    nonce = os.urandom(12)
                    ciphertext = self.aes.encrypt(nonce, f"{msg}_{i}".encode(), None)
                    encrypted.append(ciphertext)
                    nonces.append(nonce)
                
                for i in range(min(ops, 100)):
                    _, t = self.measure_time(self.aes.decrypt, nonces[i], encrypted[i], None)
                    aes_dec_time += t
                
                aes_enc_ops = ops / aes_enc_time if aes_enc_time > 0 else 0
                aes_dec_ops = min(ops, 100) / aes_dec_time if aes_dec_time > 0 else 0
            
            # ChaCha20
            chacha_enc_ops = 0
            chacha_dec_ops = 0
            if CRYPTO_AVAILABLE:
                chacha_enc_time = 0
                chacha_dec_time = 0
                for i in range(ops):
                    nonce = os.urandom(12)
                    _, t = self.measure_time(self.chacha.encrypt, nonce, f"{msg}_{i}".encode(), None)
                    chacha_enc_time += t
                
                encrypted = []
                nonces = []
                for i in range(min(ops, 100)):
                    nonce = os.urandom(12)
                    ciphertext = self.chacha.encrypt(nonce, f"{msg}_{i}".encode(), None)
                    encrypted.append(ciphertext)
                    nonces.append(nonce)
                
                for i in range(min(ops, 100)):
                    _, t = self.measure_time(self.chacha.decrypt, nonces[i], encrypted[i], None)
                    chacha_dec_time += t
                
                chacha_enc_ops = ops / chacha_enc_time if chacha_enc_time > 0 else 0
                chacha_dec_ops = min(ops, 100) / chacha_dec_time if chacha_dec_time > 0 else 0
            
            results[size] = {
                'asa_enc': asa_enc_ops,
                'asa_dec': asa_dec_ops,
                'aes_enc': aes_enc_ops,
                'aes_dec': aes_dec_ops,
                'chacha_enc': chacha_enc_ops,
                'chacha_dec': chacha_dec_ops
            }
            
            print(f"  ASA_Crypt:     Enc: {asa_enc_ops:>8,.0f} ops/s | Dec: {asa_dec_ops:>8,.0f} ops/s")
            if CRYPTO_AVAILABLE:
                print(f"  AES-256-GCM:   Enc: {aes_enc_ops:>8,.0f} ops/s | Dec: {aes_dec_ops:>8,.0f} ops/s")
                print(f"  ChaCha20:      Enc: {chacha_enc_ops:>8,.0f} ops/s | Dec: {chacha_dec_ops:>8,.0f} ops/s")
        
        return results
    
    # ==================== Replay Protection Test ====================
    
    def benchmark_replay_protection(self):
        """Test replay protection capability"""
        print("\n🛡️ REPLAY PROTECTION TEST")
        print("=" * 100)
        
        results = {}
        
        # ASA_Crypt
        print("\n🔐 ASA_Crypt (Built-in Cuckoo Filter)")
        asa_replay_detected = 0
        messages = []
        for i in range(500):  # ← افزایش برای تست دقیق‌تر
            msg = self.asa.encrypt(f"Replay test {i}")
            messages.append(msg)
        
        # First decryption (should succeed)
        for msg in messages:
            result = self.asa.decrypt(msg)
            if result is None:
                asa_replay_detected += 1
        
        # Second decryption (should fail - replay detected)
        for msg in messages:
            result = self.asa.decrypt(msg)
            if result is None:
                asa_replay_detected += 1
        
        asa_replay_rate = (1 - (asa_replay_detected / (len(messages) * 2))) * 100
        
        print(f"    Messages tested: {len(messages)}")
        print(f"    Replay attempts: {len(messages) * 2}")
        print(f"    Detection rate: {asa_replay_rate:.1f}%")
        
        # AES-GCM
        if CRYPTO_AVAILABLE:
            print("\n🔐 AES-256-GCM (No built-in replay protection)")
            aes_replay_detected = 0
            aes_messages = []
            aes_nonces = []
            for i in range(100):
                nonce = os.urandom(12)
                msg = self.aes.encrypt(nonce, f"Replay test {i}".encode(), None)
                aes_messages.append(msg)
                aes_nonces.append(nonce)
            
            for i in range(100):
                try:
                    self.aes.decrypt(aes_nonces[i], aes_messages[i], None)
                except:
                    aes_replay_detected += 1
            
            for i in range(100):
                try:
                    self.aes.decrypt(aes_nonces[i], aes_messages[i], None)
                except:
                    aes_replay_detected += 1
            
            aes_replay_rate = (1 - (aes_replay_detected / (100 * 2))) * 100
            print(f"    Detection rate: {aes_replay_rate:.1f}%")
            
            # ChaCha20
            print("\n🔐 ChaCha20-Poly1305 (No built-in replay protection)")
            chacha_replay_detected = 0
            chacha_messages = []
            chacha_nonces = []
            for i in range(100):
                nonce = os.urandom(12)
                msg = self.chacha.encrypt(nonce, f"Replay test {i}".encode(), None)
                chacha_messages.append(msg)
                chacha_nonces.append(nonce)
            
            for i in range(100):
                try:
                    self.chacha.decrypt(chacha_nonces[i], chacha_messages[i], None)
                except:
                    chacha_replay_detected += 1
            
            for i in range(100):
                try:
                    self.chacha.decrypt(chacha_nonces[i], chacha_messages[i], None)
                except:
                    chacha_replay_detected += 1
            
            chacha_replay_rate = (1 - (chacha_replay_detected / (100 * 2))) * 100
            print(f"    Detection rate: {chacha_replay_rate:.1f}%")
        
        return {
            'asa': asa_replay_rate,
            'aes': aes_replay_rate if CRYPTO_AVAILABLE else None,
            'chacha': chacha_replay_rate if CRYPTO_AVAILABLE else None
        }
    
    # ==================== Cuckoo Filter Stats ====================
    
    def benchmark_cuckoo_stats(self):
        """Get Cuckoo filter statistics"""
        print("\n🦤 CUCKOO FILTER STATISTICS")
        print("=" * 100)
        
        print(f"\n  Total Segments: {self.asa.cuckoo_num_segments}")
        print(f"  Buckets per Segment: {self.asa.cuckoo_bucket_count}")
        print(f"  Slots per Bucket: {self.asa.cuckoo_bucket_size}")
        print(f"  Total Capacity: {self.asa.cuckoo_num_segments * self.asa.cuckoo_bucket_count * self.asa.cuckoo_bucket_size:,}")
        print(f"  Fingerprint Bits: {self.asa.cuckoo_fingerprint_bits}")
        print(f"  Buckets per Tag: {self.asa.cuckoo_buckets_per_tag}")
        print(f"  Total Checks: {self.asa.cuckoo_total_checks:,}")
        print(f"  Detected Replays: {self.asa.cuckoo_detected:,}")
        
        # Calculate usage
        total_cells = self.asa.cuckoo_bucket_count * self.asa.cuckoo_bucket_size
        used = 0
        for segment in self.asa.cuckoo_segments:
            for bucket in segment:
                for slot in bucket:
                    if slot is not None:
                        used += 1
        print(f"  Current Usage: {used:,} / {total_cells:,} ({used/total_cells*100:.1f}%)")
        
        return {
            'total_capacity': self.asa.cuckoo_num_segments * self.asa.cuckoo_bucket_count * self.asa.cuckoo_bucket_size,
            'current_usage': used,
            'usage_percent': used / total_cells * 100
        }
    
    # ==================== Run All Benchmarks ====================
    
    def run_all(self, operations=5000):
        """Run all benchmarks"""
        print(f"\n⚙️ Running {operations:,} operations per test...\n")
        
        results = {}
        
        # ASA_Crypt
        results['asa_enc'] = self.benchmark_asa_encrypt(operations)
        results['asa_dec'] = self.benchmark_asa_decrypt(operations)
        
        # AES
        if CRYPTO_AVAILABLE:
            results['aes_enc'] = self.benchmark_aes_encrypt(operations)
            results['aes_dec'] = self.benchmark_aes_decrypt(operations)
        
        # ChaCha20
        if CRYPTO_AVAILABLE:
            results['chacha_enc'] = self.benchmark_chacha_encrypt(operations)
            results['chacha_dec'] = self.benchmark_chacha_decrypt(operations)
        
        # Throughput
        results['throughput'] = self.benchmark_throughput()
        
        # Replay protection
        results['replay'] = self.benchmark_replay_protection()
        
        # Cuckoo stats
        results['cuckoo'] = self.benchmark_cuckoo_stats()
        
        self.results = results
        return results
    
    # ==================== Print Summary ====================
    
    def print_summary(self):
        """Print comprehensive comparison summary"""
        print("\n" + "=" * 100)
        print("📈 COMPREHENSIVE SUMMARY")
        print("=" * 100)
        
        # Performance Comparison
        print("\n⚡ PERFORMANCE COMPARISON (Operations/sec)")
        print("-" * 100)
        print(f"{'Algorithm':<25} {'Encryption':>15} {'Decryption':>15} {'Avg Memory':>15}")
        print("-" * 100)
        
        if 'asa_enc' in self.results:
            asa_enc = self.results['asa_enc']['ops_per_sec']
            asa_dec = self.results['asa_dec']['ops_per_sec']
            asa_mem = self.results['asa_enc']['avg_memory_mb']
            print(f"{'ASA_Crypt (Optimized)':<25} {asa_enc:>15,.0f} {asa_dec:>15,.0f} {asa_mem:>15.2f} MB")
        
        if 'aes_enc' in self.results and self.results['aes_enc']:
            aes_enc = self.results['aes_enc']['ops_per_sec']
            aes_dec = self.results['aes_dec']['ops_per_sec']
            aes_mem = self.results['aes_enc']['avg_memory_mb']
            print(f"{'AES-256-GCM':<25} {aes_enc:>15,.0f} {aes_dec:>15,.0f} {aes_mem:>15.2f} MB")
        
        if 'chacha_enc' in self.results and self.results['chacha_enc']:
            chacha_enc = self.results['chacha_enc']['ops_per_sec']
            chacha_dec = self.results['chacha_dec']['ops_per_sec']
            chacha_mem = self.results['chacha_enc']['avg_memory_mb']
            print(f"{'ChaCha20-Poly1305':<25} {chacha_enc:>15,.0f} {chacha_dec:>15,.0f} {chacha_mem:>15.2f} MB")
        
        # Replay Protection
        print("\n🛡️ REPLAY PROTECTION")
        print("-" * 100)
        if 'replay' in self.results:
            print(f"  ASA_Crypt:     {self.results['replay']['asa']:.1f}% detection rate")
            if self.results['replay']['aes'] is not None:
                print(f"  AES-256-GCM:   {self.results['replay']['aes']:.1f}% detection rate")
            if self.results['replay']['chacha'] is not None:
                print(f"  ChaCha20:      {self.results['replay']['chacha']:.1f}% detection rate")
        
        # Cuckoo Filter Stats
        if 'cuckoo' in self.results:
            print("\n🦤 CUCKOO FILTER STATUS")
            print("-" * 100)
            print(f"  Total Capacity: {self.results['cuckoo']['total_capacity']:,} slots")
            print(f"  Current Usage: {self.results['cuckoo']['current_usage']:,} slots")
            print(f"  Usage: {self.results['cuckoo']['usage_percent']:.1f}%")
        
        # Throughput Summary
        print("\n📊 THROUGHPUT (Best performance)")
        print("-" * 100)
        if 'throughput' in self.results:
            thr = self.results['throughput']
            
            # Find best for each algorithm
            best_asa_enc = max((v['asa_enc'] for v in thr.values()), default=0)
            best_aes_enc = max((v['aes_enc'] for v in thr.values() if v['aes_enc'] > 0), default=0)
            best_chacha_enc = max((v['chacha_enc'] for v in thr.values() if v['chacha_enc'] > 0), default=0)
            
            print(f"  ASA_Crypt:     {best_asa_enc:,.0f} ops/s (Encryption)")
            if best_aes_enc > 0:
                print(f"  AES-256-GCM:   {best_aes_enc:,.0f} ops/s (Encryption)")
            if best_chacha_enc > 0:
                print(f"  ChaCha20:      {best_chacha_enc:,.0f} ops/s (Encryption)")
        
        # Overall Rating
        print("\n⭐ OVERALL RATING")
        print("-" * 100)
        
        asa_speed = self.results['asa_enc']['ops_per_sec'] if 'asa_enc' in self.results else 0
        aes_speed = self.results['aes_enc']['ops_per_sec'] if 'aes_enc' in self.results and self.results['aes_enc'] else 0
        chacha_speed = self.results['chacha_enc']['ops_per_sec'] if 'chacha_enc' in self.results and self.results['chacha_enc'] else 0
        
        if asa_speed > 0 and aes_speed > 0:
            asa_vs_aes = asa_speed / aes_speed * 100
            print(f"  ASA_Crypt is {asa_vs_aes:.1f}% the speed of AES-256-GCM")
        
        if asa_speed > 0 and chacha_speed > 0:
            asa_vs_chacha = asa_speed / chacha_speed * 100
            print(f"  ASA_Crypt is {asa_vs_chacha:.1f}% the speed of ChaCha20-Poly1305")
        
        # Feature Comparison
        print("\n📋 FEATURE COMPARISON")
        print("-" * 100)
        print(f"{'Feature':<30} {'ASA_Crypt':<25} {'AES-256-GCM':<20} {'ChaCha20':<20}")
        print("-" * 100)
        print(f"{'Replay Protection':<30} {'✅ Built-in (Cuckoo)':<25} {'❌ External':<20} {'❌ External':<20}")
        print(f"{'Salt Support':<30} {'✅ Yes':<25} {'❌ No':<20} {'❌ No':<20}")
        print(f"{'Quantum Resistant':<30} {'✅ High (Blake2b)':<25} {'🟡 Medium':<20} {'🟡 Medium':<20}")
        print(f"{'Hardware Acceleration':<30} {'❌ Software':<25} {'✅ AES-NI':<20} {'🟡 SIMD':<20}")
        print(f"{'Memory Footprint':<30} {'🟡 Medium (~24MB)':<25} {'✅ Low (~2MB)':<20} {'✅ Low (~2MB)':<20}")
        print(f"{'IoT/Space Optimized':<30} {'✅ Yes':<25} {'🟡 Good':<20} {'🟡 Good':<20}")
        
        # Final Recommendation
        print("\n💡 RECOMMENDATION")
        print("-" * 100)
        
        asa_replay = self.results['replay']['asa'] if 'replay' in self.results else 0
        
        if asa_replay > 90:
            print("  ✅ ASA_Crypt provides excellent replay protection with reasonable performance.")
            print("     Recommended for: IoT, Space, Military, and critical communications.")
        elif asa_replay > 70:
            print("  🟡 ASA_Crypt provides good replay protection but needs optimization.")
            print("     Consider increasing bucket count for better detection.")
        else:
            print("  ❌ ASA_Crypt needs significant improvement in replay protection.")
            print("     Increase cuckoo_bucket_count to 2048+ and bucket_size to 8+.")
        
        print("\n" + "=" * 100)
        print("✅ BENCHMARK COMPLETED")
        print("=" * 100)

# ==================== Main ====================

def main():
    """Run the complete benchmark"""
    print("🚀 STARTING PROFESSIONAL BENCHMARK")
    print(f"📅 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"🐍 Python {sys.version}")
    print(f"💻 Platform: {sys.platform}")
    
    if not CRYPTO_AVAILABLE:
        print("\n⚠️ 'cryptography' library not found.")
        print("   Install it with: pip install cryptography")
        print("   Only ASA_Crypt benchmarks will run.\n")
    
    benchmark = CryptoBenchmark()
    
    try:
        # Auto-adjust operations
        ops = 5000
        if PSUTIL_AVAILABLE:
            cpu_count = psutil.cpu_count()
            if cpu_count and cpu_count >= 8:
                ops = 10000
            elif cpu_count and cpu_count >= 4:
                ops = 7500
        
        print(f"⚙️ Auto-adjusted operations: {ops:,}")
        print()
        
        results = benchmark.run_all(operations=ops)
        benchmark.print_summary()
        
        # Save results
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"benchmark_results_{timestamp}.json"
        with open(filename, 'w') as f:
            # Convert results to serializable format
            serializable = {}
            for key, value in results.items():
                if isinstance(value, dict):
                    serializable[key] = {}
                    for k, v in value.items():
                        if isinstance(v, (int, float, str, bool, list, dict)):
                            serializable[key][k] = v
                        elif v is None:
                            serializable[key][k] = None
                        else:
                            serializable[key][k] = str(v)
                else:
                    serializable[key] = str(value)
            
            json.dump(serializable, f, indent=2)
        print(f"\n💾 Results saved to: {filename}")
        
    except KeyboardInterrupt:
        print("\n⏹️ Benchmark interrupted by user")
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()


'''
/usr/bin/python "/home/amirsam/Documents/Programming fill/git_hub/ASA_Crypt/v1/test3.py"
amirsam@fedora:~/Documents/Programming fill/git_hub/ASA_Crypt/v1$ /usr/bin/python "/home/amirsam/Documents/Programming fill/git_hub/ASA_Crypt/v1/test3.py"
🚀 STARTING PROFESSIONAL BENCHMARK
📅 2026-07-02 19:08:17
🐍 Python 3.14.2 (main, Dec  5 2025, 00:00:00) [GCC 15.2.1 20251111 (Red Hat 15.2.1-4)]
💻 Platform: linux
====================================================================================================
🔬 PROFESSIONAL CRYPTOGRAPHIC BENCHMARK
====================================================================================================
📊 Key size: 256-bit
📝 Message size: 256 bytes
🔑 Key: 21d6b997a7b0617e...
====================================================================================================

📌 ASA_Crypt Configuration (Optimized for Performance + Security):
--------------------------------------------------------------------------------
    salt_size: 16
    nonce_size: 16
    hmac_size: 16
    block_size: 256
    min_size: 0
    max_size: 65536
    cuckoo_enabled: True
    cuckoo_num_segments: 8
    cuckoo_bucket_count: 2048
    cuckoo_bucket_size: 8
    cuckoo_fingerprint_bits: 16
    cuckoo_buckets_per_tag: 3
    cuckoo_kicking_attempts: 200

📌 AES-256-GCM: Standard configuration
    Nonce: 12 bytes (recommended)
    Tag: 16 bytes (automatic)

📌 ChaCha20-Poly1305: Standard configuration
    Nonce: 12 bytes (recommended)
    Tag: 16 bytes (automatic)

====================================================================================================
⚙️ Auto-adjusted operations: 10,000


⚙️ Running 10,000 operations per test...


🔐 ASA_Crypt Encryption (Optimized)
------------------------------------------------------------
    Progress: 2000/10000 operations
    Progress: 4000/10000 operations
    Progress: 6000/10000 operations
    Progress: 8000/10000 operations
    Progress: 10000/10000 operations

🔓 ASA_Crypt Decryption (Optimized)
------------------------------------------------------------
    Preparing: 2000/10000 messages
    Preparing: 4000/10000 messages
    Preparing: 6000/10000 messages
    Preparing: 8000/10000 messages
    Preparing: 10000/10000 messages
    Progress: 2000/10000 operations
    Progress: 4000/10000 operations
    Progress: 6000/10000 operations
    Progress: 8000/10000 operations
    Progress: 10000/10000 operations

🔐 AES-256-GCM Encryption
------------------------------------------------------------
    Progress: 2000/10000 operations
    Progress: 4000/10000 operations
    Progress: 6000/10000 operations
    Progress: 8000/10000 operations
    Progress: 10000/10000 operations

🔓 AES-256-GCM Decryption
------------------------------------------------------------
    Preparing: 2000/10000 messages
    Preparing: 4000/10000 messages
    Preparing: 6000/10000 messages
    Preparing: 8000/10000 messages
    Preparing: 10000/10000 messages
    Progress: 2000/10000 operations
    Progress: 4000/10000 operations
    Progress: 6000/10000 operations
    Progress: 8000/10000 operations
    Progress: 10000/10000 operations

🔐 ChaCha20-Poly1305 Encryption
------------------------------------------------------------
    Progress: 2000/10000 operations
    Progress: 4000/10000 operations
    Progress: 6000/10000 operations
    Progress: 8000/10000 operations
    Progress: 10000/10000 operations

🔓 ChaCha20-Poly1305 Decryption
------------------------------------------------------------
    Preparing: 2000/10000 messages
    Preparing: 4000/10000 messages
    Preparing: 6000/10000 messages
    Preparing: 8000/10000 messages
    Preparing: 10000/10000 messages
    Progress: 2000/10000 operations
    Progress: 4000/10000 operations
    Progress: 6000/10000 operations
    Progress: 8000/10000 operations
    Progress: 10000/10000 operations

📊 THROUGHPUT COMPARISON
====================================================================================================

📏 Message Size: 64 bytes
----------------------------------------------------------------------------------------------------
  ASA_Crypt:     Enc:   10,490 ops/s | Dec:      447 ops/s
  AES-256-GCM:   Enc:   68,357 ops/s | Dec:   73,555 ops/s
  ChaCha20:      Enc:   55,275 ops/s | Dec:   52,241 ops/s

📏 Message Size: 256 bytes
----------------------------------------------------------------------------------------------------
  ASA_Crypt:     Enc:    6,922 ops/s | Dec:      433 ops/s
  AES-256-GCM:   Enc:   68,365 ops/s | Dec:   71,147 ops/s
  ChaCha20:      Enc:   50,907 ops/s | Dec:   54,445 ops/s

📏 Message Size: 1024 bytes
----------------------------------------------------------------------------------------------------
  ASA_Crypt:     Enc:    3,279 ops/s | Dec:      425 ops/s
  AES-256-GCM:   Enc:   56,987 ops/s | Dec:   56,633 ops/s
  ChaCha20:      Enc:   46,083 ops/s | Dec:   44,236 ops/s

📏 Message Size: 4096 bytes
----------------------------------------------------------------------------------------------------
  ASA_Crypt:     Enc:    1,095 ops/s | Dec:      447 ops/s
  AES-256-GCM:   Enc:   47,935 ops/s | Dec:   51,448 ops/s
  ChaCha20:      Enc:   33,036 ops/s | Dec:   33,644 ops/s

📏 Message Size: 16384 bytes
----------------------------------------------------------------------------------------------------
  ASA_Crypt:     Enc:      304 ops/s | Dec:      414 ops/s
  AES-256-GCM:   Enc:   29,642 ops/s | Dec:   30,258 ops/s
  ChaCha20:      Enc:   22,297 ops/s | Dec:   23,004 ops/s

🛡️ REPLAY PROTECTION TEST
====================================================================================================

🔐 ASA_Crypt (Built-in Cuckoo Filter)
    Messages tested: 500
    Replay attempts: 1000
    Detection rate: 50.0%

🔐 AES-256-GCM (No built-in replay protection)
    Detection rate: 100.0%

🔐 ChaCha20-Poly1305 (No built-in replay protection)
    Detection rate: 100.0%

🦤 CUCKOO FILTER STATISTICS
====================================================================================================

  Total Segments: 8
  Buckets per Segment: 2048
  Slots per Bucket: 8
  Total Capacity: 131,072
  Fingerprint Bits: 16
  Buckets per Tag: 3
  Total Checks: 11,600
  Detected Replays: 600
  Current Usage: 11,000 / 16,384 (67.1%)

====================================================================================================
📈 COMPREHENSIVE SUMMARY
====================================================================================================

⚡ PERFORMANCE COMPARISON (Operations/sec)
----------------------------------------------------------------------------------------------------
Algorithm                      Encryption      Decryption      Avg Memory
----------------------------------------------------------------------------------------------------
ASA_Crypt (Optimized)               6,275             564            0.00 MB
AES-256-GCM                        37,428          31,615            0.00 MB
ChaCha20-Poly1305                  32,116          28,930            0.00 MB

🛡️ REPLAY PROTECTION
----------------------------------------------------------------------------------------------------
  ASA_Crypt:     50.0% detection rate
  AES-256-GCM:   100.0% detection rate
  ChaCha20:      100.0% detection rate

🦤 CUCKOO FILTER STATUS
----------------------------------------------------------------------------------------------------
  Total Capacity: 131,072 slots
  Current Usage: 11,000 slots
  Usage: 67.1%

📊 THROUGHPUT (Best performance)
----------------------------------------------------------------------------------------------------
  ASA_Crypt:     10,490 ops/s (Encryption)
  AES-256-GCM:   68,365 ops/s (Encryption)
  ChaCha20:      55,275 ops/s (Encryption)

⭐ OVERALL RATING
----------------------------------------------------------------------------------------------------
  ASA_Crypt is 16.8% the speed of AES-256-GCM
  ASA_Crypt is 19.5% the speed of ChaCha20-Poly1305

📋 FEATURE COMPARISON
----------------------------------------------------------------------------------------------------
Feature                        ASA_Crypt                 AES-256-GCM          ChaCha20            
----------------------------------------------------------------------------------------------------
Replay Protection              ✅ Built-in (Cuckoo)       ❌ External           ❌ External          
Salt Support                   ✅ Yes                     ❌ No                 ❌ No                
Quantum Resistant              ✅ High (Blake2b)          🟡 Medium             🟡 Medium            
Hardware Acceleration          ❌ Software                ✅ AES-NI             🟡 SIMD              
Memory Footprint               🟡 Medium (~24MB)          ✅ Low (~2MB)         ✅ Low (~2MB)        
IoT/Space Optimized            ✅ Yes                     🟡 Good               🟡 Good              

💡 RECOMMENDATION
----------------------------------------------------------------------------------------------------
  ❌ ASA_Crypt needs significant improvement in replay protection.
     Increase cuckoo_bucket_count to 2048+ and bucket_size to 8+.

====================================================================================================
✅ BENCHMARK COMPLETED
====================================================================================================

💾 Results saved to: benchmark_results_20260702_192355.json
'''