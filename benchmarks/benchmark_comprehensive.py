"""
benchmark_try_27.py - Comprehensive Benchmark for ASA_Crypt
Fixed version with proper key handling
"""

import time
import statistics
import sys
import gc
import base64
import os
from asa_crypt import ASA_Crypt
import tracemalloc

# Try to import psutil, but don't fail if not available
try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False
    print("⚠️ psutil not installed - memory benchmarks will be limited")

class Benchmark:
    """Comprehensive benchmark for ASA_Crypt"""
    
    def __init__(self):
        # Use a proper 32-byte key for Blake2s
        # Blake2s max key length is 32 bytes
        self.key = b"benchmark_key_32_bytes_secure_"
        # Ensure key is exactly 32 bytes
        if len(self.key) != 32:
            # Pad or truncate to 32 bytes
            if len(self.key) > 32:
                self.key = self.key[:32]
            else:
                self.key = self.key.ljust(32, b'0')
        
        print(f"Key length: {len(self.key)} bytes (should be 32)")
        self.crypt = ASA_Crypt(self.key)
        self.results = {}
        self.total_operations = 1_000_000
        
    def measure_memory(self, func, *args, **kwargs):
        """Measure memory usage of a function"""
        gc.collect()
        tracemalloc.start()
        
        # Get baseline memory
        baseline = tracemalloc.get_traced_memory()[1]
        
        result = func(*args, **kwargs)
        
        # Get peak memory
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        
        return result, peak - baseline
    
    def run_encryption_benchmark(self):
        """Benchmark encryption performance"""
        print("\n" + "="*80)
        print("🔐 ENCRYPTION BENCHMARK (1,000,000 operations)")
        print("="*80)
        
        plaintext = "Benchmark test message for performance evaluation"
        operations = 100_000  # 100k per batch to manage memory
        
        times = []
        memory_usage = []
        cpu_times = []
        
        for batch in range(10):  # 10 batches of 100k = 1M
            print(f"\nBatch {batch+1}/10: Running {operations} encryptions...")
            
            # Measure time
            start_time = time.perf_counter()
            start_cpu = time.process_time()
            
            encrypted_messages = []
            for i in range(operations):
                encrypted = self.crypt.encrypt(plaintext + f"_{i}")
                encrypted_messages.append(encrypted)
                
            end_cpu = time.process_time()
            end_time = time.perf_counter()
            
            batch_time = end_time - start_time
            batch_cpu = end_cpu - start_cpu
            times.append(batch_time)
            cpu_times.append(batch_cpu)
            
            # Measure memory of one batch
            batch_size = sys.getsizeof(encrypted_messages)
            for msg in encrypted_messages[:1000]:  # Sample
                batch_size += sys.getsizeof(msg)
            memory_usage.append(batch_size)
            
            print(f"  Time: {batch_time:.3f}s | CPU: {batch_cpu:.3f}s | "
                  f"Memory: {batch_size / 1024:.2f}KB")
            
            # Clear to prevent memory bloat
            del encrypted_messages
            gc.collect()
        
        self.results['encryption'] = {
            'total_time': sum(times),
            'avg_time': statistics.mean(times),
            'median_time': statistics.median(times),
            'std_dev': statistics.stdev(times) if len(times) > 1 else 0,
            'total_cpu': sum(cpu_times),
            'avg_cpu': statistics.mean(cpu_times),
            'memory_usage': statistics.mean(memory_usage),
            'ops_per_second': self.total_operations / sum(times),
            'avg_time_per_op': (sum(times) / self.total_operations) * 1000  # ms
        }
        
        return self.results['encryption']
    
    def run_decryption_benchmark(self):
        """Benchmark decryption performance"""
        print("\n" + "="*80)
        print("🔓 DECRYPTION BENCHMARK (1,000,000 operations)")
        print("="*80)
        
        # Generate encrypted messages first
        print("Generating encrypted messages...")
        plaintext = "Benchmark decryption test"
        encrypted_messages = []
        for i in range(100_000):  # 100k unique messages
            msg = plaintext + f"_{i}"
            encrypted = self.crypt.encrypt(msg)
            encrypted_messages.append(encrypted)
        
        print(f"Generated {len(encrypted_messages)} encrypted messages")
        
        times = []
        memory_usage = []
        cpu_times = []
        
        # Decrypt in batches
        for batch in range(10):  # 10 batches of 10k = 100k decrypts (limited by memory)
            batch_size = 10_000
            start_idx = batch * batch_size
            end_idx = min((batch + 1) * batch_size, len(encrypted_messages))
            batch_msgs = encrypted_messages[start_idx:end_idx]
            
            print(f"\nBatch {batch+1}/10: Decrypting {len(batch_msgs)} messages...")
            
            # Measure time
            start_time = time.perf_counter()
            start_cpu = time.process_time()
            
            decrypted_messages = []
            for encrypted in batch_msgs:
                decrypted = self.crypt.decrypt(encrypted)
                decrypted_messages.append(decrypted)
                
            end_cpu = time.process_time()
            end_time = time.perf_counter()
            
            batch_time = end_time - start_time
            batch_cpu = end_cpu - start_cpu
            times.append(batch_time)
            cpu_times.append(batch_cpu)
            
            # Memory
            batch_size_bytes = sys.getsizeof(decrypted_messages)
            for msg in decrypted_messages[:100]:
                if msg:
                    batch_size_bytes += sys.getsizeof(msg)
            memory_usage.append(batch_size_bytes)
            
            print(f"  Time: {batch_time:.3f}s | CPU: {batch_cpu:.3f}s | "
                  f"Memory: {batch_size_bytes / 1024:.2f}KB")
            
            del decrypted_messages
            gc.collect()
        
        total_decrypted = batch * batch_size + batch_size
        self.results['decryption'] = {
            'total_time': sum(times),
            'avg_time': statistics.mean(times),
            'median_time': statistics.median(times),
            'std_dev': statistics.stdev(times) if len(times) > 1 else 0,
            'total_cpu': sum(cpu_times),
            'avg_cpu': statistics.mean(cpu_times),
            'memory_usage': statistics.mean(memory_usage),
            'ops_per_second': total_decrypted / sum(times) if sum(times) > 0 else 0,
            'avg_time_per_op': (sum(times) / total_decrypted) * 1000 if total_decrypted > 0 else 0  # ms
        }
        
        return self.results['decryption']
    
    def run_cuckoo_filter_benchmark(self):
        """Benchmark cuckoo filter operations"""
        print("\n" + "="*80)
        print("🦤 CUCKOO FILTER BENCHMARK (1,000,000 checks)")
        print("="*80)
        
        # Create a new crypt instance with larger cuckoo filter
        crypt = ASA_Crypt(
            self.key,
            cuckoo_bucket_count=1024,
            cuckoo_bucket_size=8,
            cuckoo_num_segments=8,
            cuckoo_kicking_attempts=200
        )
        
        # Pre-fill filter with some entries
        print("Pre-filling cuckoo filter...")
        for i in range(1000):
            tag = os.urandom(16)
            crypt.check_tag(tag)  # Add to filter
        
        # Now benchmark checks
        print("\nRunning 1,000,000 cuckoo filter checks...")
        
        tags = [os.urandom(16) for _ in range(1000)]  # Pre-generate tags
        
        times = []
        cpu_times = []
        detected_count = 0
        
        for batch in range(10):  # 10 batches of 100k = 1M
            batch_size = 100_000
            start_time = time.perf_counter()
            start_cpu = time.process_time()
            
            for i in range(batch_size):
                tag = tags[i % len(tags)]
                if crypt.check_tag(tag):
                    detected_count += 1
            
            end_cpu = time.process_time()
            end_time = time.perf_counter()
            
            batch_time = end_time - start_time
            batch_cpu = end_cpu - start_cpu
            times.append(batch_time)
            cpu_times.append(batch_cpu)
            
            print(f"Batch {batch+1}/10: {batch_time:.3f}s | "
                  f"Detected: {detected_count}")
        
        self.results['cuckoo_filter'] = {
            'total_time': sum(times),
            'avg_time': statistics.mean(times),
            'median_time': statistics.median(times),
            'std_dev': statistics.stdev(times) if len(times) > 1 else 0,
            'total_cpu': sum(cpu_times),
            'avg_cpu': statistics.mean(cpu_times),
            'ops_per_second': self.total_operations / sum(times) if sum(times) > 0 else 0,
            'avg_time_per_op': (sum(times) / self.total_operations) * 1000 if self.total_operations > 0 else 0,  # ms
            'detected_count': detected_count,
            'detection_rate': detected_count / self.total_operations * 100 if self.total_operations > 0 else 0
        }
        
        return self.results['cuckoo_filter']
    
    def run_throughput_benchmark(self):
        """Benchmark throughput with different message sizes"""
        print("\n" + "="*80)
        print("📊 THROUGHPUT BENCHMARK (Different message sizes)")
        print("="*80)
        
        message_sizes = [16, 64, 256, 1024, 4096, 16384]
        results = {}
        
        for size in message_sizes:
            print(f"\nTesting {size} bytes messages...")
            plaintext = "A" * size
            operations = 10_000  # 10k per size
            
            start_time = time.perf_counter()
            encrypted_messages = []
            
            for i in range(operations):
                encrypted = self.crypt.encrypt(plaintext + f"_{i}")
                encrypted_messages.append(encrypted)
            
            end_time = time.perf_counter()
            
            encrypt_time = end_time - start_time
            
            # Decrypt them
            start_time = time.perf_counter()
            for encrypted in encrypted_messages:
                self.crypt.decrypt(encrypted)
            end_time = time.perf_counter()
            
            decrypt_time = end_time - start_time
            
            results[size] = {
                'encrypt_time': encrypt_time,
                'decrypt_time': decrypt_time,
                'encrypt_ops_per_sec': operations / encrypt_time if encrypt_time > 0 else 0,
                'decrypt_ops_per_sec': operations / decrypt_time if decrypt_time > 0 else 0,
                'encrypt_throughput': (size * operations) / encrypt_time / 1024 / 1024 if encrypt_time > 0 else 0,  # MB/s
                'decrypt_throughput': (size * operations) / decrypt_time / 1024 / 1024 if decrypt_time > 0 else 0,  # MB/s
            }
            
            print(f"  Enc: {encrypt_time:.3f}s | {results[size]['encrypt_ops_per_sec']:,.0f} ops/s | "
                  f"{results[size]['encrypt_throughput']:.2f} MB/s")
            print(f"  Dec: {decrypt_time:.3f}s | {results[size]['decrypt_ops_per_sec']:,.0f} ops/s | "
                  f"{results[size]['decrypt_throughput']:.2f} MB/s")
            
            del encrypted_messages
            gc.collect()
        
        self.results['throughput'] = results
        return results
    
    def run_security_benchmark(self):
        """Benchmark security-related operations"""
        print("\n" + "="*80)
        print("🛡️ SECURITY BENCHMARK (Integrity checks)")
        print("="*80)
        
        plaintext = "Security test message"
        operations = 10_000  # Reduced for speed
        
        # Generate messages
        print(f"Generating {operations} encrypted messages...")
        encrypted_messages = []
        for i in range(operations):
            msg = plaintext + f"_{i}"
            encrypted = self.crypt.encrypt(msg)
            encrypted_messages.append(encrypted)
        
        # Tamper with some messages
        print("Tampering with messages...")
        tampered_count = 0
        start_time = time.perf_counter()
        
        for i, enc in enumerate(encrypted_messages[:operations]):
            if i % 10 == 0:  # Tamper 10%
                decoded = bytearray(base64.b64decode(enc))
                if len(decoded) > 20:
                    decoded[20] = decoded[20] ^ 0xFF
                    tampered = base64.b64encode(bytes(decoded)).decode('ascii')
                else:
                    tampered = enc
            else:
                tampered = enc
            
            result = self.crypt.decrypt(tampered)
            if i % 10 == 0:
                if result is None:
                    tampered_count += 1
        
        end_time = time.perf_counter()
        
        print(f"Tampered messages detected: {tampered_count}/{operations//10}")
        print(f"Detection accuracy: {tampered_count/(operations//10)*100:.2f}%")
        
        self.results['security'] = {
            'detected': tampered_count,
            'total_tampered': operations // 10,
            'accuracy': tampered_count / (operations // 10) * 100 if operations // 10 > 0 else 0,
            'check_time': end_time - start_time,
            'checks_per_second': operations / (end_time - start_time) if (end_time - start_time) > 0 else 0
        }
        
        return self.results['security']
    
    def run_memory_benchmark(self):
        """Benchmark memory usage over time"""
        print("\n" + "="*80)
        print("🧠 MEMORY BENCHMARK (Memory monitoring)")
        print("="*80)
        
        memory_samples = []
        
        if PSUTIL_AVAILABLE:
            process = psutil.Process(os.getpid())
            print("Running operations while monitoring memory...")
            
            for i in range(50):  # 50 samples
                # Encrypt some messages
                for _ in range(1000):
                    self.crypt.encrypt(f"Memory test {i}_{_}")
                
                # Sample memory
                mem_info = process.memory_info()
                memory_samples.append(mem_info.rss / 1024 / 1024)  # MB
                
                if i % 10 == 0:
                    print(f"Sample {i+1}/50: {memory_samples[-1]:.2f} MB")
                
                # Clear some memory
                gc.collect()
        else:
            print("⚠️ psutil not available - using tracemalloc for memory measurement")
            tracemalloc.start()
            for i in range(50):
                for _ in range(1000):
                    self.crypt.encrypt(f"Memory test {i}_{_}")
                
                current, peak = tracemalloc.get_traced_memory()
                memory_samples.append(peak / 1024 / 1024)  # MB
                
                if i % 10 == 0:
                    print(f"Sample {i+1}/50: {memory_samples[-1]:.2f} MB (peak)")
                
                gc.collect()
            tracemalloc.stop()
        
        self.results['memory'] = {
            'min_memory': min(memory_samples) if memory_samples else 0,
            'max_memory': max(memory_samples) if memory_samples else 0,
            'avg_memory': statistics.mean(memory_samples) if memory_samples else 0,
            'median_memory': statistics.median(memory_samples) if memory_samples else 0,
            'std_dev': statistics.stdev(memory_samples) if len(memory_samples) > 1 else 0
        }
        
        print(f"\nMemory statistics:")
        print(f"  Min: {self.results['memory']['min_memory']:.2f} MB")
        print(f"  Max: {self.results['memory']['max_memory']:.2f} MB")
        print(f"  Avg: {self.results['memory']['avg_memory']:.2f} MB")
        
        return self.results['memory']
    
    def print_summary(self):
        """Print comprehensive benchmark summary"""
        print("\n" + "="*80)
        print("📈 BENCHMARK SUMMARY REPORT")
        print("="*80)
        
        # Encryption summary
        enc = self.results.get('encryption', {})
        print("\n🔐 ENCRYPTION:")
        print(f"  Total time: {enc.get('total_time', 0):.3f}s")
        print(f"  Average time: {enc.get('avg_time', 0):.3f}s per 100k ops")
        print(f"  Time per op: {enc.get('avg_time_per_op', 0):.4f}ms")
        print(f"  Operations/sec: {enc.get('ops_per_second', 0):,.0f}")
        print(f"  CPU time: {enc.get('total_cpu', 0):.3f}s")
        print(f"  Memory usage: {enc.get('memory_usage', 0):.2f} KB per batch")
        
        # Decryption summary
        dec = self.results.get('decryption', {})
        if dec:
            print("\n🔓 DECRYPTION:")
            print(f"  Total time: {dec.get('total_time', 0):.3f}s")
            print(f"  Average time: {dec.get('avg_time', 0):.3f}s per batch")
            print(f"  Time per op: {dec.get('avg_time_per_op', 0):.4f}ms")
            print(f"  Operations/sec: {dec.get('ops_per_second', 0):,.0f}")
            print(f"  CPU time: {dec.get('total_cpu', 0):.3f}s")
            print(f"  Memory usage: {dec.get('memory_usage', 0):.2f} KB per batch")
        
        # Cuckoo filter summary
        cf = self.results.get('cuckoo_filter', {})
        print("\n🦤 CUCKOO FILTER:")
        print(f"  Total checks: 1,000,000")
        print(f"  Total time: {cf.get('total_time', 0):.3f}s")
        print(f"  Time per check: {cf.get('avg_time_per_op', 0):.6f}ms")
        print(f"  Checks/sec: {cf.get('ops_per_second', 0):,.0f}")
        print(f"  Replays detected: {cf.get('detected_count', 0):,}")
        print(f"  Detection rate: {cf.get('detection_rate', 0):.2f}%")
        
        # Throughput summary
        thr = self.results.get('throughput', {})
        if thr:
            print("\n📊 THROUGHPUT (Best performance):")
            best_enc_throughput = max((v['encrypt_throughput'] for v in thr.values()), default=0)
            best_dec_throughput = max((v['decrypt_throughput'] for v in thr.values()), default=0)
            best_size = max(thr.items(), key=lambda x: x[1]['encrypt_throughput'])[0] if thr else 0
            print(f"  Best encryption throughput: {best_enc_throughput:.2f} MB/s (at {best_size} bytes)")
            print(f"  Best decryption throughput: {best_dec_throughput:.2f} MB/s")
        
        # Security summary
        sec = self.results.get('security', {})
        print("\n🛡️ SECURITY:")
        print(f"  Tamper detection accuracy: {sec.get('accuracy', 0):.2f}%")
        print(f"  Integrity checks/sec: {sec.get('checks_per_second', 0):,.0f}")
        
        # Memory summary
        mem = self.results.get('memory', {})
        print("\n🧠 MEMORY USAGE:")
        print(f"  Average: {mem.get('avg_memory', 0):.2f} MB")
        print(f"  Peak: {mem.get('max_memory', 0):.2f} MB")
        print(f"  Standard deviation: {mem.get('std_dev', 0):.2f} MB")
        
        # Overall rating
        print("\n" + "="*80)
        print("⭐ OVERALL PERFORMANCE RATING")
        print("="*80)
        
        enc_ops = enc.get('ops_per_second', 0)
        dec_ops = dec.get('ops_per_second', 0) if dec else 0
        
        if enc_ops > 10000 and dec_ops > 5000:
            rating = "🚀 EXCELLENT"
        elif enc_ops > 5000 and dec_ops > 2000:
            rating = "✅ GOOD"
        elif enc_ops > 1000 and dec_ops > 500:
            rating = "⚠️ AVERAGE"
        else:
            rating = "❌ NEEDS OPTIMIZATION"
        
        print(f"\n  Rating: {rating}")
        print(f"  Encryption: {enc_ops:,.0f} ops/sec")
        print(f"  Decryption: {dec_ops:,.0f} ops/sec")
        print(f"  Cuckoo filter: {cf.get('ops_per_second', 0):,.0f} checks/sec")
        
        # Recommendations
        print("\n💡 RECOMMENDATIONS:")
        if enc_ops < 5000:
            print("  ⚡ Consider optimizing encryption loop")
        if dec_ops < 2000 and dec:
            print("  ⚡ Consider optimizing decryption loop")
        if cf.get('ops_per_second', 0) < 50000:
            print("  ⚡ Cuckoo filter is slow - consider larger buckets")
        if mem.get('max_memory', 0) > 500:
            print("  ⚡ High memory usage - consider batch processing")
        
        print("\n" + "="*80)

def main():
    """Run all benchmarks"""
    print("🚀 STARTING COMPREHENSIVE BENCHMARK")
    print(f"Total operations: 1,000,000")
    print(f"Python version: {sys.version}")
    
    benchmark = Benchmark()
    
    try:
        # Run benchmarks
        benchmark.run_encryption_benchmark()
        benchmark.run_cuckoo_filter_benchmark()
        benchmark.run_throughput_benchmark()
        benchmark.run_security_benchmark()
        benchmark.run_memory_benchmark()
        
        # Try decryption (may be limited by memory)
        try:
            benchmark.run_decryption_benchmark()
        except MemoryError:
            print("\n⚠️ Decryption benchmark skipped due to memory constraints")
        except Exception as e:
            print(f"\n⚠️ Decryption benchmark error: {e}")
        
        # Print summary
        benchmark.print_summary()
        
    except KeyboardInterrupt:
        print("\n\n⏹️ Benchmark interrupted by user")
    except Exception as e:
        print(f"\n❌ Error during benchmark: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()

'''
/usr/bin/python "/home/amirsam/Documents/Programming fill/git_hub/ASA_Crypt/v1/test.py"
amirsam@fedora:~/Documents/Programming fill/git_hub/ASA_Crypt/v1$ /usr/bin/python "/home/amirsam/Documents/Programming fill/git_hub/ASA_Crypt/v1/test.py"
🚀 STARTING COMPREHENSIVE BENCHMARK
Total operations: 1,000,000
Python version: 3.14.2 (main, Dec  5 2025, 00:00:00) [GCC 15.2.1 20251111 (Red Hat 15.2.1-4)]
Key length: 32 bytes (should be 32)

================================================================================
🔐 ENCRYPTION BENCHMARK (1,000,000 operations)
================================================================================

Batch 1/10: Running 100000 encryptions...
  Time: 3.328s | CPU: 3.308s | Memory: 962.84KB

Batch 2/10: Running 100000 encryptions...
  Time: 3.106s | CPU: 3.093s | Memory: 962.84KB

Batch 3/10: Running 100000 encryptions...
  Time: 3.093s | CPU: 3.081s | Memory: 962.84KB

Batch 4/10: Running 100000 encryptions...
  Time: 3.057s | CPU: 3.046s | Memory: 962.84KB

Batch 5/10: Running 100000 encryptions...
  Time: 3.077s | CPU: 3.066s | Memory: 962.84KB

Batch 6/10: Running 100000 encryptions...
  Time: 3.125s | CPU: 3.113s | Memory: 962.84KB

Batch 7/10: Running 100000 encryptions...
  Time: 3.041s | CPU: 3.030s | Memory: 962.84KB

Batch 8/10: Running 100000 encryptions...
  Time: 3.076s | CPU: 3.066s | Memory: 962.84KB

Batch 9/10: Running 100000 encryptions...
  Time: 3.076s | CPU: 3.065s | Memory: 962.84KB

Batch 10/10: Running 100000 encryptions...
  Time: 3.062s | CPU: 3.051s | Memory: 962.84KB

================================================================================
🦤 CUCKOO FILTER BENCHMARK (1,000,000 checks)
================================================================================
Pre-filling cuckoo filter...

Running 1,000,000 cuckoo filter checks...
Batch 1/10: 0.952s | Detected: 99000
Batch 2/10: 0.350s | Detected: 199000
Batch 3/10: 0.354s | Detected: 299000
Batch 4/10: 0.355s | Detected: 399000
Batch 5/10: 0.352s | Detected: 499000
Batch 6/10: 0.353s | Detected: 599000
Batch 7/10: 0.357s | Detected: 699000
Batch 8/10: 0.353s | Detected: 799000
Batch 9/10: 0.351s | Detected: 899000
Batch 10/10: 0.356s | Detected: 999000

================================================================================
📊 THROUGHPUT BENCHMARK (Different message sizes)
================================================================================

Testing 16 bytes messages...
  Enc: 0.259s | 38,633 ops/s | 0.59 MB/s
  Dec: 1.329s | 7,527 ops/s | 0.11 MB/s

Testing 64 bytes messages...
  Enc: 0.374s | 26,755 ops/s | 1.63 MB/s
  Dec: 1.337s | 7,481 ops/s | 0.46 MB/s

Testing 256 bytes messages...
  Enc: 0.820s | 12,198 ops/s | 2.98 MB/s
  Dec: 1.333s | 7,501 ops/s | 1.83 MB/s

Testing 1024 bytes messages...
  Enc: 2.523s | 3,963 ops/s | 3.87 MB/s
  Dec: 1.438s | 6,956 ops/s | 6.79 MB/s

Testing 4096 bytes messages...
  Enc: 9.293s | 1,076 ops/s | 4.20 MB/s
  Dec: 0.573s | 17,460 ops/s | 68.20 MB/s

Testing 16384 bytes messages...
  Enc: 35.606s | 281 ops/s | 4.39 MB/s
  Dec: 1.542s | 6,487 ops/s | 101.35 MB/s

================================================================================
🛡️ SECURITY BENCHMARK (Integrity checks)
================================================================================
Generating 10000 encrypted messages...
Tampering with messages...
Tampered messages detected: 1000/1000
Detection accuracy: 100.00%

================================================================================
🧠 MEMORY BENCHMARK (Memory monitoring)
================================================================================
Running operations while monitoring memory...
Sample 1/50: 23.84 MB
Sample 11/50: 23.84 MB
Sample 21/50: 23.84 MB
Sample 31/50: 23.84 MB
Sample 41/50: 23.84 MB

Memory statistics:
  Min: 23.84 MB
  Max: 23.84 MB
  Avg: 23.84 MB

================================================================================
🔓 DECRYPTION BENCHMARK (1,000,000 operations)
================================================================================
Generating encrypted messages...
Generated 100000 encrypted messages

Batch 1/10: Decrypting 10000 messages...
  Time: 1.332s | CPU: 1.326s | Memory: 83.18KB

Batch 2/10: Decrypting 10000 messages...
  Time: 1.314s | CPU: 1.309s | Memory: 83.18KB

Batch 3/10: Decrypting 10000 messages...
  Time: 1.330s | CPU: 1.325s | Memory: 83.18KB

Batch 4/10: Decrypting 10000 messages...
  Time: 1.316s | CPU: 1.311s | Memory: 83.25KB

Batch 5/10: Decrypting 10000 messages...
  Time: 1.318s | CPU: 1.313s | Memory: 83.25KB

Batch 6/10: Decrypting 10000 messages...
  Time: 1.308s | CPU: 1.303s | Memory: 83.18KB

Batch 7/10: Decrypting 10000 messages...
  Time: 1.325s | CPU: 1.320s | Memory: 83.18KB

Batch 8/10: Decrypting 10000 messages...
  Time: 1.330s | CPU: 1.325s | Memory: 83.18KB

Batch 9/10: Decrypting 10000 messages...
  Time: 1.323s | CPU: 1.319s | Memory: 83.18KB

Batch 10/10: Decrypting 10000 messages...
  Time: 1.339s | CPU: 1.333s | Memory: 83.18KB

================================================================================
📈 BENCHMARK SUMMARY REPORT
================================================================================

🔐 ENCRYPTION:
  Total time: 31.041s
  Average time: 3.104s per 100k ops
  Time per op: 0.0310ms
  Operations/sec: 32,215
  CPU time: 30.920s
  Memory usage: 985944.00 KB per batch

🔓 DECRYPTION:
  Total time: 13.236s
  Average time: 1.324s per batch
  Time per op: 0.1324ms
  Operations/sec: 7,555
  CPU time: 13.183s
  Memory usage: 85190.40 KB per batch

🦤 CUCKOO FILTER:
  Total checks: 1,000,000
  Total time: 4.132s
  Time per check: 0.004132ms
  Checks/sec: 241,999
  Replays detected: 999,000
  Detection rate: 99.90%

📊 THROUGHPUT (Best performance):
  Best encryption throughput: 4.39 MB/s (at 16384 bytes)
  Best decryption throughput: 101.35 MB/s

🛡️ SECURITY:
  Tamper detection accuracy: 100.00%
  Integrity checks/sec: 7,787

🧠 MEMORY USAGE:
  Average: 23.84 MB
  Peak: 23.84 MB
  Standard deviation: 0.00 MB

================================================================================
⭐ OVERALL PERFORMANCE RATING
================================================================================

  Rating: 🚀 EXCELLENT
  Encryption: 32,215 ops/sec
  Decryption: 7,555 ops/sec
  Cuckoo filter: 241,999 checks/sec

💡 RECOMMENDATIONS:

================================================================================
'''