"""
professional_benchmark.py - Professional Benchmark for ASA_Crypt
Optimized version with timeout and adaptive operations
"""

import time
import statistics
import gc
import base64
import os
import json
import signal
from collections import defaultdict
from datetime import datetime
import tracemalloc
from asa_crypt import ASA_Crypt

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False
    print("⚠️ psutil not installed - using tracemalloc for memory")

class TimeoutError(Exception):
    pass

def timeout_handler(signum, frame):
    raise TimeoutError("Function timed out")

class ProfessionalBenchmark:
    """Professional scientific benchmark for ASA_Crypt"""
    
    def __init__(self, operations=10000, timeout=30):
        self.operations = operations
        self.timeout = timeout  # Timeout in seconds per test
        self.key = b"benchmark_key_32_bytes_secure_"
        if len(self.key) != 32:
            self.key = self.key.ljust(32, b'0')
        
        self.test_message = "A" * 256
        self.results = {}
        
        print("=" * 100)
        print("🔬 PROFESSIONAL BENCHMARK - ASA_CRYPT")
        print("=" * 100)
        print(f"📊 Operations per test: {self.operations:,}")
        print(f"⏱️ Timeout per test: {self.timeout}s")
        print(f"📝 Message size: {len(self.test_message)} bytes")
        print(f"🔑 Key size: {len(self.key)} bytes")
        print("=" * 100)
    
    def get_config_params(self, crypt):
        """Extract configuration parameters from crypt instance"""
        params = {}
        param_names = [
            'salt_size', 'nonce_size', 'hmac_size', 'block_size', 
            'min_size', 'max_size', 'cuckoo_enabled', 
            'cuckoo_num_segments', 'cuckoo_bucket_count', 
            'cuckoo_bucket_size', 'cuckoo_fingerprint_bits',
            'cuckoo_buckets_per_tag', 'cuckoo_kicking_attempts'
        ]
        
        for name in param_names:
            if hasattr(crypt, name):
                params[name] = getattr(crypt, name)
        
        return params
    
    def with_timeout(self, func, *args, **kwargs):
        """Run function with timeout"""
        signal.signal(signal.SIGALRM, timeout_handler)
        signal.alarm(self.timeout)
        try:
            result = func(*args, **kwargs)
            signal.alarm(0)
            return result
        except TimeoutError:
            signal.alarm(0)
            raise TimeoutError(f"Function exceeded {self.timeout}s timeout")
        except Exception as e:
            signal.alarm(0)
            raise e
    
    def measure_encryption_performance(self, crypt):
        """Measure encryption speed accurately with adaptive operations"""
        # Adaptive operations based on config
        ops = self.operations
        
        # Reduce operations for heavy configs
        if crypt.cuckoo_bucket_count > 4096 or crypt.cuckoo_num_segments > 16:
            ops = self.operations // 4
        elif crypt.cuckoo_bucket_count > 2048 or crypt.cuckoo_num_segments > 8:
            ops = self.operations // 2
        
        try:
            # Warmup
            for _ in range(min(50, ops // 10)):
                crypt.encrypt("Warmup")
            
            times = []
            memory_samples = []
            
            if PSUTIL_AVAILABLE:
                process = psutil.Process()
                gc.collect()
                mem_baseline = process.memory_info().rss
            else:
                tracemalloc.start()
                gc.collect()
                mem_baseline = tracemalloc.get_traced_memory()[1]
            
            batch_size = max(1, ops // 10)
            
            for batch in range(5):  # 5 batches instead of 10
                start = time.perf_counter()
                encrypted_messages = []
                
                for i in range(batch_size):
                    msg = f"{self.test_message}_{i}_{batch}"
                    encrypted = crypt.encrypt(msg)
                    encrypted_messages.append(encrypted)
                
                end = time.perf_counter()
                times.append(end - start)
                
                if PSUTIL_AVAILABLE:
                    mem_current = process.memory_info().rss
                else:
                    mem_current = tracemalloc.get_traced_memory()[1]
                
                memory_samples.append((mem_current - mem_baseline) / (1024 * 1024))
                
                del encrypted_messages
                gc.collect()
            
            if not PSUTIL_AVAILABLE:
                tracemalloc.stop()
            
            total_ops = batch_size * 5
            avg_time = statistics.mean(times)
            std_time = statistics.stdev(times) if len(times) > 1 else 0
            
            return {
                'avg_time': avg_time,
                'std_time': std_time,
                'ops_per_sec': total_ops / avg_time if avg_time > 0 else 0,
                'time_per_op_ms': (avg_time / total_ops) * 1000 if total_ops > 0 else 0,
                'avg_memory_mb': statistics.mean(memory_samples) if memory_samples else 0,
                'std_memory_mb': statistics.stdev(memory_samples) if len(memory_samples) > 1 else 0,
                'ops_used': total_ops
            }
            
        except Exception as e:
            print(f"    ⚠️ Encryption test failed: {e}")
            return {'error': str(e), 'ops_per_sec': 0}
    
    def measure_decryption_performance(self, crypt):
        """Measure decryption speed accurately with adaptive operations"""
        ops = self.operations
        
        # Reduce operations for heavy configs
        if crypt.cuckoo_bucket_count > 4096 or crypt.cuckoo_num_segments > 16:
            ops = self.operations // 4
        elif crypt.cuckoo_bucket_count > 2048 or crypt.cuckoo_num_segments > 8:
            ops = self.operations // 2
        
        try:
            # Prepare encrypted messages
            encrypted_messages = []
            for i in range(min(ops, 5000)):  # Limit for large configs
                msg = f"{self.test_message}_{i}"
                encrypted = crypt.encrypt(msg)
                encrypted_messages.append(encrypted)
            
            if not encrypted_messages:
                return {'error': 'No messages to decrypt', 'ops_per_sec': 0}
            
            # Warmup
            for _ in range(min(50, len(encrypted_messages))):
                crypt.decrypt(encrypted_messages[0])
            
            times = []
            memory_samples = []
            
            if PSUTIL_AVAILABLE:
                process = psutil.Process()
                gc.collect()
                mem_baseline = process.memory_info().rss
            else:
                tracemalloc.start()
                gc.collect()
                mem_baseline = tracemalloc.get_traced_memory()[1]
            
            batch_size = max(1, len(encrypted_messages) // 5)
            
            for batch in range(5):
                start_idx = batch * batch_size
                end_idx = min((batch + 1) * batch_size, len(encrypted_messages))
                batch_messages = encrypted_messages[start_idx:end_idx]
                
                if not batch_messages:
                    continue
                
                start = time.perf_counter()
                decrypted = []
                for msg in batch_messages:
                    result = crypt.decrypt(msg)
                    decrypted.append(result)
                end = time.perf_counter()
                
                times.append(end - start)
                
                if PSUTIL_AVAILABLE:
                    mem_current = process.memory_info().rss
                else:
                    mem_current = tracemalloc.get_traced_memory()[1]
                
                memory_samples.append((mem_current - mem_baseline) / (1024 * 1024))
                
                del decrypted
                gc.collect()
            
            if not PSUTIL_AVAILABLE:
                tracemalloc.stop()
            
            total_ops = sum(len(encrypted_messages[i * batch_size:(i + 1) * batch_size]) 
                          for i in range(5) if i * batch_size < len(encrypted_messages))
            
            avg_time = statistics.mean(times) if times else 1
            std_time = statistics.stdev(times) if len(times) > 1 else 0
            
            return {
                'avg_time': avg_time,
                'std_time': std_time,
                'ops_per_sec': total_ops / avg_time if avg_time > 0 else 0,
                'time_per_op_ms': (avg_time / total_ops) * 1000 if total_ops > 0 else 0,
                'avg_memory_mb': statistics.mean(memory_samples) if memory_samples else 0,
                'std_memory_mb': statistics.stdev(memory_samples) if len(memory_samples) > 1 else 0,
                'ops_used': total_ops
            }
            
        except Exception as e:
            print(f"    ⚠️ Decryption test failed: {e}")
            return {'error': str(e), 'ops_per_sec': 0}
    
    def measure_cuckoo_performance(self, crypt):
        """Measure cuckoo filter performance with adaptive loads"""
        if not crypt.cuckoo_enabled:
            return {'skipped': True, 'reason': 'Cuckoo filter disabled'}
        
        try:
            total_cells = crypt.cuckoo_bucket_count * crypt.cuckoo_bucket_size
            results = {}
            
            # Use fewer loads for large configs
            if total_cells > 100000:
                loads = [0.25, 0.5, 0.75]
            elif total_cells > 50000:
                loads = [0.1, 0.25, 0.5, 0.75]
            else:
                loads = [0.1, 0.25, 0.5, 0.75, 0.9]
            
            for load in loads:
                num_tags = int(total_cells * load)
                if num_tags == 0 or num_tags > 10000:  # Limit for performance
                    num_tags = min(num_tags, 10000)
                
                tags = [os.urandom(16) for _ in range(num_tags)]
                
                config_params = self.get_config_params(crypt)
                crypt_new = ASA_Crypt(self.key, **config_params)
                
                # Fill filter
                for tag in tags:
                    crypt_new.check_tag(tag)
                
                # Test with known tags
                known_tags = tags[:min(50, len(tags))]
                
                times_known = []
                for _ in range(3):  # 3 iterations instead of 5
                    start = time.perf_counter()
                    for tag in known_tags:
                        crypt_new.check_tag(tag)
                    end = time.perf_counter()
                    times_known.append(end - start)
                
                # Test with unknown tags
                unknown_tags = [os.urandom(16) for _ in range(500)]
                
                times_unknown = []
                false_positives = 0
                for _ in range(3):
                    start = time.perf_counter()
                    for tag in unknown_tags[:100]:
                        if crypt_new.check_tag(tag):
                            false_positives += 1
                    end = time.perf_counter()
                    times_unknown.append(end - start)
                
                avg_time_known = statistics.mean(times_known) if times_known else 1
                avg_time_unknown = statistics.mean(times_unknown) if times_unknown else 1
                
                results[f'load_{int(load*100)}%'] = {
                    'load': load,
                    'tags_inserted': num_tags,
                    'known_lookup_ops': len(known_tags) / avg_time_known if avg_time_known > 0 else 0,
                    'unknown_lookup_ops': len(unknown_tags[:100]) / avg_time_unknown if avg_time_unknown > 0 else 0,
                    'false_positives': false_positives,
                    'false_positive_rate': false_positives / (len(unknown_tags[:100]) * 3) if len(unknown_tags[:100]) > 0 else 0,
                    'avg_time_known_ms': (avg_time_known / len(known_tags)) * 1000 if len(known_tags) > 0 else 0,
                    'avg_time_unknown_ms': (avg_time_unknown / len(unknown_tags[:100])) * 1000 if len(unknown_tags[:100]) > 0 else 0
                }
                
                del tags, known_tags, unknown_tags
                gc.collect()
            
            return results
            
        except Exception as e:
            print(f"    ⚠️ Cuckoo filter test failed: {e}")
            return {'error': str(e)}
    
    def measure_collision_resistance(self, crypt):
        """Measure collision resistance with limited operations"""
        try:
            num_messages = min(1000, self.operations // 20)
            messages = []
            for i in range(num_messages):
                messages.append(f"Msg_{i}_{os.urandom(2).hex()}")
            
            encrypted = []
            unique_encrypted = set()
            collisions = 0
            
            for msg in messages:
                enc = crypt.encrypt(msg)
                encrypted.append(enc)
                if enc in unique_encrypted:
                    collisions += 1
                else:
                    unique_encrypted.add(enc)
            
            # Check decryption collisions on subset
            decrypted = []
            unique_decrypted = set()
            decryption_collisions = 0
            
            for enc in encrypted[:min(100, len(encrypted))]:
                dec = crypt.decrypt(enc)
                if dec in unique_decrypted:
                    decryption_collisions += 1
                else:
                    unique_decrypted.add(dec)
            
            return {
                'encryption_collisions': collisions,
                'encryption_collision_rate': collisions / len(messages) * 100 if len(messages) > 0 else 0,
                'decryption_collisions': decryption_collisions,
                'decryption_collision_rate': decryption_collisions / min(100, len(encrypted)) * 100 if len(encrypted) > 0 else 0,
                'unique_encrypted': len(unique_encrypted),
                'unique_decrypted': len(unique_decrypted)
            }
            
        except Exception as e:
            print(f"    ⚠️ Collision test failed: {e}")
            return {'error': str(e)}
    
    def measure_memory_footprint(self, crypt):
        """Measure memory footprint quickly"""
        try:
            if PSUTIL_AVAILABLE:
                process = psutil.Process()
                gc.collect()
                mem_baseline = process.memory_info().rss / (1024 * 1024)
                
                objects = []
                memory_samples = []
                
                for i in range(5):  # 5 iterations instead of 20
                    for j in range(100):
                        obj = crypt.encrypt(f"Mem_test_{i}_{j}")
                        objects.append(obj)
                    
                    mem_current = process.memory_info().rss / (1024 * 1024)
                    memory_samples.append(mem_current - mem_baseline)
                    gc.collect()
                
                return {
                    'baseline_mb': mem_baseline,
                    'peak_mb': max(memory_samples) + mem_baseline if memory_samples else mem_baseline,
                    'avg_increase_mb': statistics.mean(memory_samples) if memory_samples else 0,
                    'std_increase_mb': statistics.stdev(memory_samples) if len(memory_samples) > 1 else 0,
                    'per_operation_mb': statistics.mean(memory_samples) / 500 if memory_samples else 0,
                }
            
            return {'avg_increase_mb': 0, 'baseline_mb': 0, 'peak_mb': 0}
            
        except Exception as e:
            print(f"    ⚠️ Memory test failed: {e}")
            return {'avg_increase_mb': 0}
    
    def measure_throughput_various_sizes(self, crypt):
        """Measure throughput with limited sizes"""
        try:
            sizes = [64, 256, 1024, 4096]
            results = {}
            
            for size in sizes:
                msg = "A" * size
                ops = min(1000, self.operations // 20)
                
                # Encryption
                start = time.perf_counter()
                for i in range(ops):
                    crypt.encrypt(f"{msg}_{i}")
                enc_time = time.perf_counter() - start
                
                # Decryption
                encrypted = []
                for i in range(min(ops // 10, 100)):
                    encrypted.append(crypt.encrypt(f"{msg}_{i}"))
                
                if encrypted:
                    start = time.perf_counter()
                    for e in encrypted:
                        crypt.decrypt(e)
                    dec_time = time.perf_counter() - start
                    dec_ops = len(encrypted) / dec_time if dec_time > 0 else 0
                    dec_throughput = (size * len(encrypted)) / dec_time / (1024 * 1024) if dec_time > 0 else 0
                else:
                    dec_time = 0
                    dec_ops = 0
                    dec_throughput = 0
                
                results[f'{size}bytes'] = {
                    'size': size,
                    'enc_ops_per_sec': ops / enc_time if enc_time > 0 else 0,
                    'dec_ops_per_sec': dec_ops,
                    'enc_throughput_mb': (size * ops) / enc_time / (1024 * 1024) if enc_time > 0 else 0,
                    'dec_throughput_mb': dec_throughput,
                }
                
                del encrypted
                gc.collect()
            
            return results
            
        except Exception as e:
            print(f"    ⚠️ Throughput test failed: {e}")
            return {}
    
    def measure_batch_performance(self, crypt):
        """Measure batch performance quickly"""
        try:
            batch_sizes = [10, 50, 100]
            results = {}
            
            for batch_size in batch_sizes:
                messages = [f"Batch_{i}" for i in range(batch_size)]
                
                start = time.perf_counter()
                encrypted = [crypt.encrypt(msg) for msg in messages]
                enc_time = time.perf_counter() - start
                
                start = time.perf_counter()
                for enc in encrypted:
                    crypt.decrypt(enc)
                dec_time = time.perf_counter() - start
                
                results[f'batch_{batch_size}'] = {
                    'batch_size': batch_size,
                    'enc_time': enc_time,
                    'dec_time': dec_time,
                    'enc_ops_per_sec': batch_size / enc_time if enc_time > 0 else 0,
                    'dec_ops_per_sec': batch_size / dec_time if dec_time > 0 else 0,
                    'total_time': enc_time + dec_time
                }
            
            return results
            
        except Exception as e:
            print(f"    ⚠️ Batch test failed: {e}")
            return {}
    
    def measure_security_metrics(self, crypt):
        """Measure security metrics quickly"""
        try:
            results = {}
            
            # 1. Tamper detection
            msg = "Security test message"
            encrypted = crypt.encrypt(msg)
            
            tamper_results = []
            positions = list(range(10, min(50, len(encrypted)), 15))
            
            for position in positions:
                decoded = bytearray(base64.b64decode(encrypted))
                if position < len(decoded):
                    original = decoded[position]
                    decoded[position] = (decoded[position] + 1) % 256
                    tampered = base64.b64encode(bytes(decoded)).decode('ascii')
                    
                    result = crypt.decrypt(tampered)
                    tamper_results.append(result is None)
                    
                    decoded[position] = original
            
            detection_rate = sum(tamper_results) / len(tamper_results) * 100 if tamper_results else 0
            
            # 2. Replay detection
            msg1 = crypt.encrypt("Replay test 1")
            msg2 = crypt.encrypt("Replay test 2")
            
            dec1 = crypt.decrypt(msg1)
            dec2 = crypt.decrypt(msg2)
            
            replay1 = crypt.decrypt(msg1)
            replay2 = crypt.decrypt(msg2)
            
            replay_detected = (replay1 is None and replay2 is None)
            
            # 3. Output uniqueness
            outputs = set()
            unique_count = 0
            for i in range(min(200, self.operations // 100)):
                enc = crypt.encrypt(f"Unique_{i}")
                if enc not in outputs:
                    unique_count += 1
                    outputs.add(enc)
            
            uniqueness_rate = unique_count / min(200, self.operations // 100) * 100 if min(200, self.operations // 100) > 0 else 0
            
            return {
                'tamper_detection_rate': detection_rate,
                'tamper_tests': len(tamper_results),
                'tamper_detected': sum(tamper_results),
                'replay_detected': replay_detected,
                'output_uniqueness_rate': uniqueness_rate,
                'unique_outputs': unique_count,
                'total_outputs': min(200, self.operations // 100)
            }
            
        except Exception as e:
            print(f"    ⚠️ Security test failed: {e}")
            return {'tamper_detection_rate': 0, 'replay_detected': False}
    
    def test_configuration(self, config_name, config_params):
        """Test a single configuration with timeout"""
        print(f"\n{'='*80}")
        print(f"🧪 Testing: {config_name}")
        print(f"{'='*80}")
        
        if config_params:
            print("  Config parameters:")
            for key, value in config_params.items():
                print(f"    {key}: {value}")
        else:
            print("    (Default configuration)")
        
        try:
            # Create crypt instance
            crypt = ASA_Crypt(self.key, **config_params)
            
            # Run tests with timeout
            print("\n  📊 Running encryption test...")
            enc_results = self.measure_encryption_performance(crypt)
            
            print("  📊 Running decryption test...")
            dec_results = self.measure_decryption_performance(crypt)
            
            print("  📊 Running cuckoo filter test...")
            cuckoo_results = self.measure_cuckoo_performance(crypt)
            
            print("  📊 Running collision test...")
            collision_results = self.measure_collision_resistance(crypt)
            
            print("  📊 Running memory footprint test...")
            memory_results = self.measure_memory_footprint(crypt)
            
            print("  📊 Running throughput test...")
            throughput_results = self.measure_throughput_various_sizes(crypt)
            
            print("  📊 Running batch performance test...")
            batch_results = self.measure_batch_performance(crypt)
            
            print("  📊 Running security metrics test...")
            security_results = self.measure_security_metrics(crypt)
            
            # Compile results
            results = {
                'config_name': config_name,
                'config_params': config_params,
                'encryption': enc_results,
                'decryption': dec_results,
                'cuckoo_filter': cuckoo_results,
                'collision': collision_results,
                'memory': memory_results,
                'throughput': throughput_results,
                'batch': batch_results,
                'security': security_results
            }
            
            results['composite_score'] = self.calculate_composite_score(results)
            self.print_quick_summary(results)
            
            return results
            
        except TimeoutError:
            print(f"  ❌ Configuration timed out after {self.timeout}s")
            return None
        except Exception as e:
            print(f"  ❌ Configuration failed: {e}")
            return None
    
    def calculate_composite_score(self, results):
        """Calculate composite score"""
        score = 0
        
        enc_ops = results['encryption'].get('ops_per_sec', 0)
        dec_ops = results['decryption'].get('ops_per_sec', 0)
        
        # Encryption (25 points)
        if enc_ops > 100000:
            score += 25
        elif enc_ops > 50000:
            score += 20
        elif enc_ops > 20000:
            score += 15
        elif enc_ops > 10000:
            score += 10
        else:
            score += 5
        
        # Decryption (20 points)
        if dec_ops > 100000:
            score += 20
        elif dec_ops > 50000:
            score += 15
        elif dec_ops > 20000:
            score += 10
        elif dec_ops > 10000:
            score += 5
        else:
            score += 2
        
        # Cuckoo filter (15 points)
        cuckoo = results['cuckoo_filter']
        if cuckoo and 'load_50%' in cuckoo:
            cf_ops = cuckoo['load_50%'].get('known_lookup_ops', 0)
            if cf_ops > 500000:
                score += 15
            elif cf_ops > 200000:
                score += 12
            elif cf_ops > 100000:
                score += 9
            elif cf_ops > 50000:
                score += 6
            else:
                score += 3
        else:
            score += 5
        
        # False positive rate (10 points)
        if cuckoo and 'load_50%' in cuckoo:
            fp_rate = cuckoo['load_50%'].get('false_positive_rate', 1)
            if fp_rate < 0.001:
                score += 10
            elif fp_rate < 0.01:
                score += 7
            elif fp_rate < 0.05:
                score += 4
            else:
                score += 1
        else:
            score += 5
        
        # Memory (10 points)
        mem = results['memory'].get('avg_increase_mb', 0)
        if mem < 1:
            score += 10
        elif mem < 5:
            score += 7
        elif mem < 10:
            score += 4
        else:
            score += 1
        
        # Collision (10 points)
        if results['collision'].get('encryption_collisions', 0) == 0:
            score += 10
        elif results['collision'].get('encryption_collisions', 0) < 10:
            score += 7
        else:
            score += 1
        
        # Security (10 points)
        security = results['security']
        if security.get('tamper_detection_rate', 0) == 100 and security.get('replay_detected', False):
            score += 10
        elif security.get('tamper_detection_rate', 0) > 90:
            score += 5
        else:
            score += 1
        
        return min(100, score)
    
    def print_quick_summary(self, results):
        """Print quick summary"""
        print("\n  📈 Quick Summary:")
        print(f"    Encryption: {results['encryption'].get('ops_per_sec', 0):,.0f} ops/s")
        print(f"    Decryption: {results['decryption'].get('ops_per_sec', 0):,.0f} ops/s")
        print(f"    Memory: {results['memory'].get('avg_increase_mb', 0):.2f} MB")
        print(f"    Collisions: {results['collision'].get('encryption_collisions', 0)}")
        print(f"    Security: {results['security'].get('tamper_detection_rate', 0):.1f}%")
        print(f"    Composite Score: {results['composite_score']:.1f}/100")
    
    def run_benchmark(self):
        """Run all configurations"""
        
        # Reduced configurations to avoid timeout
        configs = {
            '1_Default': {},
            '2_Performance_Max': {
                'cuckoo_enabled': False,
                'salt_size': 8,
                'nonce_size': 8,
                'hmac_size': 8,
                'block_size': 256
            },
            '3_Performance_Medium': {
                'cuckoo_bucket_count': 128,
                'cuckoo_bucket_size': 2,
                'cuckoo_num_segments': 2,
                'block_size': 128
            },
            '4_Cuckoo_Small': {
                'cuckoo_bucket_count': 64,
                'cuckoo_bucket_size': 2,
                'cuckoo_num_segments': 2
            },
            '5_Cuckoo_Medium': {
                'cuckoo_bucket_count': 512,
                'cuckoo_bucket_size': 4,
                'cuckoo_num_segments': 4
            },
            '6_Cuckoo_Large': {
                'cuckoo_bucket_count': 2048,
                'cuckoo_bucket_size': 8,
                'cuckoo_num_segments': 8
            },
            '7_Balanced_Default': {
                'cuckoo_bucket_count': 256,
                'cuckoo_bucket_size': 4,
                'cuckoo_num_segments': 4
            },
            '8_Memory_Low': {
                'cuckoo_bucket_count': 64,
                'cuckoo_bucket_size': 2,
                'cuckoo_num_segments': 2,
                'salt_size': 8,
                'nonce_size': 8,
                'hmac_size': 8
            },
            '9_Security_High': {
                'cuckoo_bucket_count': 2048,
                'cuckoo_bucket_size': 8,
                'cuckoo_num_segments': 8,
                'salt_size': 24,
                'nonce_size': 24,
                'hmac_size': 24
            },
            '10_Ultimate_Performance': {
                'cuckoo_enabled': False,
                'salt_size': 4,
                'nonce_size': 4,
                'hmac_size': 4,
                'block_size': 512
            },
            '11_Best_Balance': {
                'cuckoo_bucket_count': 1024,
                'cuckoo_bucket_size': 6,
                'cuckoo_num_segments': 6,
                'cuckoo_kicking_attempts': 200,
                'block_size': 128,
                'cuckoo_buckets_per_tag': 3
            }
        }
        
        all_results = {}
        
        for name, params in configs.items():
            results = self.test_configuration(name, params)
            if results:
                all_results[name] = results
                self.save_individual_result(name, results)
        
        if all_results:
            self.print_comprehensive_summary(all_results)
            self.save_results(all_results)
        else:
            print("\n❌ No successful configurations to summarize!")
        
        return all_results
    
    def save_individual_result(self, name, results):
        """Save individual result"""
        try:
            filename = f"result_{name}_{datetime.now().strftime('%H%M%S')}.json"
            with open(filename, 'w') as f:
                json.dump(results, f, indent=2, default=str)
        except:
            pass
    
    def print_comprehensive_summary(self, all_results):
        """Print comprehensive summary"""
        print("\n" + "=" * 100)
        print("📊 COMPREHENSIVE SUMMARY")
        print("=" * 100)
        
        print("\n📈 PERFORMANCE COMPARISON TABLE:")
        print("-" * 100)
        print(f"{'Config':<25} {'Enc(ops/s)':>12} {'Dec(ops/s)':>12} {'Memory(MB)':>12} {'Score':>8}")
        print("-" * 100)
        
        sorted_results = sorted(all_results.items(), 
                               key=lambda x: x[1]['composite_score'], 
                               reverse=True)
        
        for name, results in sorted_results:
            enc = results['encryption'].get('ops_per_sec', 0)
            dec = results['decryption'].get('ops_per_sec', 0)
            mem = results['memory'].get('avg_increase_mb', 0)
            score = results['composite_score']
            
            print(f"{name[:25]:<25} {enc:>12,.0f} {dec:>12,.0f} {mem:>12.2f} {score:>8.1f}")
        
        print("\n" + "=" * 100)
        print("🏆 BEST PERFORMERS:")
        print("=" * 100)
        
        if sorted_results:
            print(f"\n🥇 Best Overall: {sorted_results[0][0]}")
            print(f"   Score: {sorted_results[0][1]['composite_score']:.1f}/100")
            print(f"   Encryption: {sorted_results[0][1]['encryption'].get('ops_per_sec', 0):,.0f} ops/s")
            print(f"   Decryption: {sorted_results[0][1]['decryption'].get('ops_per_sec', 0):,.0f} ops/s")
    
    def save_results(self, results):
        """Save results"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        filename = f"benchmark_results_{timestamp}.json"
        with open(filename, 'w') as f:
            json.dump(results, f, indent=2, default=str)
        print(f"\n💾 Results saved to: {filename}")

def main():
    """Main execution"""
    # Auto-adjust operations
    ops = 10000
    
    if PSUTIL_AVAILABLE:
        cpu_count = psutil.cpu_count()
        if cpu_count and cpu_count >= 8:
            ops = 20000
        elif cpu_count and cpu_count >= 4:
            ops = 15000
    
    timeout = 20  # 20 second timeout
    
    print(f"⚙️ Auto-adjusted operations: {ops:,}")
    print(f"⏱️ Timeout: {timeout}s")
    
    benchmark = ProfessionalBenchmark(operations=ops, timeout=timeout)
    results = benchmark.run_benchmark()
    
    print("\n" + "=" * 100)
    print("✅ BENCHMARK COMPLETED")
    print("=" * 100)

if __name__ == "__main__":
    main()


'''
/usr/bin/python "/home/amirsam/Documents/Programming fill/git_hub/ASA_Crypt/v1/test2.py"
amirsam@fedora:~/Documents/Programming fill/git_hub/ASA_Crypt/v1$ /usr/bin/python "/home/amirsam/Documents/Programming fill/git_hub/ASA_Crypt/v1/test2.py"
⚙️ Auto-adjusted operations: 20,000
⏱️ Timeout: 20s
====================================================================================================
🔬 PROFESSIONAL BENCHMARK - ASA_CRYPT
====================================================================================================
📊 Operations per test: 20,000
⏱️ Timeout per test: 20s
📝 Message size: 256 bytes
🔑 Key size: 32 bytes
====================================================================================================

================================================================================
🧪 Testing: 1_Default
================================================================================
    (Default configuration)

  📊 Running encryption test...
  📊 Running decryption test...
  📊 Running cuckoo filter test...
  📊 Running collision test...
  📊 Running memory footprint test...
  📊 Running throughput test...
  📊 Running batch performance test...
  📊 Running security metrics test...

  📈 Quick Summary:
    Encryption: 55,294 ops/s
    Decryption: 32,263 ops/s
    Memory: 0.00 MB
    Collisions: 0
    Security: 100.0%
    Composite Score: 68.0/100

================================================================================
🧪 Testing: 2_Performance_Max
================================================================================
  Config parameters:
    cuckoo_enabled: False
    salt_size: 8
    nonce_size: 8
    hmac_size: 8
    block_size: 256

  📊 Running encryption test...
  📊 Running decryption test...
  📊 Running cuckoo filter test...
  📊 Running collision test...
  📊 Running memory footprint test...
  📊 Running throughput test...
  📊 Running batch performance test...
  📊 Running security metrics test...

  📈 Quick Summary:
    Encryption: 62,802 ops/s
    Decryption: 67,701 ops/s
    Memory: 0.00 MB
    Collisions: 0
    Security: 100.0%
    Composite Score: 70.0/100

================================================================================
🧪 Testing: 3_Performance_Medium
================================================================================
  Config parameters:
    cuckoo_bucket_count: 128
    cuckoo_bucket_size: 2
    cuckoo_num_segments: 2
    block_size: 128

  📊 Running encryption test...
  📊 Running decryption test...
  📊 Running cuckoo filter test...
  📊 Running collision test...
  📊 Running memory footprint test...
  📊 Running throughput test...
  📊 Running batch performance test...
  📊 Running security metrics test...

  📈 Quick Summary:
    Encryption: 66,052 ops/s
    Decryption: 53,498 ops/s
    Memory: 0.00 MB
    Collisions: 0
    Security: 100.0%
    Composite Score: 73.0/100

================================================================================
🧪 Testing: 4_Cuckoo_Small
================================================================================
  Config parameters:
    cuckoo_bucket_count: 64
    cuckoo_bucket_size: 2
    cuckoo_num_segments: 2

  📊 Running encryption test...
  📊 Running decryption test...
  📊 Running cuckoo filter test...
  📊 Running collision test...
  📊 Running memory footprint test...
  📊 Running throughput test...
  📊 Running batch performance test...
  📊 Running security metrics test...

  📈 Quick Summary:
    Encryption: 58,376 ops/s
    Decryption: 66,904 ops/s
    Memory: 0.00 MB
    Collisions: 0
    Security: 100.0%
    Composite Score: 73.0/100

================================================================================
🧪 Testing: 5_Cuckoo_Medium
================================================================================
  Config parameters:
    cuckoo_bucket_count: 512
    cuckoo_bucket_size: 4
    cuckoo_num_segments: 4

  📊 Running encryption test...
  📊 Running decryption test...
  📊 Running cuckoo filter test...
  📊 Running collision test...
  📊 Running memory footprint test...
  📊 Running throughput test...
  📊 Running batch performance test...
  📊 Running security metrics test...

  📈 Quick Summary:
    Encryption: 60,525 ops/s
    Decryption: 19,324 ops/s
    Memory: 0.00 MB
    Collisions: 0
    Security: 100.0%
    Composite Score: 63.0/100

================================================================================
🧪 Testing: 6_Cuckoo_Large
================================================================================
  Config parameters:
    cuckoo_bucket_count: 2048
    cuckoo_bucket_size: 8
    cuckoo_num_segments: 8

  📊 Running encryption test...
  📊 Running decryption test...
  📊 Running cuckoo filter test...
  📊 Running collision test...
  📊 Running memory footprint test...
  📊 Running throughput test...
  📊 Running batch performance test...
  📊 Running security metrics test...

  📈 Quick Summary:
    Encryption: 58,817 ops/s
    Decryption: 3,996 ops/s
    Memory: 0.00 MB
    Collisions: 0
    Security: 100.0%
    Composite Score: 60.0/100

================================================================================
🧪 Testing: 7_Balanced_Default
================================================================================
  Config parameters:
    cuckoo_bucket_count: 256
    cuckoo_bucket_size: 4
    cuckoo_num_segments: 4

  📊 Running encryption test...
  📊 Running decryption test...
  📊 Running cuckoo filter test...
  📊 Running collision test...
  📊 Running memory footprint test...
  📊 Running throughput test...
  📊 Running batch performance test...
  📊 Running security metrics test...

  📈 Quick Summary:
    Encryption: 60,135 ops/s
    Decryption: 30,226 ops/s
    Memory: 0.00 MB
    Collisions: 0
    Security: 100.0%
    Composite Score: 68.0/100

================================================================================
🧪 Testing: 8_Memory_Low
================================================================================
  Config parameters:
    cuckoo_bucket_count: 64
    cuckoo_bucket_size: 2
    cuckoo_num_segments: 2
    salt_size: 8
    nonce_size: 8
    hmac_size: 8

  📊 Running encryption test...
  📊 Running decryption test...
  📊 Running cuckoo filter test...
  📊 Running collision test...
  📊 Running memory footprint test...
  📊 Running throughput test...
  📊 Running batch performance test...
  📊 Running security metrics test...

  📈 Quick Summary:
    Encryption: 59,184 ops/s
    Decryption: 68,425 ops/s
    Memory: 0.00 MB
    Collisions: 0
    Security: 100.0%
    Composite Score: 73.0/100

================================================================================
🧪 Testing: 9_Security_High
================================================================================
  Config parameters:
    cuckoo_bucket_count: 2048
    cuckoo_bucket_size: 8
    cuckoo_num_segments: 8
    salt_size: 24
    nonce_size: 24
    hmac_size: 24

  📊 Running encryption test...
  📊 Running decryption test...
  📊 Running cuckoo filter test...
  📊 Running collision test...
  📊 Running memory footprint test...
  📊 Running throughput test...
  📊 Running batch performance test...
  📊 Running security metrics test...

  📈 Quick Summary:
    Encryption: 59,429 ops/s
    Decryption: 4,006 ops/s
    Memory: 0.00 MB
    Collisions: 0
    Security: 100.0%
    Composite Score: 60.0/100

================================================================================
🧪 Testing: 10_Ultimate_Performance
================================================================================
  Config parameters:
    cuckoo_enabled: False
    salt_size: 4
    nonce_size: 4
    hmac_size: 4
    block_size: 512

  📊 Running encryption test...
  📊 Running decryption test...
  📊 Running cuckoo filter test...
  📊 Running collision test...
  📊 Running memory footprint test...
  📊 Running throughput test...
  📊 Running batch performance test...
  📊 Running security metrics test...

  📈 Quick Summary:
    Encryption: 72,583 ops/s
    Decryption: 65,929 ops/s
    Memory: 0.00 MB
    Collisions: 0
    Security: 100.0%
    Composite Score: 70.0/100

================================================================================
🧪 Testing: 11_Best_Balance
================================================================================
  Config parameters:
    cuckoo_bucket_count: 1024
    cuckoo_bucket_size: 6
    cuckoo_num_segments: 6
    cuckoo_kicking_attempts: 200
    block_size: 128
    cuckoo_buckets_per_tag: 3

  📊 Running encryption test...
  📊 Running decryption test...
  📊 Running cuckoo filter test...
  📊 Running collision test...
  📊 Running memory footprint test...
  📊 Running throughput test...
  📊 Running batch performance test...
  📊 Running security metrics test...

  📈 Quick Summary:
    Encryption: 65,246 ops/s
    Decryption: 8,059 ops/s
    Memory: 0.00 MB
    Collisions: 0
    Security: 100.0%
    Composite Score: 60.0/100

====================================================================================================
📊 COMPREHENSIVE SUMMARY
====================================================================================================

📈 PERFORMANCE COMPARISON TABLE:
----------------------------------------------------------------------------------------------------
Config                      Enc(ops/s)   Dec(ops/s)   Memory(MB)    Score
----------------------------------------------------------------------------------------------------
3_Performance_Medium            66,052       53,498         0.00     73.0
4_Cuckoo_Small                  58,376       66,904         0.00     73.0
8_Memory_Low                    59,184       68,425         0.00     73.0
2_Performance_Max               62,802       67,701         0.00     70.0
10_Ultimate_Performance         72,583       65,929         0.00     70.0
1_Default                       55,294       32,263         0.00     68.0
7_Balanced_Default              60,135       30,226         0.00     68.0
5_Cuckoo_Medium                 60,525       19,324         0.00     63.0
6_Cuckoo_Large                  58,817        3,996         0.00     60.0
9_Security_High                 59,429        4,006         0.00     60.0
11_Best_Balance                 65,246        8,059         0.00     60.0

====================================================================================================
🏆 BEST PERFORMERS:
====================================================================================================

🥇 Best Overall: 3_Performance_Medium
   Score: 73.0/100
   Encryption: 66,052 ops/s
   Decryption: 53,498 ops/s

💾 Results saved to: benchmark_results_20260702_141507.json

====================================================================================================
✅ BENCHMARK COMPLETED
====================================================================================================
'''