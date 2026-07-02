```markdown
# Examples

## Basic Usage

```python
from asa_crypt import ASA_Crypt
import os

# Generate key
key = os.urandom(32)

# Create instance
crypt = ASA_Crypt(key)

# Encrypt
plaintext = "Hello, secure world!"
encrypted = crypt.encrypt(plaintext)
print(f"Encrypted: {encrypted}")

# Decrypt
decrypted = crypt.decrypt(encrypted)
print(f"Decrypted: {decrypted}")

Replay Protection
python

# First decryption - succeeds
dec1 = crypt.decrypt(encrypted)
print(dec1)  # "Hello, secure world!"

# Second decryption - replay detected
dec2 = crypt.decrypt(encrypted)
print(dec2)  # None

Custom Configuration
python

# High security
crypt = ASA_Crypt(
    key,
    salt_size=24,
    nonce_size=24,
    hmac_size=24,
    cuckoo_bucket_count=2048,
    cuckoo_bucket_size=8,
    cuckoo_fingerprint_bits=16,
    cuckoo_num_segments=12
)

# Maximum performance (no replay protection)
crypt = ASA_Crypt(key, cuckoo_enabled=False, block_size=512)

# IoT / Embedded (low memory)
crypt = ASA_Crypt(
    key,
    salt_size=8,
    nonce_size=8,
    hmac_size=8,
    cuckoo_bucket_count=64,
    cuckoo_bucket_size=2,
    cuckoo_num_segments=2
)

Batch Processing
python

messages = ["Message 1", "Message 2", "Message 3"]

# Encrypt all
encrypted_messages = [crypt.encrypt(msg) for msg in messages]

# Decrypt all
decrypted_messages = [crypt.decrypt(enc) for enc in encrypted_messages]

for original, decrypted in zip(messages, decrypted_messages):
    print(f"{original} -> {decrypted}")

Error Handling
python

try:
    encrypted = crypt.encrypt("Hello")
    decrypted = crypt.decrypt(encrypted)
    if decrypted is None:
        print("Decryption failed (tampering or replay)")
    else:
        print(f"Success: {decrypted}")
except Exception as e:
    print(f"Error: {e}")

Working with Files
python

# Encrypt file
with open("secret.txt", "rb") as f:
    content = f.read().decode('utf-8')
    encrypted = crypt.encrypt(content)

with open("secret.enc", "w") as f:
    f.write(encrypted)

# Decrypt file
with open("secret.enc", "r") as f:
    encrypted = f.read()
    decrypted = crypt.decrypt(encrypted)

if decrypted is not None:
    with open("secret_decrypted.txt", "w") as f:
        f.write(decrypted)

Monitoring Cuckoo Filter

# Check filter statistics
print(f"Total checks: {crypt.cuckoo_total_checks}")
print(f"Replays detected: {crypt.cuckoo_detected}")
print(f"Current segment: {crypt.cuckoo_current_seg}")

# Calculate usage
total_cells = crypt.cuckoo_bucket_count * crypt.cuckoo_bucket_size
used = 0
for segment in crypt.cuckoo_segments:
    for bucket in segment:
        for slot in bucket:
            if slot is not None:
                used += 1

print(f"Filter usage: {used}/{total_cells} ({used/total_cells*100:.1f}%)")