``markdown
# API Reference

## ASA_Crypt

The main cryptographic class.

### Constructor

```python
ASA_Crypt(
    key: bytes,
    salt_size: int = 16,
    nonce_size: int = 16,
    hmac_size: int = 16,
    block_size: int = 64,
    min_size: int = 0,
    max_size: int = 4096,
    cuckoo_enabled: bool = True,
    cuckoo_num_segments: int = 4,
    cuckoo_bucket_count: int = 256,
    cuckoo_bucket_size: int = 4,
    cuckoo_fingerprint_bits: int = 12,
    cuckoo_buckets_per_tag: int = 2,
    cuckoo_kicking_attempts: int = 100
)

Parameters
Parameter	Type	Default	Description
key	bytes	Required	Encryption key (any length)
salt_size	int	16	Salt length in bytes
nonce_size	int	16	Nonce length in bytes
hmac_size	int	16	HMAC truncation length
block_size	int	64	Bytes per keystream block
min_size	int	0	Minimum message size
max_size	int	4096	Maximum message size
cuckoo_enabled	bool	True	Enable replay protection
cuckoo_num_segments	int	4	Number of filter segments
cuckoo_bucket_count	int	256	Buckets per segment
cuckoo_bucket_size	int	4	Slots per bucket
cuckoo_fingerprint_bits	int	12	Fingerprint length
cuckoo_buckets_per_tag	int	2	Candidate buckets per tag
cuckoo_kicking_attempts	int	100	Max relocation attempts
Methods
encrypt(plaintext: str) -> str

Encrypts a plaintext string.

Parameters:

    plaintext: Text to encrypt

Returns:

    Base64 encoded encrypted message

Raises:

    Exception: On encoding failure

decrypt(full_message: str) -> str

Decrypts an encrypted message.

Parameters:

    full_message: Base64 encoded encrypted message

Returns:

    Decrypted plaintext string

    None if decryption fails (tampering or replay)

check_tag(tag: bytes) -> bool

Checks if a tag has been seen before.

Parameters:

    tag: HMAC tag to check

Returns:

    True if tag exists (replay detected)

    False if tag is new

Internal Methods
create_state(salt: bytes) -> bytes

Creates the initial cryptographic state.
create_keystream(state: bytes, nonce: bytes, block_counter: int) -> bytes

Generates keystream block.
process_nonce(nonce: bytes, salt: bytes) -> bytes

Evolves the nonce for forward secrecy.
create_mac_key(state: bytes) -> bytes

Derives the MAC key from state.
create_hmac(mac_key: bytes, salt: bytes, nonce: bytes, ciphertext: bytes) -> bytes

Computes the HMAC authentication tag.
Cuckoo Filter Methods
cuckoo_fingerprint_and_buckets(tag: bytes = None, fingerprint: int = None) -> tuple

Generates fingerprint and bucket indices.
cuckoo_exists_in_segment(seg_idx: int, tag: bytes) -> bool

Checks if fingerprint exists in a segment.
cuckoo_add_to_segment(seg_idx: int, tag: bytes) -> bool

Adds fingerprint to a segment.
cuckoo_rotate()

Rotates to next segment and clears it.
cuckoo_is_segment_full(seg_idx: int) -> bool

Checks if a segment is nearly full.