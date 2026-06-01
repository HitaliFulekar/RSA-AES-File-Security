from crypto_utils import *
from cryptography.hazmat.primitives import serialization

# Load keys
with open("keys/private.pem", "rb") as f:
    private_key = serialization.load_pem_private_key(f.read(), password=None)

with open("keys/public.pem", "rb") as f:
    public_key = serialization.load_pem_public_key(f.read())

# Load files
with open("encrypted.bin", "rb") as f:
    file_data = f.read()

with open("key.bin", "rb") as f:
    encrypted_key = f.read()

with open("signature.bin", "rb") as f:
    signature = f.read()

# Split IV + ciphertext
iv = file_data[:16]
ciphertext = file_data[16:]

# 1. Decrypt AES key
aes_key = rsa_decrypt(private_key, encrypted_key)

# 2. Decrypt file
data = aes_decrypt(iv, ciphertext, aes_key)

# 3. Hash again
new_hash = generate_hash(data)

# 4. Verify signature
valid = verify_signature(public_key, signature, new_hash)

if valid:
    print("Integrity Verified ✅")
else:
    print("Tampered ❌")

# Save output
with open("decrypted.txt", "wb") as f:
    f.write(data)