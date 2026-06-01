import os
from crypto_utils import *
from cryptography.hazmat.primitives import serialization

# Load keys
with open("keys/private.pem", "rb") as f:
    private_key = serialization.load_pem_private_key(f.read(), password=None)

with open("keys/public.pem", "rb") as f:
    public_key = serialization.load_pem_public_key(f.read())

# Read file
with open("sample.txt", "rb") as f:
    data = f.read()

# 1. Hash
data_hash = generate_hash(data)

# 2. Sign
signature = sign_data(private_key, data_hash)

# 3. AES Key
aes_key = os.urandom(32)

# 4. Encrypt file
iv, ciphertext = aes_encrypt(data, aes_key)

# 5. Encrypt AES key with RSA
encrypted_key = rsa_encrypt(public_key, aes_key)

# Save all
with open("encrypted.bin", "wb") as f:
    f.write(iv + ciphertext)

with open("key.bin", "wb") as f:
    f.write(encrypted_key)

with open("signature.bin", "wb") as f:
    f.write(signature)

print("File sent securely ✅")