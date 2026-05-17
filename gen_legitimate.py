from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
import hashlib, base64

# Generate keypair
private_key = ec.generate_private_key(ec.SECP256R1())
public_key  = private_key.public_key()

# Serialize
priv_pem = private_key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption()
)
pub_der = public_key.public_bytes(
    serialization.Encoding.DER,
    serialization.PublicFormat.SubjectPublicKeyInfo
)

# Derive HHIT: truncated SHA256 of public key (32 → 16 bytes → hex)
hhit_bytes = hashlib.sha256(pub_der).digest()[:16]
hhit_hex   = hhit_bytes.hex()

# Save
with open("legitimate_private.pem","wb") as f: f.write(priv_pem)
with open("legitimate_public.der","wb") as f:  f.write(pub_der)
with open("legitimate_hhit.txt","w") as f:     f.write(hhit_hex)

print(f"HHIT: {hhit_hex}")
print(f"CERT (base64): {base64.b64encode(pub_der).decode()}")
