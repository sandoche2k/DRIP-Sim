from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
import hashlib, base64

# Generate legitimate drone keypair
private_key = ec.generate_private_key(ec.SECP256R1())
public_key  = private_key.public_key()

# Serialize private key
priv_pem = private_key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption()
)

# Serialize public key as DER (what goes into DNS)
pub_der = public_key.public_bytes(
    serialization.Encoding.DER,
    serialization.PublicFormat.SubjectPublicKeyInfo
)

# Derive HHIT: first 16 bytes of SHA256(public key DER), as hex
hhit_bytes = hashlib.sha256(pub_der).digest()[:16]
hhit_hex   = hhit_bytes.hex()

# Save files
with open("legitimate_private.pem", "wb") as f: f.write(priv_pem)
with open("legitimate_public.der",  "wb") as f: f.write(pub_der)
with open("legitimate_hhit.txt",    "w")  as f: f.write(hhit_hex)

print("=" * 55)
print(f"HHIT:         {hhit_hex}")
print(f"Public key (base64 for DNS):")
print(base64.b64encode(pub_der).decode())
print("=" * 55)
print("Files saved:")
print("  legitimate_private.pem  ← keep secret")
print("  legitimate_public.der   ← goes to DNS")
print("  legitimate_hhit.txt     ← the drone RID")
