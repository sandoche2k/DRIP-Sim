from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
import hashlib, base64

# Attacker generates their own keypair
private_key = ec.generate_private_key(ec.SECP256R1())
public_key  = private_key.public_key()

pub_der = public_key.public_bytes(
    serialization.Encoding.DER,
    serialization.PublicFormat.SubjectPublicKeyInfo
)
priv_pem = private_key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption()
)

with open("attacker_private.pem", "wb") as f: f.write(priv_pem)
with open("attacker_public.der",  "wb") as f: f.write(pub_der)

print("=== ATTACKER KEYPAIR ===")
print(f"Public key (base64 for rogue DNS):")
print(base64.b64encode(pub_der).decode())
