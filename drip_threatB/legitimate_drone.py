import time, json
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes

with open("legitimate_private.pem", "rb") as f:
    private_key = serialization.load_pem_private_key(f.read(), password=None)

with open("legitimate_hhit.txt") as f:
    hhit = f.read().strip()

message = json.dumps({
    "hhit":      hhit,
    "timestamp": time.time(),
    "lat":       48.8566,
    "lon":       2.3522,
    "alt":       120
}).encode()

signature = private_key.sign(message, ec.ECDSA(hashes.SHA256()))

broadcast = {
    "hhit":      hhit,
    "message":   message.hex(),
    "signature": signature.hex()
}

with open("broadcast.json", "w") as f:
    json.dump(broadcast, f)

print("=== LEGITIMATE DRONE BROADCAST ===")
print(f"HHIT:      {hhit}")
print(f"Signature: {signature.hex()[:32]}...")
print("Saved to broadcast.json")
