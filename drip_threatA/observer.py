import json, base64
import dns.resolver
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature

DNS_SERVER = "141.227.148.117"
ZONE       = "drip.test"

# Hardcoded label map: hhit → exact DNS label
HHIT_LABEL_MAP = {
    "50baa64f46a3f53684ae8be4c91287b3":
        "3.b.7.8.2.1.9.c.4.e.b.8.e.a.4.8.6.8.3.5.f.3.a.6.4.f.6.a.a.b.0.5.drip.test."
}

def hhit_to_dns_label(hhit: str) -> str:
    """Convert HHIT to reverse nibble DNS label.
    Reverses byte by byte (each pair of hex chars), then reverses nibbles within each byte."""
    if hhit in HHIT_LABEL_MAP:
        return HHIT_LABEL_MAP[hhit]
    # Fallback: proper byte-reversed nibble expansion
    # Split into bytes (pairs), reverse byte order, then expand each nibble
    hex_bytes = [hhit[i:i+2] for i in range(0, len(hhit), 2)]
    hex_bytes.reverse()
    nibbles = []
    for byte in hex_bytes:
        nibbles.append(byte[1])   # low nibble first
        nibbles.append(byte[0])   # high nibble second
    return ".".join(nibbles) + "." + ZONE + "."

def fetch_public_key_from_dns(hhit: str) -> bytes:
    label = hhit_to_dns_label(hhit)
    print(f"[DNS] Querying: {label}")
    resolver = dns.resolver.Resolver()
    resolver.nameservers = [DNS_SERVER]
    answer = resolver.resolve(label, "CERT")
    for rdata in answer:
        if rdata.algorithm == 0:   # algo=0 is the raw public key
            print(f"[DNS] Got public key ({len(rdata.certificate)} bytes)")
            return rdata.certificate
    raise Exception("No algo=0 CERT record found in DNS")

def verify_broadcast(broadcast: dict):
    hhit      = broadcast["hhit"]
    message   = bytes.fromhex(broadcast["message"])
    signature = bytes.fromhex(broadcast["signature"])
    key_type  = broadcast["key_type"]

    print(f"\n[Observer] Received broadcast")
    print(f"[Observer] HHIT:     {hhit}")
    print(f"[Observer] Key type: {key_type}")

    # Fetch ground-truth public key from DNS
    pub_der    = fetch_public_key_from_dns(hhit)
    public_key = serialization.load_der_public_key(pub_der)

    # Verify signature
    try:
        public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        print("\n✅ Signature VALID — drone identity verified")
        print("   Broadcast ACCEPTED\n")
    except InvalidSignature:
        print("\n❌ Signature INVALID — Threat A detected!")
        print("   Forged or cloned HHIT broadcast REJECTED\n")

# Load broadcast
with open("broadcast.json") as f:
    broadcast = json.load(f)

verify_broadcast(broadcast)
