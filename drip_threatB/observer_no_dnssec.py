import json
import dns.resolver
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature

# ← Rogue DNS server (attacker-controlled)
DNS_SERVER = "141.227.148.117"
DNS_PORT   = 5353
ZONE       = "drip.test"

HHIT_LABEL_MAP = {
    "50baa64f46a3f53684ae8be4c91287b3":
        "3.b.7.8.2.1.9.c.4.e.b.8.e.a.4.8.6.8.3.5.f.3.a.6.4.f.6.a.a.b.0.5.drip.test."
}

def fetch_public_key(hhit):
    label = HHIT_LABEL_MAP[hhit]
    resolver = dns.resolver.Resolver()
    resolver.nameservers = [DNS_SERVER]
    resolver.port = DNS_PORT
    print(f"[DNS] Querying rogue server {DNS_SERVER}:{DNS_PORT}")
    print(f"[DNS] Label: {label}")
    answer = resolver.resolve(label, "CERT")
    for rdata in answer:
        if rdata.algorithm == 0:
            print(f"[DNS] Got public key ({len(rdata.certificate)} bytes)")
            return rdata.certificate
    raise Exception("No CERT record found")

def verify_broadcast(broadcast):
    hhit      = broadcast["hhit"]
    message   = bytes.fromhex(broadcast["message"])
    signature = bytes.fromhex(broadcast["signature"])

    print(f"\n[Observer] Received broadcast")
    print(f"[Observer] HHIT: {hhit}")
    print(f"[Observer] Mode: NO DNSSEC validation")

    pub_der    = fetch_public_key(hhit)
    public_key = serialization.load_der_public_key(pub_der)

    try:
        public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        print("\n⚠️  Signature VALID against rogue key")
        print("   Broadcast ACCEPTED — but Host Identity is FRAUDULENT")
        print("   >>> Threat B SUCCESSFUL — observer deceived <<<\n")
    except InvalidSignature:
        print("\n❌ Signature INVALID\n")

with open("broadcast.json") as f:
    broadcast = json.load(f)

verify_broadcast(broadcast)
