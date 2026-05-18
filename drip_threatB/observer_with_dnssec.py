import json
import dns.resolver
import dns.rdatatype
import dns.flags
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature

# ← Legitimate DNS server
DNS_SERVER = "141.227.148.117"
DNS_PORT   = 5353
ZONE       = "drip.test"

HHIT_LABEL_MAP = {
    "50baa64f46a3f53684ae8be4c91287b3":
        "3.b.7.8.2.1.9.c.4.e.b.8.e.a.4.8.6.8.3.5.f.3.a.6.4.f.6.a.a.b.0.5.drip.test."
}

def fetch_public_key_dnssec(hhit):
    label = HHIT_LABEL_MAP[hhit]
    resolver = dns.resolver.Resolver()
    resolver.nameservers = [DNS_SERVER]
    resolver.port = DNS_PORT
    resolver.use_edns(0, dns.flags.DO, 1232)  # set DO bit — request DNSSEC
    print(f"[DNS] Querying {DNS_SERVER}:{DNS_PORT} with DNSSEC (DO bit set)")
    print(f"[DNS] Label: {label}")
    answer = resolver.resolve(label, "CERT")

    # Check AD (Authenticated Data) bit in response
    response = answer.response
    ad_bit = bool(response.flags & dns.flags.AD)
    print(f"[DNS] AD bit in response: {ad_bit}")

    if not ad_bit:
        raise Exception(
            "DNSSEC VALIDATION FAILED — AD bit not set. "
            "Response is unsigned or spoofed. REJECTED."
        )

    for rdata in answer:
        if rdata.algorithm == 0:
            print(f"[DNS] Got DNSSEC-validated public key ({len(rdata.certificate)} bytes)")
            return rdata.certificate
    raise Exception("No CERT record found")

def verify_broadcast(broadcast):
    hhit      = broadcast["hhit"]
    message   = bytes.fromhex(broadcast["message"])
    signature = bytes.fromhex(broadcast["signature"])

    print(f"\n[Observer] Received broadcast")
    print(f"[Observer] HHIT: {hhit}")
    print(f"[Observer] Mode: DNSSEC validation ENABLED")

    try:
        pub_der    = fetch_public_key_dnssec(hhit)
        public_key = serialization.load_der_public_key(pub_der)
        public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        print("\n✅ Signature VALID — DNSSEC-verified identity confirmed")
        print("   Broadcast ACCEPTED\n")
    except Exception as e:
        print(f"\n🛡️  {e}")
        print("   Broadcast REJECTED — Threat B mitigated by DNSSEC\n")

with open("broadcast.json") as f:
    broadcast = json.load(f)

verify_broadcast(broadcast)
