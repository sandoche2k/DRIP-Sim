import json
import dns.name
import dns.rdatatype
import dns.message
import dns.query
import dns.dnssec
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

def fetch_dnskey(zone_name):
    request = dns.message.make_query(zone_name, dns.rdatatype.DNSKEY, want_dnssec=True)
    response = dns.query.udp(request, DNS_SERVER, port=DNS_PORT, timeout=5)
    for rrset in response.answer:
        if rrset.rdtype == dns.rdatatype.DNSKEY:
            return rrset
    raise Exception(f"No DNSKEY found for zone {zone_name}")

def fetch_public_key_dnssec(hhit):
    label = HHIT_LABEL_MAP[hhit]
    qname = dns.name.from_text(label)
    zone_name = dns.name.from_text(ZONE + ".")

    print(f"[DNS] Querying {DNS_SERVER}:{DNS_PORT} with DNSSEC (DO bit set)")
    print(f"[DNS] Label: {label}")

    # Query CERT record; want_dnssec=True sets DO bit and returns RRSIG in answer
    request = dns.message.make_query(qname, dns.rdatatype.CERT, want_dnssec=True)
    response = dns.query.udp(request, DNS_SERVER, port=DNS_PORT, timeout=5)

    cert_rrset  = None
    rrsig_rrset = None
    for rrset in response.answer:
        if rrset.rdtype == dns.rdatatype.CERT:
            cert_rrset = rrset
        elif rrset.rdtype == dns.rdatatype.RRSIG:
            rrsig_rrset = rrset

    if cert_rrset is None:
        raise Exception("No CERT record found")
    if rrsig_rrset is None:
        raise Exception(
            "DNSSEC VALIDATION FAILED — No RRSIG for CERT. "
            "Cannot perform local validation. REJECTED."
        )

    # Fetch zone DNSKEY and validate RRSIG locally — do NOT trust the AD bit
    dnskey_rrset = fetch_dnskey(zone_name)
    print("[DNS] Performing local RRSIG validation (independent of AD bit)...")
    try:
        dns.dnssec.validate(cert_rrset, rrsig_rrset, {zone_name: dnskey_rrset})
        print("[DNS] Local RRSIG validation: PASSED")
    except dns.dnssec.ValidationFailure as e:
        raise Exception(
            f"DNSSEC VALIDATION FAILED — Local RRSIG check failed: {e}. "
            "Response may be spoofed. REJECTED."
        )

    for rdata in cert_rrset:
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
    print(f"[Observer] Mode: DNSSEC validation ENABLED (local RRSIG verification)")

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
