# simulation.py — DRIP DET Attack Simulation against real drip.test zone

import dns.message
import dns.query
import dns.rdatatype
import dns.dnssec
import dns.name
import dns.rdata
import dns.rrset
from cryptography.hazmat.primitives.asymmetric.ec import (
    ECDSA, generate_private_key, SECP256R1
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature
import base64
import time
import copy
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import seaborn as sns
from datetime import datetime

# ── Configuration ─────────────────────────────────────────
DNS_SERVER = "141.227.148.117"
ZONE       = "drip.test"
DET        = "4.3.2.1.d.c.b.a.0.9.8.7.f.6.e.5.d.4.c.3.b.2.a.1.0.3.0.0.drip.test"

# ── Load real private key ─────────────────────────────────
def load_private_key(path="det_private.pem"):
    with open(path, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    print(f"[KEY] ✅ Real private key loaded from {path}")
    return key

# ── Drone Class ───────────────────────────────────────────
class Drone:
    def __init__(self, name, det, private_key=None, legitimate=True, position=(0,0)):
        self.name        = name
        self.det         = det
        self.private_key = private_key
        self.legitimate  = legitimate
        self.position    = position

    def broadcast(self):
        timestamp = datetime.now().isoformat()
        message   = f"{timestamp}|{self.det}|{self.position}".encode()

        if self.private_key:
            signature = self.private_key.sign(message, ECDSA(hashes.SHA256()))
        else:
            signature = b"FORGED_SIGNATURE_NO_KEY"

        status = "LEGITIMATE" if self.legitimate else "MALICIOUS"
        print(f"\n[DRONE] {self.name} broadcasting")
        print(f"        Status   : {status}")
        print(f"        Position : {self.position}")
        print(f"        DET      : {self.det[:40]}...")

        return {
            "timestamp" : timestamp,
            "det"       : self.det,
            "position"  : self.position,
            "signature" : signature,
            "message"   : message
        }

# ── DNS Client ────────────────────────────────────────────
class DRIPDNSClient:
    def __init__(self, dns_server, zone, spoof=False, tamper=False):
        self.dns_server = dns_server
        self.zone       = zone
        self.spoof      = spoof    # True = block DNS response entirely
        self.tamper     = tamper   # True = replace public key in response

    def query_cert(self, det):
        print(f"\n[DNS] Querying CERT record from real zone...")

        if self.spoof:
            print(f"[DNS] ⚠️  Adversary spoofed DNS — returning fake response")
            fake_key    = generate_private_key(SECP256R1(), default_backend())
            fake_pubkey = fake_key.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo
            )
            return fake_pubkey, None, None  # no RRSIG, no rrset

        request  = dns.message.make_query(det, dns.rdatatype.CERT, want_dnssec=True)
        response = dns.query.udp(request, self.dns_server, port=53, timeout=5)

        cert_rrset  = None
        rrsig_rrset = None
        public_key_bytes = None

        for rrset in response.answer:
            if rrset.rdtype == dns.rdatatype.CERT:
                cert_rrset = rrset
                for rr in rrset:
                    public_key_bytes = rr.certificate
            if rrset.rdtype == dns.rdatatype.RRSIG:
                rrsig_rrset = rrset

        if self.tamper and public_key_bytes:
            print(f"[DNS] ⚠️  Adversary tampered the public key in response")
            fake_key         = generate_private_key(SECP256R1(), default_backend())
            public_key_bytes = fake_key.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo
            )

        if public_key_bytes:
            print(f"[DNS] ✅ Public key retrieved ({len(public_key_bytes)} bytes)")
        else:
            print(f"[DNS] ❌ No CERT record found")

        return public_key_bytes, cert_rrset, rrsig_rrset

    def get_dnskey(self):
        request  = dns.message.make_query(self.zone, dns.rdatatype.DNSKEY, want_dnssec=True)
        response = dns.query.udp(request, self.dns_server, port=53, timeout=5)
        for rrset in response.answer:
            if rrset.rdtype == dns.rdatatype.DNSKEY:
                return rrset
        return None

    def verify_dnssec(self, cert_rrset, rrsig_rrset):
        print(f"\n[DNSSEC] Verifying signature...")

        if not cert_rrset or not rrsig_rrset:
            print(f"[DNSSEC] ❌ Missing RRSIG — cannot verify")
            return False

        dnskey_rrset = self.get_dnskey()
        if not dnskey_rrset:
            print(f"[DNSSEC] ❌ No DNSKEY found")
            return False

        try:
            dns.dnssec.validate(
                cert_rrset,
                rrsig_rrset,
                {dns.name.from_text(f"{self.zone}."): dnskey_rrset}
            )
            print(f"[DNSSEC] ✅ DNSSEC signature VALID")
            return True
        except dns.dnssec.ValidationFailure as e:
            print(f"[DNSSEC] ❌ DNSSEC signature INVALID: {e}")
            return False

# ── Observer Class ────────────────────────────────────────
class Observer:
    def __init__(self):
        self.results  = []
        self.seen_det = {}  # for cloning detection: det → list of positions

    def validate(self, broadcast, dns_client, scenario, threat, dnssec_enabled=True):
        print(f"\n{'='*60}")
        print(f"[OBSERVER] Scenario : {scenario}")
        print(f"[OBSERVER] Threat   : {threat}")
        print(f"{'='*60}")

        start = time.time()
        det   = broadcast["det"]

        # ── Step 1: DNS query ──────────────────────────────
        pubkey_bytes, cert_rrset, rrsig_rrset = dns_client.query_cert(det)

        # ── Step 2: DNSSEC verification ───────────────────
        dnssec_ok = False
        if dnssec_enabled:
            dnssec_ok = dns_client.verify_dnssec(cert_rrset, rrsig_rrset)
        else:
            print(f"\n[DNSSEC] ⚠️  DNSSEC disabled — skipping validation")
            dnssec_ok = True  # blindly trust DNS response

        # ── Step 3: Signature verification ────────────────
        sig_ok = False
        print(f"\n[SIG] Verifying broadcast signature...")

        if pubkey_bytes and broadcast["signature"] != b"FORGED_SIGNATURE_NO_KEY":
            try:
                from cryptography.hazmat.primitives.serialization import load_der_public_key
                public_key = load_der_public_key(pubkey_bytes)
                public_key.verify(
                    broadcast["signature"],
                    broadcast["message"],
                    ECDSA(hashes.SHA256())
                )
                sig_ok = True
                print(f"[SIG] ✅ Signature VALID")
            except InvalidSignature:
                print(f"[SIG] ❌ Signature INVALID — wrong private key")
            except Exception as e:
                print(f"[SIG] ❌ Signature error: {e}")
        else:
            print(f"[SIG] ❌ No valid key or forged signature — verification failed")

        # ── Step 4: Cloning detection ──────────────────────
        clone_detected = False
        if det not in self.seen_det:
            self.seen_det[det] = []
        self.seen_det[det].append(broadcast["position"])

        if len(self.seen_det[det]) > 1:
            positions = self.seen_det[det]
            distances = [
                ((positions[i][0]-positions[j][0])**2 +
                 (positions[i][1]-positions[j][1])**2)**0.5
                for i in range(len(positions))
                for j in range(i+1, len(positions))
            ]
            if any(d > 100 for d in distances):
                clone_detected = True
                print(f"\n[CLONE] ⚠️  Same DET seen from inconsistent locations!")
                print(f"[CLONE] Positions: {positions}")

        # ── Step 5: Final verdict ──────────────────────────
        if clone_detected:
            verdict = "CLONED"
        elif not dnssec_ok:
            verdict = "DNS-SPOOFED"
        elif not sig_ok:
            verdict = "SPOOFED"
        else:
            verdict = "AUTHENTIC"

        elapsed = round((time.time() - start) * 1000, 2)
        icon    = "✅" if verdict == "AUTHENTIC" else "❌"
        print(f"\n[OBSERVER] Verdict  : {icon} {verdict}")
        print(f"[OBSERVER] Time     : {elapsed}ms")

        result = {
            "scenario"      : scenario,
            "threat"        : threat,
            "verdict"       : verdict,
            "dnssec_ok"     : dnssec_ok,
            "sig_ok"        : sig_ok,
            "clone"         : clone_detected,
            "time_ms"       : elapsed,
            "timestamp"     : datetime.now().isoformat()
        }
        self.results.append(result)
        return result

    def print_report(self):
        print(f"\n{'='*60}")
        print(f"[REPORT] Simulation Summary")
        print(f"{'='*60}")
        for r in self.results:
            icon = "✅" if r["verdict"] == "AUTHENTIC" else "❌"
            print(f"  Scenario  : {r['scenario']}")
            print(f"  Verdict   : {icon} {r['verdict']}")
            print(f"  DNSSEC    : {'✅' if r['dnssec_ok'] else '❌'}")
            print(f"  Signature : {'✅' if r['sig_ok'] else '❌'}")
            print(f"  Time      : {r['time_ms']}ms")
            print(f"  {'-'*40}")

# ── Graph Generator ───────────────────────────────────────
class GraphGenerator:
    def __init__(self, results):
        self.results = results
        sns.set_theme(style="whitegrid")

    def bar_chart(self):
        scenarios = [r["scenario"] for r in self.results]
        colors = {
            "AUTHENTIC"   : "#2ecc71",
            "SPOOFED"     : "#e74c3c",
            "CLONED"      : "#e67e22",
            "DNS-SPOOFED" : "#9b59b6"
        }
        bar_colors = [colors.get(r["verdict"], "#95a5a6") for r in self.results]
        verdicts   = [r["verdict"] for r in self.results]

        fig, ax = plt.subplots(figsize=(13, 6))
        bars = ax.bar(scenarios, [1]*len(scenarios), color=bar_colors,
                      edgecolor="white", linewidth=1.5)

        for bar, verdict in zip(bars, verdicts):
            ax.text(
                bar.get_x() + bar.get_width()/2,
                bar.get_height() + 0.02,
                verdict,
                ha="center", va="bottom", fontsize=9, fontweight="bold"
            )

        patches = [
            mpatches.Patch(color="#2ecc71", label="AUTHENTIC"),
            mpatches.Patch(color="#e74c3c", label="SPOOFED"),
            mpatches.Patch(color="#e67e22", label="CLONED"),
            mpatches.Patch(color="#9b59b6", label="DNS-SPOOFED"),
        ]
        ax.legend(handles=patches, loc="upper right")
        ax.set_title("DRIP DET Attack Simulation — Verdict per Scenario",
                     fontsize=14, fontweight="bold", pad=15)
        ax.set_xlabel("Scenario", fontsize=11)
        ax.set_ylim(0, 1.4)
        ax.set_yticks([])
        ax.set_xticklabels(scenarios, rotation=15, ha="right", fontsize=9)

        plt.tight_layout()
        plt.savefig("bar_chart.png", dpi=150)
        print("\n[GRAPH] Bar chart saved → bar_chart.png")
        plt.show()

    def pie_chart(self):
        from collections import Counter
        counts  = Counter(r["verdict"] for r in self.results)
        colors  = {
            "AUTHENTIC"   : "#2ecc71",
            "SPOOFED"     : "#e74c3c",
            "CLONED"      : "#e67e22",
            "DNS-SPOOFED" : "#9b59b6"
        }
        labels  = list(counts.keys())
        sizes   = list(counts.values())
        clrs    = [colors.get(l, "#95a5a6") for l in labels]

        fig, ax = plt.subplots(figsize=(7, 7))
        ax.pie(sizes, labels=labels, colors=clrs, autopct="%1.1f%%",
               startangle=140, explode=[0.05]*len(labels),
               textprops={"fontsize": 12})
        ax.set_title("Overall Verdict Distribution",
                     fontsize=13, fontweight="bold", pad=20)

        plt.tight_layout()
        plt.savefig("pie_chart.png", dpi=150)
        print("[GRAPH] Pie chart saved → pie_chart.png")
        plt.show()


# ── Run all scenarios ─────────────────────────────────────
if __name__ == "__main__":

    real_key   = load_private_key("det_private.pem")
    forged_key = generate_private_key(SECP256R1(), default_backend())
    cloned_key = generate_private_key(SECP256R1(), default_backend())
    observer   = Observer()

    # ── T1: Legitimate flow ───────────────────────────────
    dns1   = DRIPDNSClient(DNS_SERVER, ZONE)
    drone1 = Drone("Drone-Alpha", DET, real_key, legitimate=True, position=(100,100))
    observer.validate(drone1.broadcast(), dns1,
        scenario       = "T1: Legitimate",
        threat         = "None",
        dnssec_enabled = True
    )

    # ── T2: Threat A — HHIT Spoofing (no private key) ────
    dns2   = DRIPDNSClient(DNS_SERVER, ZONE)
    drone2 = Drone("Drone-Evil", DET, private_key=None, legitimate=False, position=(200,200))
    observer.validate(drone2.broadcast(), dns2,
        scenario       = "T2: HHIT Spoofing",
        threat         = "Threat A",
        dnssec_enabled = True
    )

    # ── T3: Threat A — HHIT Cloning (wrong key, 2 positions)
    dns3    = DRIPDNSClient(DNS_SERVER, ZONE)
    drone3a = Drone("Drone-Clone-A", DET, cloned_key, legitimate=False, position=(100,100))
    drone3b = Drone("Drone-Clone-B", DET, cloned_key, legitimate=False, position=(800,800))
    observer.validate(drone3a.broadcast(), dns3,
        scenario       = "T3: HHIT Cloning (pos A)",
        threat         = "Threat A",
        dnssec_enabled = True
    )
    observer.validate(drone3b.broadcast(), dns3,
        scenario       = "T3: HHIT Cloning (pos B)",
        threat         = "Threat A",
        dnssec_enabled = True
    )

    # ── T4: Threat B — DNS Spoofing without DNSSEC ───────
    dns4   = DRIPDNSClient(DNS_SERVER, ZONE, spoof=True)
    drone4 = Drone("Drone-Beta", DET, real_key, legitimate=True, position=(300,300))
    observer.validate(drone4.broadcast(), dns4,
        scenario       = "T4: DNS Spoofing (no DNSSEC)",
        threat         = "Threat B",
        dnssec_enabled = False
    )

    # ── T5: Threat B — DNS Spoofing with DNSSEC ──────────
    dns5   = DRIPDNSClient(DNS_SERVER, ZONE, spoof=True)
    drone5 = Drone("Drone-Gamma", DET, real_key, legitimate=True, position=(400,400))
    observer.validate(drone5.broadcast(), dns5,
        scenario       = "T5: DNS Spoofing (with DNSSEC)",
        threat         = "Threat B",
        dnssec_enabled = True
    )

    # ── Print report ──────────────────────────────────────
    observer.print_report()

    # ── Generate graphs ───────────────────────────────────
    graphs = GraphGenerator(observer.results)
    graphs.bar_chart()
    graphs.pie_chart()
