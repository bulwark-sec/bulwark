"""One-off helper: generate tests/fixtures/sample-ftp-creds.pcap.

Run: uv run python scripts/make_test_pcap.py
"""
from pathlib import Path

from scapy.all import IP, TCP, Raw, wrpcap

OUT = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "sample-ftp-creds.pcap"
OUT.parent.mkdir(parents=True, exist_ok=True)

src, dst = "10.0.0.10", "10.0.0.20"
pkts = []
for payload in (b"USER alice\r\n", b"PASS hunter2\r\n"):
    pkts.append(IP(src=src, dst=dst) / TCP(sport=12345, dport=21, flags="PA") / Raw(payload))
wrpcap(str(OUT), pkts)
print(f"Wrote {OUT} ({OUT.stat().st_size} bytes)")
