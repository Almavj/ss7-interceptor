"""
Replay a pcap/pcapng of M3UA-over-SCTP into the interceptor.
Requires scapy: pip install scapy
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sigtran.m3ua import M3UA


def replay(path, host="127.0.0.1", port=2905, live=True):
    import socket
    import struct
    from importlib import import_module

    try:
        scapy = import_module("scapy.all")
        rdpcap = scapy.rdpcap
        SCTP = scapy.SCTP
        IP = scapy.IP
    except ImportError:
        print("install scapy: pip install scapy")
        return

    sock = socket.create_connection((host, port)) if live else None
    count = 0
    for pkt in rdpcap(path):
        if not pkt.haslayer(SCTP):
            continue
        layer = pkt[SCTP]
        payload = bytes(layer.payload)
        if not payload:
            continue
        try:
            m = M3UA.decode(payload)
        except Exception:
            continue
        if m.msg_class != 1:  # TF only
            continue
        sccp = m.extract_sccp()
        if not sccp:
            continue
        count += 1
        print(f"[{count}] {len(sccp)}b SCCP from {pkt[IP].src} -> {pkt[IP].dst}")
        if sock:
            sock.sendall(struct.pack(">I", len(sccp)) + sccp)
    print(f"replayed {count} M3UA DATA messages")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: python -m tools.pcap_replay capture.pcap [host] [port]")
        sys.exit(1)
    replay(sys.argv[1],
           sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1",
           int(sys.argv[3]) if len(sys.argv) > 3 else 2905)