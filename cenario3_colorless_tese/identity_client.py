#!/usr/bin/env python3
"""Mininet-host helper that injects the L2 identity shim defined by colorless.p4.

The data plane expects every legitimate packet to carry, immediately after
the Ethernet header, a 16-byte identity_t shim:

    ┌─────────────────────────────────────────┐
    │ token (8B)  │ epoch (4B) │ id (2B) │ inner_etype (2B) │
    └─────────────────────────────────────────┘

The token is HMAC-SHA256(master_key, mac || epoch)[0:8] minted by the
controller and copied here from `inventory.json`. This client reads the
inventory on disk and:

  send       — sends one identity-tagged IP/ICMP/TCP packet
  flood      — emulates a misbehaving device (high fanout / SYN-y) to
               trigger Stage C quarantine
  ping       — like ping, but every frame is wrapped in identity_t
  serve      — passive endpoint that just answers what arrives at the
               host (used as the legitimate counterpart in tests)

Run it from inside a Mininet host shell, e.g.:

  mininet> h1 python3 identity_client.py ping --src h1 --dst 10.0.0.3 -n 5
"""

from __future__ import annotations

import argparse
import json
import os
import random
import socket
import struct
import sys
import time
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent
INVENTORY_FILE = PROJECT_DIR / "inventory.json"

ETHERTYPE_IDENTITY = 0x88B5
ETHERTYPE_IPV4 = 0x0800

try:
    from scapy.all import (Ether, IP, ICMP, TCP, Raw,  # noqa: F401
                           sendp, sniff, Packet, bind_layers,
                           BitField, XLongField, ShortField, IntField)
except ImportError:
    sys.stderr.write(
        "scapy not installed in this environment. Inside the BMv2 "
        "container: pip3 install scapy\n")
    raise


# --------------------------------------------------------------------------- #
#  Scapy layer for the identity shim
# --------------------------------------------------------------------------- #

class Identity(Packet):
    name = "Identity"
    fields_desc = [
        XLongField("token", 0),       # 8 bytes
        IntField("epoch", 0),         # 4 bytes
        ShortField("identity_id", 0), # 2 bytes
        ShortField("innerType", ETHERTYPE_IPV4),  # 2 bytes
    ]


bind_layers(Ether, Identity, type=ETHERTYPE_IDENTITY)
bind_layers(Identity, IP, innerType=ETHERTYPE_IPV4)


# --------------------------------------------------------------------------- #
#  Inventory lookup
# --------------------------------------------------------------------------- #

def _read_inventory():
    if not INVENTORY_FILE.exists():
        sys.stderr.write(f"missing {INVENTORY_FILE}\n")
        sys.exit(1)
    with INVENTORY_FILE.open("r", encoding="utf-8") as f:
        return json.load(f)


def my_mac(iface: str) -> str:
    with open(f"/sys/class/net/{iface}/address") as f:
        return f.read().strip().lower()


def lookup_my_identity(iface: str):
    inventory = _read_inventory()
    mac = my_mac(iface)
    dev = inventory["devices"].get(mac)
    if dev is None:
        sys.stderr.write(f"host with mac {mac} not enrolled\n")
        sys.exit(2)
    return dev


def lookup_peer_mac(target_ip: str) -> str:
    """Best effort: look up ARP, fall back to a deterministic guess."""
    # Scapy ARP could solve this, but we already have the inventory.
    # Inventory does not store IPs, so we use a host-name convention:
    # h1=10.0.0.1=00:00:00:00:00:01, etc. Override with --dst-mac.
    last_octet = int(target_ip.split(".")[-1])
    return "00:00:00:00:00:%02x" % last_octet


# --------------------------------------------------------------------------- #
#  Frame construction
# --------------------------------------------------------------------------- #

def build_frame(iface: str, dst_mac: str, dst_ip: str, src_ip: str,
                payload: Packet, identity: dict, *,
                tamper_token: bool = False,
                tamper_epoch: int = 0):
    token_int = int(identity["token_hex"], 16)
    if tamper_token:
        token_int ^= 0xDEADBEEF
    epoch = identity["epoch"] + tamper_epoch

    eth = Ether(src=my_mac(iface), dst=dst_mac, type=ETHERTYPE_IDENTITY)
    ident = Identity(token=token_int,
                     epoch=epoch,
                     identity_id=identity["identity_id"],
                     innerType=ETHERTYPE_IPV4)
    ip = IP(src=src_ip, dst=dst_ip)
    return eth / ident / ip / payload


# --------------------------------------------------------------------------- #
#  Commands
# --------------------------------------------------------------------------- #

def cmd_send(args):
    identity = lookup_my_identity(args.iface)
    dst_mac = args.dst_mac or lookup_peer_mac(args.dst)
    src_ip = args.src_ip or socket.gethostbyname(socket.gethostname())
    pkt = build_frame(args.iface, dst_mac, args.dst, src_ip,
                      ICMP() / Raw(b"hello-identity"),
                      identity,
                      tamper_token=args.tamper_token,
                      tamper_epoch=args.tamper_epoch)
    sendp(pkt, iface=args.iface, verbose=False)
    print(f"sent 1 identity-tagged ICMP frame to {args.dst} via {args.iface}")


def cmd_ping(args):
    identity = lookup_my_identity(args.iface)
    dst_mac = args.dst_mac or lookup_peer_mac(args.dst)
    src_ip = args.src_ip or socket.gethostbyname(socket.gethostname())
    for seq in range(1, args.count + 1):
        pkt = build_frame(args.iface, dst_mac, args.dst, src_ip,
                          ICMP(id=os.getpid() & 0xFFFF, seq=seq),
                          identity)
        sendp(pkt, iface=args.iface, verbose=False)
        time.sleep(args.interval)
    print(f"sent {args.count} identity-tagged ICMP requests to {args.dst}")


def cmd_flood(args):
    """Emulate a device that violates its profile.

    For an IoT-profiled host, exceeding fanout or pps will trigger Stage C.
    We don't actually need responses — Stage B only counts what enters
    the switch.
    """
    identity = lookup_my_identity(args.iface)
    src_ip = args.src_ip or f"10.0.0.{identity['identity_id']}"
    subnet_prefix = ".".join(args.subnet.split(".")[:3])
    print(f"flooding {args.count} frames into {subnet_prefix}.0/24 "
          f"as identity_id={identity['identity_id']}")
    for i in range(args.count):
        dst_ip = f"{subnet_prefix}.{random.randint(1, 250)}"
        dst_mac = args.dst_mac or "ff:ff:ff:ff:ff:ff"
        payload = (TCP(sport=random.randint(1024, 65535),
                       dport=random.randint(1, 65535),
                       flags="S")
                   if args.syn else
                   ICMP() / Raw(os.urandom(args.size)))
        pkt = build_frame(args.iface, dst_mac, dst_ip, src_ip,
                          payload, identity)
        sendp(pkt, iface=args.iface, verbose=False)
        if args.interval > 0:
            time.sleep(args.interval)
    print("done")


def cmd_serve(args):
    """Print whatever frame arrives. Useful as the legitimate peer."""
    print(f"sniffing on {args.iface} (Ctrl-C to stop)")
    def show(p):
        if Identity in p:
            ident = p[Identity]
            ip = p[IP] if IP in p else None
            print(f"<- token={ident.token:#018x} epoch={ident.epoch} "
                  f"id={ident.identity_id} "
                  f"{'from ' + ip.src + ' to ' + ip.dst if ip else ''}")
        elif IP in p:
            print(f"<- (no identity) from {p[IP].src} to {p[IP].dst}")
    sniff(iface=args.iface, prn=show, store=False)


def cmd_show_identity(args):
    identity = lookup_my_identity(args.iface)
    print(json.dumps(identity, indent=2, sort_keys=True))


def main(argv=None):
    p = argparse.ArgumentParser(description="identity-aware Mininet host client")
    p.add_argument("--iface", default=None,
                   help="network interface (defaults to first non-lo)")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("show", help="print the identity row for this host")

    s = sub.add_parser("send", help="send a single identity-tagged ICMP")
    s.add_argument("--dst", required=True)
    s.add_argument("--dst-mac")
    s.add_argument("--src-ip")
    s.add_argument("--tamper-token", action="store_true",
                   help="flip bits in the token (should be quarantined)")
    s.add_argument("--tamper-epoch", type=int, default=0,
                   help="bias the epoch field by this delta (negative = stale)")

    pg = sub.add_parser("ping", help="repeated identity-tagged ICMP")
    pg.add_argument("--dst", required=True)
    pg.add_argument("--dst-mac")
    pg.add_argument("--src-ip")
    pg.add_argument("-n", "--count", type=int, default=5)
    pg.add_argument("-i", "--interval", type=float, default=0.2)

    f = sub.add_parser("flood",
                       help="emit many frames to trigger Stage C quarantine")
    f.add_argument("--subnet", default="10.0.0.0")
    f.add_argument("--dst-mac")
    f.add_argument("--src-ip")
    f.add_argument("-n", "--count", type=int, default=200)
    f.add_argument("-i", "--interval", type=float, default=0.0)
    f.add_argument("--syn", action="store_true",
                   help="send TCP SYNs instead of ICMP (Stage C will see syn_ratio)")
    f.add_argument("--size", type=int, default=64,
                   help="ICMP payload size in bytes (ignored with --syn)")

    sub.add_parser("serve", help="passive sniffer to verify reception")

    args = p.parse_args(argv)

    # Auto-detect iface if not given
    if args.iface is None:
        for cand in os.listdir("/sys/class/net"):
            if cand != "lo" and not cand.startswith("docker"):
                args.iface = cand
                break
    if args.iface is None:
        sys.stderr.write("no network interface available\n")
        sys.exit(1)

    if args.command == "show":
        cmd_show_identity(args)
    elif args.command == "send":
        cmd_send(args)
    elif args.command == "ping":
        cmd_ping(args)
    elif args.command == "flood":
        cmd_flood(args)
    elif args.command == "serve":
        cmd_serve(args)


if __name__ == "__main__":
    main()
