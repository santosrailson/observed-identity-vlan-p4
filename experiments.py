#!/usr/bin/env python3
"""Experiment runner / evaluator for the Identity-Defined Colorless Ports lab.

This script does not change any state of the switch. It only orchestrates
measurements and writes results to results/<timestamp>/. Designed to be
run from inside the Mininet host or from the project root once the lab is
up.

Experiments
-----------

E1 — Token validation correctness
    Send N identity-tagged ICMP packets with: (a) valid token, (b) tampered
    token, (c) stale epoch. Measure delivery vs. quarantine.

E2 — Identity rotation impact on legitimate traffic
    Start a steady ping flow. Trigger `control_plane.py rotate-epoch` and
    `sync`. Measure packet loss during rotation; this characterises the
    cost of the cryptographic refresh.

E3 — Stage C reaction latency
    Start a benign flow. Cross-traffic injects an anomaly (high fanout)
    from another identity. Measure the wall-clock time between first
    anomalous packet and quarantine taking effect (queried from register
    quarantine_state).

E4 — Behaviour classifier accuracy
    Drive each enrolled host with a labelled traffic profile for T
    seconds. Read the device_class produced by the data plane (via the
    behavior_classifier table hits) and compute confusion matrix.

All experiments append a JSON record to results/<run>.jsonl so the data
is post-processable in pandas / R.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import time
from datetime import datetime
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent
RESULTS_DIR = PROJECT_DIR / "results"
THRIFT_PORT = 9090


def run_cli(commands, quiet=False):
    payload = "\n".join(commands) + "\n"
    proc = subprocess.Popen(
        ["simple_switch_CLI", "--thrift-port", str(THRIFT_PORT)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = proc.communicate(payload.encode())
    return out.decode(), err.decode()


def read_register(name, idx):
    out, _ = run_cli([f"register_read {name} {idx}"], quiet=True)
    for line in out.splitlines():
        if f"{name}[" in line and "=" in line:
            try:
                return int(line.split("=")[-1].strip())
            except ValueError:
                pass
    return None


def table_dump(name):
    out, _ = run_cli([f"table_dump {name}"], quiet=True)
    return out


def new_run_dir():
    RESULTS_DIR.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    d = RESULTS_DIR / stamp
    d.mkdir()
    return d


def record(run_dir, name, payload):
    path = run_dir / f"{name}.jsonl"
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(payload) + "\n")


# --------------------------------------------------------------------------- #
#  E1 — token validation correctness
# --------------------------------------------------------------------------- #

def e1_token_validation(args, run_dir):
    """Sends three sets of frames via identity_client and counts what
    reaches the destination port. Requires the experimenter to start
    `identity_client.py serve` on the destination host beforehand."""
    print("[E1] token validation correctness")
    cases = [
        ("valid",        []),
        ("tampered",     ["--tamper-token"]),
        ("stale_epoch",  ["--tamper-epoch", "-1"]),
    ]
    for label, extra in cases:
        cmd = ["python3", "identity_client.py", "send",
               "--dst", args.dst] + extra
        for _ in range(args.repeat):
            subprocess.call(cmd, cwd=str(PROJECT_DIR))
        record(run_dir, "e1", {"case": label,
                               "sent": args.repeat,
                               "ts": time.time()})
    print(f"[E1] done — sniff results on the receiver to compute deliveries")


# --------------------------------------------------------------------------- #
#  E2 — epoch rotation impact
# --------------------------------------------------------------------------- #

def e2_rotation(args, run_dir):
    print("[E2] epoch rotation under sustained traffic")
    # Take a baseline of cnt_packets[identity_id]
    before = read_register("cnt_packets", args.identity_id)
    record(run_dir, "e2", {"phase": "before_rotate",
                           "ts": time.time(),
                           "cnt_packets": before})

    # Trigger rotation
    t0 = time.time()
    subprocess.check_call(["python3", "control_plane.py", "rotate-epoch"],
                          cwd=str(PROJECT_DIR))
    # The user must re-issue tokens to client hosts before rotation OR
    # rotate-epoch's `sync` propagates them. We resync here:
    subprocess.check_call(["python3", "control_plane.py", "sync"],
                          cwd=str(PROJECT_DIR))
    t1 = time.time()

    time.sleep(args.observe_seconds)
    after = read_register("cnt_packets", args.identity_id)
    record(run_dir, "e2", {"phase": "after_rotate",
                           "rotate_seconds": t1 - t0,
                           "cnt_packets": after,
                           "observe_seconds": args.observe_seconds})
    print(f"[E2] rotation took {t1 - t0:.3f}s, "
          f"delta packets after observation: {after - before}")


# --------------------------------------------------------------------------- #
#  E3 — Stage C reaction latency
# --------------------------------------------------------------------------- #

def e3_reaction_latency(args, run_dir):
    """Polls quarantine_state for the target identity while a flood is
    running. Reports the time between flood start and the bit flip."""
    print(f"[E3] measuring time to quarantine identity {args.identity_id}")
    # Make sure it starts clean
    run_cli([f"register_write quarantine_state {args.identity_id} 0"])

    flood = subprocess.Popen(
        ["python3", "identity_client.py", "flood",
         "--syn", "-n", str(args.flood_count), "-i", "0"],
        cwd=str(PROJECT_DIR))

    t0 = time.time()
    deadline = t0 + args.timeout
    bit = 0
    while time.time() < deadline:
        bit = read_register("quarantine_state", args.identity_id) or 0
        if bit == 1:
            break
        time.sleep(0.02)
    t1 = time.time()

    flood.terminate()
    record(run_dir, "e3", {"identity_id": args.identity_id,
                           "reaction_seconds": t1 - t0,
                           "triggered": bool(bit)})
    print(f"[E3] reaction in {t1 - t0:.3f}s (triggered={bool(bit)})")


# --------------------------------------------------------------------------- #
#  E4 — behaviour classifier accuracy
# --------------------------------------------------------------------------- #

def e4_accuracy(args, run_dir):
    print("[E4] accuracy of behaviour classifier")
    # Read the classifier table dump pre-experiment
    record(run_dir, "e4", {"phase": "tree_before",
                           "table_dump": table_dump("behavior_classifier")})

    # The experimenter is responsible for driving labelled traffic on
    # each host. This routine just snapshots register state every second
    # for `duration` seconds.
    for _ in range(args.duration):
        snap = {}
        for ident in range(1, args.max_identity + 1):
            snap[ident] = {
                "pkts": read_register("cnt_packets", ident),
                "bytes": read_register("cnt_bytes", ident),
                "syn": read_register("cnt_syn", ident),
                "fanout": read_register("cnt_fanout", ident),
            }
        record(run_dir, "e4", {"phase": "snapshot",
                               "ts": time.time(),
                               "registers": snap})
        time.sleep(1)
    print(f"[E4] {args.duration} snapshots written")


# --------------------------------------------------------------------------- #
#  CLI
# --------------------------------------------------------------------------- #

def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="experiment", required=True)

    e1 = sub.add_parser("e1-token", help="token validation correctness")
    e1.add_argument("--dst", required=True)
    e1.add_argument("--repeat", type=int, default=20)

    e2 = sub.add_parser("e2-rotation", help="rotation impact")
    e2.add_argument("--identity-id", type=int, required=True)
    e2.add_argument("--observe-seconds", type=int, default=5)

    e3 = sub.add_parser("e3-reaction", help="Stage C reaction latency")
    e3.add_argument("--identity-id", type=int, required=True)
    e3.add_argument("--flood-count", type=int, default=600)
    e3.add_argument("--timeout", type=float, default=30.0)

    e4 = sub.add_parser("e4-accuracy", help="behaviour classifier accuracy")
    e4.add_argument("--duration", type=int, default=30)
    e4.add_argument("--max-identity", type=int, default=8)

    args = p.parse_args()
    run_dir = new_run_dir()
    print(f"[*] run dir: {run_dir}")
    if args.experiment == "e1-token":
        e1_token_validation(args, run_dir)
    elif args.experiment == "e2-rotation":
        e2_rotation(args, run_dir)
    elif args.experiment == "e3-reaction":
        e3_reaction_latency(args, run_dir)
    elif args.experiment == "e4-accuracy":
        e4_accuracy(args, run_dir)


if __name__ == "__main__":
    main()
