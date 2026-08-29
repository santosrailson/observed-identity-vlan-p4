#!/usr/bin/env python3
"""Control plane legado de C3-v0/D2 — mantido para reprodução da tese.

O caminho comparável principal C3-v1 está em ``common.simulators`` e no
contrato P4 ``p4/colorless_v1.p4``: a prova challenge-response é validada
antes de instalar uma sessão P4Runtime. Este módulo ainda é útil para
reproduzir o pipeline histórico de token/epoch, RF e D2, mas não deve ser
interpretado como a implementação segura de C3-v1.

This module replaces the previous port-based control plane with three
coordinated stages:

  Stage A — Cryptographic identity
    The controller is the only entity that knows the master key. For every
    registered device it computes
        token = HMAC-SHA256(master_key, mac || epoch)[0:8]
    and installs (token, epoch) -> (vlan, identity_id) in the
    identity_classification table. It also writes the current epoch into
    register `current_epoch` so the data plane rejects stale tokens.

  Stage B — Behavioural device classification
    Per-identity counters live in BMv2 registers
        cnt_packets, cnt_bytes, cnt_syn, cnt_fanout
    `train` reads them, builds a small labelled dataset, fits a sklearn
    DecisionTreeClassifier (depth<=4) and compiles every leaf into one
    ternary entry in the behavior_classifier table. The leaf path defines
    range constraints on the four features.

  Stage C — Autonomous quarantine
    For each identity the controller can flip a quarantine bit in
    register `quarantine_state`. The data plane then forces VLAN 999 for
    every packet of that identity without any extra controller round
    trip per packet. `watch` polls feature drift and decides who to
    quarantine.

CLI verbs:
    show                  Dump policy + inventory
    enroll                Register a device, assign vlan/class, mint token
    rotate-epoch          Bump current epoch, recompute every token
    sync                  Push the full state to BMv2 (tokens, tree, regs)
    train                 Retrain the behaviour tree from current registers
    read-features         Snapshot per-identity counters
    quarantine            Set quarantine bit for an identity
    release               Clear quarantine bit
    watch                 Long-running loop: read features, train, react
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

PROJECT_DIR = Path(__file__).resolve().parent
POLICY_FILE = PROJECT_DIR / "policy.json"
INVENTORY_FILE = PROJECT_DIR / "inventory.json"
SECRETS_FILE = PROJECT_DIR / "secrets.json"   # master key lives here, chmod 600
TREE_FILE = PROJECT_DIR / "behavior_tree.json"
THRIFT_PORT = 9090

MAX_IDENTITIES = 1024
QUARANTINE_VLAN = 999
STAGING_VLAN    = 200   # dispositivos aguardando fingerprint + admissão

CLASS_NAMES = {
    0: "unknown",
    1: "pc",
    2: "iot",
    3: "printer",
    4: "suspect",
    5: "accesspoint",
}
CLASS_IDS = {v: k for k, v in CLASS_NAMES.items()}

# Feature universe must agree with the P4 program. The data plane
# exposes raw accumulated totals (BMv2 / v1model has no native division
# at line rate). The decision tree trained offline can still discriminate
# device classes because sklearn sees pkts/bytes/syn jointly.
FEATURES = ("pkts", "bytes_total", "syn_total", "fanout")
FEATURE_MAX = {
    "pkts": (1 << 32) - 1,
    "bytes_total": (1 << 32) - 1,
    "syn_total": (1 << 32) - 1,
    "fanout": (1 << 32) - 1,
}

DEFAULT_POLICY = {
    "multicast_base": 100,
    "quarantine_vlan": QUARANTINE_VLAN,
    "vlan_profiles": {
        "pc":          {"vlan": 10},
        "iot":         {"vlan": 20},
        "printer":     {"vlan": 30},
        "accesspoint": {"vlan": 210, "bypass": True},
        "camera":      {"vlan": 220, "bypass": True},
        "unknown":     {"vlan": STAGING_VLAN},
    },
    "epoch": 1,
    "epoch_seconds": 3600,
}

DEFAULT_INVENTORY = {
    "next_identity_id": 1,
    "devices": {},
    # devices: mac -> {
    #   "name", "mac", "identity_id", "intended_class",
    #   "vlan", "token_hex", "epoch", "issued_at"
    # }
}


# --------------------------------------------------------------------------- #
#  JSON helpers
# --------------------------------------------------------------------------- #

def _load_json(path: Path, default):
    if not path.exists():
        save_json(path, default)
        return json.loads(json.dumps(default))
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def save_json(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")


def load_policy():
    return _load_json(POLICY_FILE, DEFAULT_POLICY)


def load_inventory():
    return _load_json(INVENTORY_FILE, DEFAULT_INVENTORY)


def load_or_create_master_key() -> bytes:
    if SECRETS_FILE.exists():
        with SECRETS_FILE.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return bytes.fromhex(data["master_key_hex"])
    key = secrets.token_bytes(32)
    SECRETS_FILE.write_text(json.dumps({"master_key_hex": key.hex()}, indent=2))
    try:
        os.chmod(SECRETS_FILE, 0o600)
    except OSError:
        pass
    return key


def normalize_mac(mac: str) -> str:
    return mac.strip().lower()


# --------------------------------------------------------------------------- #
#  Stage A : cryptographic identity
# --------------------------------------------------------------------------- #

def mac_to_bytes(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", "").replace("-", ""))


def derive_token(master_key: bytes, mac: str, epoch: int) -> bytes:
    """Return 8 bytes = first 64 bits of HMAC-SHA256(key, mac || epoch)."""
    msg = mac_to_bytes(mac) + epoch.to_bytes(4, "big")
    full = hmac.new(master_key, msg, hashlib.sha256).digest()
    return full[:8]


def issue_token_for(mac: str, policy: dict, inventory: dict,
                    master_key: bytes) -> dict:
    mac = normalize_mac(mac)
    epoch = int(policy["epoch"])
    token = derive_token(master_key, mac, epoch)
    device = inventory["devices"].get(mac)
    if device is None:
        raise KeyError(f"device {mac} not enrolled")
    device["token_hex"] = token.hex()
    device["epoch"] = epoch
    device["issued_at"] = int(time.time())
    return device


# --------------------------------------------------------------------------- #
#  BMv2 CLI plumbing
# --------------------------------------------------------------------------- #

def run_cli(commands: List[str], thrift_port: int = THRIFT_PORT,
            quiet: bool = False) -> Tuple[str, str]:
    payload = "\n".join(commands) + "\n"
    proc = subprocess.Popen(
        ["simple_switch_CLI", "--thrift-port", str(thrift_port)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    stdout, stderr = proc.communicate(payload.encode("utf-8"))
    out = stdout.decode("utf-8", errors="replace")
    err = stderr.decode("utf-8", errors="replace")
    if proc.returncode != 0 and not quiet:
        raise RuntimeError(err or out or "simple_switch_CLI failed")
    return out, err


# --------------------------------------------------------------------------- #
#  Token / identity table installation
# --------------------------------------------------------------------------- #

def _token_to_decimal(token_hex: str) -> int:
    return int(token_hex, 16)


def build_identity_commands(policy: dict, inventory: dict) -> List[str]:
    """Reprogram identity_classification + current_epoch register."""
    cmds = ["table_clear identity_classification"]
    epoch = int(policy["epoch"])
    cmds.append(f"register_write current_epoch 0 {epoch}")

    for mac, dev in sorted(inventory["devices"].items()):
        token_dec = _token_to_decimal(dev["token_hex"])
        vlan = dev["vlan"]
        cmds.append(
            f"table_add identity_classification accept_identity "
            f"{token_dec} {dev['epoch']} => {vlan}"
        )
    return cmds


def build_mac_forwarding_commands(policy: dict, inventory: dict,
                                  port_of_mac: Dict[str, int]) -> List[str]:
    cmds = ["table_clear mac_forwarding"]
    for mac, dev in sorted(inventory["devices"].items()):
        port = port_of_mac.get(mac)
        if port is None:
            continue
        cmds.append(
            f"table_add mac_forwarding forward "
            f"{dev['vlan']} {mac} => {port}"
        )
        # also let the quarantine VLAN reach this MAC's port, so an
        # operator can still see a misbehaving device
        cmds.append(
            f"table_add mac_forwarding forward "
            f"{QUARANTINE_VLAN} {mac} => {port}"
        )
    return cmds


def build_mac_bypass_commands(inventory: dict) -> List[str]:
    """Popula mac_bypass para dispositivos de infraestrutura (sem identity shim)."""
    cmds = ["table_clear mac_bypass"]
    for mac, dev in sorted(inventory["devices"].items()):
        if dev.get("bypass_mode"):
            cmds.append(
                f"table_add mac_bypass bypass_accept {mac} => {dev['vlan']}"
            )
    return cmds


# --------------------------------------------------------------------------- #
#  Stage B : behavioural classification (decision tree -> P4 tables)
# --------------------------------------------------------------------------- #

_REGISTER_LINE_RE = None


def read_feature_registers(thrift_port: int = THRIFT_PORT,
                           max_identity: int = 32) -> Dict[int, Dict[str, int]]:
    """Read cnt_packets/bytes/syn/fanout for the first `max_identity`
    identity slots.

    We query the registers index by index because `register_read NAME`
    without an index produces output that varies between BMv2 versions
    and is unreliable to parse. Reading the first 32 entries is plenty
    for the lab and cheap (a few hundred microseconds).

    Returns: identity_id -> { 'pkts', 'bytes', 'syn', 'fanout' }
    """
    cmds = []
    names = ("cnt_packets", "cnt_bytes", "cnt_syn", "cnt_fanout")
    for name in names:
        for idx in range(max_identity):
            cmds.append(f"register_read {name} {idx}")
    out, _ = run_cli(cmds, thrift_port=thrift_port, quiet=True)

    result: Dict[int, Dict[str, int]] = {}
    name_to_field = {
        "cnt_packets": "pkts",
        "cnt_bytes":   "bytes",
        "cnt_syn":     "syn",
        "cnt_fanout":  "fanout",
    }
    for line in out.splitlines():
        # Lines look like:
        #   RuntimeCmd: cnt_packets[1]=         17
        #   cnt_packets[2]= 0
        for name, field in name_to_field.items():
            marker = f"{name}["
            if marker not in line:
                continue
            try:
                tail = line.split(marker, 1)[1]
                idx_str, rest = tail.split("]", 1)
                val = int(rest.split("=", 1)[1].strip())
                idx = int(idx_str)
            except (ValueError, IndexError):
                break
            if val == 0 and idx not in result:
                # skip empty slots unless we already started tracking them
                break
            row = result.setdefault(
                idx, {"pkts": 0, "bytes": 0, "syn": 0, "fanout": 0})
            row[field] = val
            break
    return result


def snapshot_to_features(snap: Dict[int, Dict[str, int]]) -> Dict[int, Dict[str, int]]:
    """Convert raw counters to the four features the P4 classifier uses.

    The data plane only exposes totals, so we return totals here too.
    Derived ratios (avg packet size, SYN ratio) are NOT computed here —
    sklearn will discover them as splits during training, which yields
    equivalent classification with fewer multiplications in the DP.
    """
    feats = {}
    for idx, c in snap.items():
        if c["pkts"] == 0:
            continue
        feats[idx] = {
            "pkts": c["pkts"],
            "bytes_total": c["bytes"],
            "syn_total": c["syn"],
            "fanout": c["fanout"],
        }
    return feats


def train_tree(samples: List[Tuple[Dict[str, int], int]],
               max_depth: int = 4) -> dict:
    """Train a sklearn DecisionTreeClassifier and serialise its leaves.

    samples is a list of (features_dict, class_id) tuples.
    Returns a dict the controller can compile into P4 table entries.
    """
    try:
        from sklearn.tree import DecisionTreeClassifier
        import numpy as np
    except ImportError:
        raise SystemExit(
            "sklearn and numpy are required for train. "
            "Inside the container: pip3 install scikit-learn numpy"
        )

    if len(samples) < 2:
        # Degenerate: synthesise a single rule "everything -> majority"
        klass = samples[0][1] if samples else 0
        return {
            "max_depth": 0,
            "leaves": [{
                "ranges": {f: [0, FEATURE_MAX[f]] for f in FEATURES},
                "class_id": klass,
                "priority": 1,
            }],
        }

    X = np.array([[s[0][f] for f in FEATURES] for s in samples], dtype=np.int64)
    y = np.array([s[1] for s in samples], dtype=np.int64)

    clf = DecisionTreeClassifier(max_depth=max_depth, random_state=0)
    clf.fit(X, y)
    return _tree_to_leaves(clf, FEATURES)


def _tree_to_leaves(clf, feature_names: Tuple[str, ...]) -> dict:
    """Walk the sklearn tree and emit one leaf-rule per leaf."""
    t = clf.tree_
    leaves = []

    def walk(node: int, ranges: Dict[str, List[int]]):
        if t.children_left[node] == t.children_right[node]:  # leaf
            class_id = int(clf.classes_[t.value[node].argmax()])
            leaves.append({
                "ranges": {k: list(v) for k, v in ranges.items()},
                "class_id": class_id,
                "priority": len(leaves) + 1,
            })
            return
        feat = feature_names[t.feature[node]]
        thr = int(t.threshold[node])  # sklearn uses "<= thr"
        left_ranges = {k: list(v) for k, v in ranges.items()}
        right_ranges = {k: list(v) for k, v in ranges.items()}
        left_ranges[feat][1] = min(left_ranges[feat][1], thr)
        right_ranges[feat][0] = max(right_ranges[feat][0], thr + 1)
        walk(t.children_left[node], left_ranges)
        walk(t.children_right[node], right_ranges)

    walk(0, {f: [0, FEATURE_MAX[f]] for f in FEATURES})
    return {"max_depth": int(clf.get_depth()), "leaves": leaves}


def build_behavior_commands(tree: dict) -> List[str]:
    cmds = ["table_clear behavior_classifier"]
    for leaf in tree["leaves"]:
        r = leaf["ranges"]
        # simple_switch_CLI range entry: low->high for each range field,
        # priority comes last after =>.
        key_parts = []
        for f in FEATURES:
            lo, hi = r[f]
            key_parts.append(f"{lo}->{hi}")
        cmds.append(
            "table_add behavior_classifier classify_as "
            + " ".join(key_parts)
            + f" => {leaf['class_id']} {leaf['priority']}"
        )
    return cmds


def synth_training_data() -> List[Tuple[Dict[str, int], int]]:
    """Bootstrap dataset used when there is no real traffic yet.

    Synthetic priors in TOTALS, matching what the data plane exposes:
        pkts          = packets observed since boot for this identity
        bytes_total   = sum of IP totalLen
        syn_total     = TCP SYN packets
        fanout        = Bloom-estimated unique destinations contacted

    Replace with measured data after a few minutes of lab traffic.
    """
    samples = []
    # PCs : moderate pkts, ~800B avg => bytes_total ~ 400k, low SYNs, high fanout
    for _ in range(50):
        samples.append(({
            "pkts": 500, "bytes_total": 400_000,
            "syn_total": 3, "fanout": 40,
        }, CLASS_IDS["pc"]))
    # IoT : few packets, tiny payloads, almost no SYN, single peer
    for _ in range(50):
        samples.append(({
            "pkts": 30, "bytes_total": 3_600,
            "syn_total": 0, "fanout": 1,
        }, CLASS_IDS["iot"]))
    # Printers : bursty, large payloads (1.4kB avg)
    for _ in range(30):
        samples.append(({
            "pkts": 100, "bytes_total": 140_000,
            "syn_total": 0, "fanout": 3,
        }, CLASS_IDS["printer"]))
    # Suspects : SYN-flood-ish, tiny pkts, huge fanout
    for _ in range(30):
        samples.append(({
            "pkts": 5000, "bytes_total": 300_000,
            "syn_total": 4000, "fanout": 500,
        }, CLASS_IDS["suspect"]))
    return samples


# --------------------------------------------------------------------------- #
#  Stage C : autonomous quarantine
# --------------------------------------------------------------------------- #

def set_quarantine(identity_id: int, on: bool,
                   thrift_port: int = THRIFT_PORT):
    val = 1 if on else 0
    run_cli([f"register_write quarantine_state {identity_id} {val}"],
            thrift_port=thrift_port)


def react_to_drift(features: Dict[int, Dict[str, int]],
                   inventory: dict,
                   thresholds: Optional[dict] = None,
                   thrift_port: int = THRIFT_PORT) -> List[Tuple[int, str]]:
    """Apply hard thresholds to flip quarantine for misbehaving identities.

    Returns the list of (identity_id, reason) for which we quarantined.
    The thresholds intentionally do not depend on the learned tree —
    Stage C must be cheap, deterministic, and explainable.
    """
    thresholds = thresholds or {
        "max_fanout_iot": 5,
        "max_pkts_iot": 200,
        "max_syn_total_printer": 5,
        "max_syn_total_iot": 2,
    }
    id_to_class = {d["identity_id"]: d.get("intended_class")
                   for mac, d in inventory["devices"].items()}

    quarantined = []
    for ident, feat in features.items():
        intended = id_to_class.get(ident)
        reason = None
        if intended == "iot":
            if feat["fanout"] > thresholds["max_fanout_iot"]:
                reason = (f"iot fanout {feat['fanout']} "
                          f"> {thresholds['max_fanout_iot']}")
            elif feat["pkts"] > thresholds["max_pkts_iot"]:
                reason = (f"iot pkts {feat['pkts']} "
                          f"> {thresholds['max_pkts_iot']}")
            elif feat["syn_total"] > thresholds["max_syn_total_iot"]:
                reason = (f"iot syn_total {feat['syn_total']} "
                          f"> {thresholds['max_syn_total_iot']}")
        elif intended == "printer":
            if feat["syn_total"] > thresholds["max_syn_total_printer"]:
                reason = (f"printer syn_total {feat['syn_total']} "
                          f"> {thresholds['max_syn_total_printer']}")
        if reason:
            set_quarantine(ident, True, thrift_port=thrift_port)
            quarantined.append((ident, reason))
    return quarantined


# --------------------------------------------------------------------------- #
#  Top-level orchestration
# --------------------------------------------------------------------------- #

def allocate_identity_id(inventory: dict) -> int:
    nid = int(inventory.get("next_identity_id", 1))
    if nid >= MAX_IDENTITIES:
        raise SystemExit("identity space exhausted")
    inventory["next_identity_id"] = nid + 1
    return nid


def enroll(mac: str, intended_class: str, name: Optional[str] = None) -> dict:
    if intended_class not in CLASS_IDS:
        raise SystemExit(f"unknown class {intended_class}; "
                         f"known: {sorted(CLASS_IDS)}")
    policy = load_policy()
    inventory = load_inventory()
    master_key = load_or_create_master_key()

    mac = normalize_mac(mac)
    vlan = policy["vlan_profiles"][intended_class]["vlan"]

    bypass_mode = bool(
        policy["vlan_profiles"][intended_class].get("bypass", False))

    dev = inventory["devices"].get(mac)
    if dev is None:
        dev = {
            "mac": mac,
            "name": name or mac,
            "identity_id": allocate_identity_id(inventory),
            "intended_class": intended_class,
            "vlan": vlan,
            "bypass_mode": bypass_mode,
        }
        inventory["devices"][mac] = dev
    else:
        dev["intended_class"] = intended_class
        dev["vlan"] = vlan
        dev["bypass_mode"] = bypass_mode
        if name:
            dev["name"] = name

    issue_token_for(mac, policy, inventory, master_key)
    save_json(POLICY_FILE, policy)
    save_json(INVENTORY_FILE, inventory)
    return dev


def rotate_epoch():
    policy = load_policy()
    inventory = load_inventory()
    master_key = load_or_create_master_key()
    policy["epoch"] = int(policy["epoch"]) + 1
    for mac in list(inventory["devices"]):
        issue_token_for(mac, policy, inventory, master_key)
    save_json(POLICY_FILE, policy)
    save_json(INVENTORY_FILE, inventory)
    return policy["epoch"]


def sync_switch(port_of_mac: Dict[str, int],
                thrift_port: int = THRIFT_PORT) -> str:
    policy = load_policy()
    inventory = load_inventory()

    cmds: List[str] = []
    cmds.extend(build_identity_commands(policy, inventory))
    cmds.extend(build_mac_forwarding_commands(policy, inventory, port_of_mac))
    cmds.extend(build_mac_bypass_commands(inventory))

    # Bootstrap behaviour classifier from synthetic data if nothing exists yet
    tree = _load_json(TREE_FILE, {"leaves": []})
    if not tree.get("leaves"):
        tree = train_tree(synth_training_data(), max_depth=3)
        save_json(TREE_FILE, tree)
    cmds.extend(build_behavior_commands(tree))

    # Make sure quarantine register starts clean
    for i in range(MAX_IDENTITIES):
        cmds.append(f"register_write quarantine_state {i} 0")

    out, _ = run_cli(cmds, thrift_port=thrift_port)
    return out


def bootstrap_from_topology(net, thrift_port: int = THRIFT_PORT) -> str:
    """Called from topo.py once Mininet is up. Auto-enrols every host."""
    policy = load_policy()
    inventory = load_inventory()
    master_key = load_or_create_master_key()

    if not net.switches:
        raise RuntimeError("no switch in topology")
    switch = net.switches[0]

    port_of_mac: Dict[str, int] = {}
    for host in net.hosts:
        conns = host.connectionsTo(switch)
        if not conns:
            continue
        _, switch_intf = conns[0]
        port = int(switch_intf.name.split("eth")[-1])
        mac = normalize_mac(host.MAC())
        port_of_mac[mac] = port

        # Heuristic enrolment for the demo topology: h1 and h3 are PCs
        # in the same VLAN so the intra-VLAN forwarding can actually be
        # exercised. h2 is the IoT misbehaver used by Stage C scenarios.
        # Override by editing inventory.json then `python3 control_plane.py sync`.
        name = host.name
        intended = {
            "h1": "pc",
            "h2": "iot",
            "h3": "pc",
        }.get(name, "pc")

        dev = inventory["devices"].get(mac)
        if dev is None:
            dev = {
                "mac": mac,
                "name": name,
                "identity_id": allocate_identity_id(inventory),
                "intended_class": intended,
                "vlan": policy["vlan_profiles"][intended]["vlan"],
            }
            inventory["devices"][mac] = dev
        issue_token_for(mac, policy, inventory, master_key)

    save_json(POLICY_FILE, policy)
    save_json(INVENTORY_FILE, inventory)
    return sync_switch(port_of_mac, thrift_port=thrift_port)


def show():
    policy = load_policy()
    inventory = load_inventory()
    print(json.dumps({"policy": policy, "inventory": inventory},
                     indent=2, sort_keys=True))


def cmd_read_features(args):
    snap = read_feature_registers(thrift_port=args.thrift_port)
    feats = snapshot_to_features(snap)
    print(json.dumps(feats, indent=2, sort_keys=True))


def cmd_train(args):
    snap = read_feature_registers(thrift_port=args.thrift_port)
    feats = snapshot_to_features(snap)
    inventory = load_inventory()

    samples = list(synth_training_data())   # synthetic prior
    id_to_class = {d["identity_id"]: d["intended_class"]
                   for d in inventory["devices"].values()}
    for ident, f in feats.items():
        klass = id_to_class.get(ident)
        if not klass:
            continue
        samples.append((f, CLASS_IDS[klass]))

    tree = train_tree(samples, max_depth=args.max_depth)
    save_json(TREE_FILE, tree)
    cmds = build_behavior_commands(tree)
    run_cli(cmds, thrift_port=args.thrift_port)
    print(f"installed {len(tree['leaves'])} leaves "
          f"(depth {tree['max_depth']}) from {len(samples)} samples")


def cmd_watch(args):
    print(f"[watch] polling every {args.interval}s, "
          f"retraining every {args.retrain_every}s")
    last_train = 0.0
    while True:
        try:
            snap = read_feature_registers(thrift_port=args.thrift_port)
            feats = snapshot_to_features(snap)
            inventory = load_inventory()
            quarantined = react_to_drift(feats, inventory,
                                         thrift_port=args.thrift_port)
            ts = time.strftime("%H:%M:%S")
            for ident, reason in quarantined:
                mac = next((m for m, d in inventory["devices"].items()
                            if d["identity_id"] == ident), "?")
                print(f"[{ts}] QUARANTINE id={ident} mac={mac} :: {reason}")
            if time.time() - last_train >= args.retrain_every:
                cmd_train(argparse.Namespace(
                    thrift_port=args.thrift_port, max_depth=args.max_depth))
                last_train = time.time()
            time.sleep(args.interval)
        except KeyboardInterrupt:
            print("\n[watch] bye")
            return
        except RuntimeError as e:
            print(f"[watch] cli error: {e}")
            time.sleep(args.interval)


# --------------------------------------------------------------------------- #
#  CLI
# --------------------------------------------------------------------------- #

def main(argv=None):
    p = argparse.ArgumentParser(
        description="Plano de controle da segmentação por identidade criptográfica")
    p.add_argument("--thrift-port", type=int, default=THRIFT_PORT)
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("show", help="print policy + inventory")

    p_enroll = sub.add_parser("enroll", help="register a device")
    p_enroll.add_argument("--mac", required=True)
    p_enroll.add_argument("--class", dest="klass", required=True,
                          choices=sorted(CLASS_IDS))
    p_enroll.add_argument("--name")

    sub.add_parser("rotate-epoch",
                   help="bump epoch and mint new tokens for every device")

    p_sync = sub.add_parser("sync",
                            help="push tokens + behaviour tree to BMv2")
    p_sync.add_argument("--port", action="append", default=[],
                        help="mac=port mapping, repeatable: --port 00:00:00:00:00:01=1")

    sub.add_parser("read-features",
                   help="snapshot per-identity counters from BMv2")

    p_train = sub.add_parser("train",
                             help="retrain behaviour tree from registers")
    p_train.add_argument("--max-depth", type=int, default=4)

    p_q = sub.add_parser("quarantine", help="quarantine an identity")
    p_q.add_argument("--identity-id", type=int, required=True)

    p_r = sub.add_parser("release", help="release an identity from quarantine")
    p_r.add_argument("--identity-id", type=int, required=True)

    p_watch = sub.add_parser("watch",
                             help="loop: read features, react, retrain")
    p_watch.add_argument("--interval", type=float, default=2.0)
    p_watch.add_argument("--retrain-every", type=float, default=20.0)
    p_watch.add_argument("--max-depth", type=int, default=4)

    # D2: register-based digest polling
    p_dp = sub.add_parser("digest-poll",
                          help="D2: poll feature-ready digests, retrain RF")
    p_dp.add_argument("--interval", type=float, default=2.0)
    p_dp.add_argument("--max-identity", type=int, default=64)

    args = p.parse_args(argv)

    if args.command == "show":
        show()
        return 0
    if args.command == "enroll":
        dev = enroll(args.mac, args.klass, args.name)
        print(json.dumps(dev, indent=2, sort_keys=True))
        return 0
    if args.command == "rotate-epoch":
        new_epoch = rotate_epoch()
        print(f"epoch -> {new_epoch}")
        return 0
    if args.command == "sync":
        port_map = {}
        for spec in args.port:
            mac, port = spec.split("=")
            port_map[normalize_mac(mac)] = int(port)
        print(sync_switch(port_map, thrift_port=args.thrift_port))
        return 0
    if args.command == "read-features":
        cmd_read_features(args)
        return 0
    if args.command == "train":
        cmd_train(args)
        return 0
    if args.command == "quarantine":
        set_quarantine(args.identity_id, True, thrift_port=args.thrift_port)
        print(f"quarantined identity {args.identity_id}")
        return 0
    if args.command == "release":
        set_quarantine(args.identity_id, False, thrift_port=args.thrift_port)
        print(f"released identity {args.identity_id}")
        return 0
    if args.command == "watch":
        cmd_watch(args)
        return 0
    if args.command == "digest-poll":
        cmd_digest_poll(args)
        return 0
    return 1


# --------------------------------------------------------------------------- #
#  D2: Feature digest handler
# --------------------------------------------------------------------------- #

def handle_feature_digest(thrift_port: int = THRIFT_PORT,
                           max_identity: int = 64) -> List[Tuple[int, str]]:
    """Poll digest_pending registers, retrain RF, reinstall classifier.

    This function replaces the polling loop in cmd_watch for D2-enabled
    deployments.  The data plane sets digest_pending[id] = 1 when an
    identity's temporal window first closes (features_ready 0→1 transition).
    We read the flag, snapshot the counters, retrain, push the new tree and
    thresholds back into the data plane, then clear the flag.

    Design note: P4v16 v1model provides a digest() primitive that pushes
    notifications to the controller via the BMv2 learning Thrift API.  This
    implementation uses a register-based polling approach for compatibility
    with the existing Thrift-only control plane.  A full digest() deployment
    would use bm_learning_get_digest() and avoid the polling overhead.

    Returns list of (identity_id, action) pairs for logging.
    """
    try:
        from ml.rf_trainer import TemporalRFTrainer
    except ImportError:
        raise SystemExit("ml package not found — run from project root")

    inventory = load_inventory()
    id_to_class = {d["identity_id"]: d.get("intended_class", "unknown")
                   for d in inventory["devices"].values()}

    # Read digest_pending flags
    cmds = [f"register_read digest_pending {i}" for i in range(max_identity)]
    out, _ = run_cli(cmds, thrift_port=thrift_port, quiet=True)

    pending_ids = []
    for line in out.splitlines():
        if "digest_pending[" in line and "=" in line:
            try:
                idx_str = line.split("[")[1].split("]")[0]
                val_str = line.split("=")[-1].strip()
                if int(val_str) == 1:
                    pending_ids.append(int(idx_str))
            except (ValueError, IndexError):
                pass

    if not pending_ids:
        return []

    # Snapshot feature counters for pending identities
    snap = read_feature_registers(thrift_port=thrift_port,
                                   max_identity=max_identity)

    # Enrich snapshot with temporal data from registers
    for ident in pending_ids:
        elapsed_cmds = [
            f"register_read first_seen   {ident}",
            f"register_read window_count {ident}",
        ]
        t_out, _ = run_cli(elapsed_cmds, thrift_port=thrift_port, quiet=True)
        if ident not in snap:
            snap[ident] = {"pkts": 0, "bytes": 0, "syn": 0, "fanout": 0}
        for line in t_out.splitlines():
            if "first_seen[" in line and "=" in line:
                try:
                    snap[ident]["first_seen"] = int(
                        line.split("=")[-1].strip())
                except (ValueError, IndexError):
                    pass
            if "window_count[" in line and "=" in line:
                try:
                    snap[ident]["window_count"] = int(
                        line.split("=")[-1].strip())
                except (ValueError, IndexError):
                    pass

    # Convert to trainer format
    trainer_snap = {}
    for ident, c in snap.items():
        if ident not in pending_ids:
            continue
        trainer_snap[ident] = {
            "pkts":        c.get("pkts",   0),
            "bytes_total": c.get("bytes",  0),
            "syn_total":   c.get("syn",    0),
            "fanout":      c.get("fanout", 0),
            "elapsed_us":  c.get("first_seen", 60_000_000),
            "window_count": c.get("window_count", 0),
            "elapsed_since_quarantine_check": 0,
            "window_completions": 1,
        }

    # Bootstrapped trainer
    trainer = TemporalRFTrainer.bootstrap()
    result  = trainer.update(trainer_snap, id_to_class)

    actions: List[Tuple[int, str]] = []
    if result:
        leaves     = result["leaves"]
        thresholds = result["thresholds"]
        cmds  = build_behavior_commands(leaves)
        cmds += [
            f"register_write threshold_fanout 0 {thresholds['threshold_fanout']}",
            f"register_write threshold_syn    0 {thresholds['threshold_syn']}",
        ]
        run_cli(cmds, thrift_port=thrift_port)
        for ident in pending_ids:
            actions.append((ident, f"rf_v{result['version']}_updated"))

    # Clear processed flags
    reset_cmds = [f"register_write digest_pending {i} 0"
                  for i in pending_ids]
    run_cli(reset_cmds, thrift_port=thrift_port)

    return actions


def cmd_digest_poll(args):
    """Continuously poll for D2 feature digests and react."""
    print(f"[digest-poll] polling every {args.interval}s")
    while True:
        try:
            actions = handle_feature_digest(thrift_port=args.thrift_port,
                                             max_identity=args.max_identity)
            ts = time.strftime("%H:%M:%S")
            for ident, action in actions:
                print(f"[{ts}] D2 digest id={ident} action={action}")
        except KeyboardInterrupt:
            print("\n[digest-poll] bye")
            return
        except Exception as e:
            print(f"[digest-poll] error: {e}")
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
