#!/usr/bin/env python3
"""ctrl_node.py — D1: Autonomous controller node with Bully election.

One process per switch.  Roles:

  Global (elected leader):
    - Owns the policy (enroll, revoke, epoch rotation).
    - Runs TemporalRFTrainer; retreins on D2 digest signals.
    - Propagates state changes to all Locals via the TCP control ring.
    - Rotates epoch in two phases: epoch_prepare → epoch_commit.
    - Sends UDP heartbeat to all Locals every heartbeat_interval_s.

  Local (follower):
    - Receives state from the Global and installs it in the local BMv2
      via Thrift (simple_switch_CLI).
    - Monitors Global heartbeat; starts Bully election on timeout.
    - Responds to state_dump requests from newly-joining nodes.

Bully election algorithm (pure Python, no external consensus library):
  1. Node starts and broadcasts ELECTION to all peers with higher node_id.
  2. If no ALIVE reply arrives within election_timeout_s, the node
     declares itself Global (VICTORY) and notifies everyone.
  3. A node with higher node_id that receives ELECTION responds ALIVE and
     starts its own election (it may win over even-higher nodes).
  4. With 3 nodes s1(id=1) < s2(id=2) < s3(id=3):
     - Normal: s3 wins as Global; s1, s2 are Locals.
     - Kill s3: s2 wins; s1 is Local.
     - Kill s2 from that state: s1 wins alone.
     - Restart s3: s3 detects it is lower than current Global (s2).
       It receives VICTORY from s2 and becomes a Local.

The comparative laboratory and its limitations are documented in the
repository README. This optional D1 control-ring component is retained as a
research reference and is not used by the one-switch A/B/C/D2 experiments.

Usage:
    python3 ctrl_node.py config_s1.json
    python3 ctrl_node.py config_s2.json
    python3 ctrl_node.py config_s3.json
"""

from __future__ import annotations

import argparse
import hashlib
import hmac as _hmac
import json
import logging
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

PROJECT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_DIR))

import control_plane as cp
from ml.rf_trainer import TemporalRFTrainer

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

# ---------------------------------------------------------------------------
# Control-ring HMAC authentication
# ---------------------------------------------------------------------------

HMAC_WINDOW_S = 30  # seconds; reject messages older than this (anti-replay)


def _derive_ring_key(master_key: bytes) -> bytes:
    """Derive a subkey dedicated to the control ring from the master HMAC key.

    Using a separate subkey means a compromised ring message cannot be
    replayed against the identity-shim path (which uses the same master key
    but a different HMAC context).
    """
    return _hmac.new(master_key, b"colorless-ctrl-ring-v1", hashlib.sha256).digest()


def sign_message(msg: dict, key: bytes) -> dict:
    """Return a copy of *msg* with 'timestamp' and 'sig' fields added.

    Canonical form for signing: JSON with sorted keys, no whitespace,
    all fields except 'sig' included (timestamp is part of the signed data).
    """
    signed = dict(msg)
    signed["timestamp"] = time.time()
    canonical = json.dumps(
        {k: signed[k] for k in sorted(signed)},
        separators=(",", ":"),
    ).encode("utf-8")
    signed["sig"] = _hmac.new(key, canonical, hashlib.sha256).hexdigest()
    return signed


def verify_message(msg: dict, key: bytes) -> bool:
    """Return True iff the message has a valid HMAC and a fresh timestamp.

    Rejects:
    - Messages missing 'timestamp' or 'sig'.
    - Messages whose timestamp is more than HMAC_WINDOW_S seconds old or
      more than 5 s in the future (tolerates minor clock skew).
    - Messages whose HMAC does not match (constant-time compare).
    """
    ts  = msg.get("timestamp")
    sig = msg.get("sig")
    if ts is None or sig is None:
        return False
    age = time.time() - float(ts)
    if age > HMAC_WINDOW_S or age < -5.0:
        return False
    canonical = json.dumps(
        {k: msg[k] for k in sorted(msg) if k != "sig"},
        separators=(",", ":"),
    ).encode("utf-8")
    expected = _hmac.new(key, canonical, hashlib.sha256).hexdigest()
    return _hmac.compare_digest(expected, sig)


# ---------------------------------------------------------------------------
# Message type constants for TCP control ring
# ---------------------------------------------------------------------------

MSG_ELECTION     = "ELECTION"    # Bully: start election
MSG_ALIVE        = "ALIVE"       # Bully: I'm here, stop your election
MSG_VICTORY      = "VICTORY"     # Bully: I am the new Global
MSG_HEARTBEAT    = "HEARTBEAT"   # UDP heartbeat from Global
MSG_ENROLL       = "enroll"      # propagate new identity
MSG_EPOCH_PREP   = "epoch_prepare"  # two-phase epoch: install pending
MSG_EPOCH_COMMIT = "epoch_commit"   # two-phase epoch: activate pending
MSG_QUARANTINE   = "quarantine"  # propagate quarantine decision
MSG_RF_UPDATE    = "rf_update"   # propagate new behavior_classifier entries
MSG_STATE_DUMP   = "state_dump"  # new node requests full state

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def run_cli(commands: List[str], thrift_port: int) -> Tuple[str, str]:
    payload = "\n".join(commands) + "\n"
    proc = subprocess.Popen(
        ["simple_switch_CLI", "--thrift-port", str(thrift_port)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = proc.communicate(payload.encode("utf-8"))
    return out.decode("utf-8", errors="replace"), err.decode("utf-8", errors="replace")


def send_tcp_message(addr: str, port: int, msg: dict,
                     timeout: float = 3.0,
                     key: Optional[bytes] = None) -> Optional[dict]:
    """Send a signed JSON message over TCP and wait for a reply.

    If *key* is provided the message is signed with sign_message() before
    sending.  The caller is responsible for always passing the ring key so
    that the remote ControlServer can verify the message.
    """
    if key is not None:
        msg = sign_message(msg, key)
    try:
        with socket.create_connection((addr, port), timeout=timeout) as sock:
            data = json.dumps(msg).encode("utf-8")
            # length-prefixed framing: 4-byte big-endian length + payload
            sock.sendall(len(data).to_bytes(4, "big") + data)
            # read reply
            raw_len = _recv_exact(sock, 4)
            if not raw_len:
                return None
            reply_len = int.from_bytes(raw_len, "big")
            raw_reply = _recv_exact(sock, reply_len)
            if raw_reply:
                return json.loads(raw_reply.decode("utf-8"))
    except Exception:
        return None
    return None


def _recv_exact(sock: socket.socket, n: int) -> Optional[bytes]:
    buf = b""
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except OSError:
            return None
        if not chunk:
            return None
        buf += chunk
    return buf


# ---------------------------------------------------------------------------
# ControlServer: accepts inbound TCP connections from peers
# ---------------------------------------------------------------------------

class ControlServer(threading.Thread):
    """Listens on the control TCP port; dispatches messages to CtrlNode."""

    def __init__(self, node: "CtrlNode") -> None:
        super().__init__(daemon=True, name="ctrl-server")
        self._node = node
        cfg = node.cfg
        self._addr = (cfg["listen_addr"], cfg["control_port"])

    def run(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(self._addr)
        srv.listen(16)
        self._node.log.info("control server listening on %s:%d", *self._addr)
        while True:
            try:
                conn, peer = srv.accept()
                threading.Thread(
                    target=self._handle, args=(conn, peer), daemon=True).start()
            except Exception as e:
                self._node.log.warning("accept error: %s", e)

    def _handle(self, conn: socket.socket, peer: tuple) -> None:
        try:
            raw_len = _recv_exact(conn, 4)
            if not raw_len:
                return
            n = int.from_bytes(raw_len, "big")
            raw = _recv_exact(conn, n)
            if not raw:
                return
            msg = json.loads(raw.decode("utf-8"))

            # Verify HMAC signature and timestamp window before dispatching.
            # Silently drop invalid messages to avoid information leakage;
            # the connection is closed but not crashed so the peer can retry.
            if not verify_message(msg, self._node._ring_key):
                self._node.log.warning(
                    "dropped message from %s: invalid HMAC or stale timestamp "
                    "(type=%s ts=%s)", peer, msg.get("type"), msg.get("timestamp"))
                return

            reply = self._node.handle_message(msg)
            rep_data = json.dumps(reply or {"ok": True}).encode("utf-8")
            conn.sendall(len(rep_data).to_bytes(4, "big") + rep_data)
        except Exception as e:
            self._node.log.debug("handle error from %s: %s", peer, e)
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# HeartbeatSender: Global → all Locals via UDP
# ---------------------------------------------------------------------------

class HeartbeatSender(threading.Thread):
    def __init__(self, node: "CtrlNode") -> None:
        super().__init__(daemon=True, name="hb-sender")
        self._node = node

    def run(self) -> None:
        sock     = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        interval = self._node.cfg["heartbeat_interval_s"]
        key      = self._node._ring_key
        while True:
            if self._node.is_global:
                # Sign a fresh payload each iteration so the timestamp is current.
                hb_msg  = sign_message(
                    {"type": MSG_HEARTBEAT, "from": self._node.node_id}, key)
                payload = json.dumps(hb_msg).encode("utf-8")
                for peer in self._node.cfg["peers"]:
                    try:
                        sock.sendto(payload,
                                    (peer["heartbeat_addr"],
                                     peer["heartbeat_port"]))
                    except Exception:
                        pass
            time.sleep(interval)


# ---------------------------------------------------------------------------
# HeartbeatReceiver: Local monitors Global's heartbeat
# ---------------------------------------------------------------------------

class HeartbeatReceiver(threading.Thread):
    def __init__(self, node: "CtrlNode") -> None:
        super().__init__(daemon=True, name="hb-receiver")
        self._node    = node
        self._last_hb = time.time()
        self._lock    = threading.Lock()

    def refresh(self) -> None:
        with self._lock:
            self._last_hb = time.time()

    def run(self) -> None:
        cfg  = self._node.cfg
        key  = self._node._ring_key
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((cfg["listen_addr"], cfg["heartbeat_port"]))
        sock.settimeout(1.0)
        timeout = cfg["heartbeat_timeout_s"]
        while True:
            try:
                data, addr = sock.recvfrom(512)
                msg = json.loads(data.decode("utf-8"))
                if msg.get("type") == MSG_HEARTBEAT:
                    if verify_message(msg, key):
                        self.refresh()
                    else:
                        self._node.log.warning(
                            "dropped heartbeat from %s: invalid HMAC or "
                            "stale timestamp", addr)
            except socket.timeout:
                pass
            except Exception:
                pass

            # Only trigger election when we are a Local
            if not self._node.is_global and not self._node.election_in_progress:
                with self._lock:
                    elapsed = time.time() - self._last_hb
                if elapsed > timeout:
                    self._node.log.warning(
                        "heartbeat timeout (%.1fs) — starting election", elapsed)
                    self._node.start_election()
                    self.refresh()  # prevent re-triggering until next timeout


# ---------------------------------------------------------------------------
# CtrlNode: main controller node (combines Global and Local logic)
# ---------------------------------------------------------------------------

class CtrlNode:
    """Single-process controller for one BMv2 switch.

    The node is either Global or Local at any time.  Role transitions
    happen through Bully elections triggered by heartbeat timeouts or
    startup events.
    """

    def __init__(self, cfg: dict) -> None:
        self.cfg      = cfg
        self.node_id  = cfg["node_id"]
        self.log      = logging.getLogger(f"ctrl[{cfg['node_name']}]")

        self.is_global           = False
        self.global_id: Optional[int] = None
        self.election_in_progress = False
        self._election_lock      = threading.Lock()
        self._alive_received     = threading.Event()

        # State shared across Global/Local — loaded from disk or defaults
        self.policy    = cp.load_policy()
        self.inventory = cp.load_inventory()
        self.master_key = cp.load_or_create_master_key()

        # Subkey for control-ring HMAC (derived from master key, separate
        # from the identity-shim HMAC so the two paths are cryptographically
        # isolated)
        self._ring_key = _derive_ring_key(self.master_key)

        # D2: Temporal RF trainer (bootstrapped from synthetic data)
        self.trainer = TemporalRFTrainer.bootstrap()

        # Pending epoch for two-phase rotation
        self._pending_epoch: Optional[int] = None

        self.hb_sender   = HeartbeatSender(self)
        self.hb_receiver = HeartbeatReceiver(self)
        self.ctrl_server = ControlServer(self)

    # -----------------------------------------------------------------------
    # Lifecycle
    # -----------------------------------------------------------------------

    def start(self) -> None:
        self.ctrl_server.start()
        self.hb_sender.start()
        self.hb_receiver.start()

        self.log.info("node %d starting — initiating election", self.node_id)
        self.start_election()

        # Main loop: Global runs periodic maintenance; Local stays idle
        while True:
            if self.is_global:
                self._global_tick()
            time.sleep(2)

    def _global_tick(self) -> None:
        """Periodic Global tasks: D2 digest check, epoch rotation timer."""
        if not self.cfg.get("enable_d2", True):
            return
        try:
            self._handle_digests()
        except Exception as e:
            self.log.debug("digest tick error: %s", e)

    # -----------------------------------------------------------------------
    # Bully election
    # -----------------------------------------------------------------------

    def start_election(self) -> None:
        """Initiate a Bully election."""
        with self._election_lock:
            if self.election_in_progress:
                return
            self.election_in_progress = True

        self._alive_received.clear()
        self.is_global = False

        # Send ELECTION to all peers with higher node_id
        higher_peers = [p for p in self.cfg["peers"]
                        if p["node_id"] > self.node_id]

        if not higher_peers:
            # No higher peers: win immediately
            self._declare_victory()
            return

        for peer in higher_peers:
            send_tcp_message(
                peer["control_addr"], peer["control_port"],
                {"type": MSG_ELECTION, "from": self.node_id},
                key=self._ring_key)

        # Wait for ALIVE from any higher peer
        timeout = self.cfg["election_timeout_s"]
        got_alive = self._alive_received.wait(timeout=timeout)

        if not got_alive:
            # No response from higher peers — declare victory
            self._declare_victory()
        else:
            # A higher peer is alive; wait for its VICTORY
            self.log.info("higher peer alive — waiting for VICTORY")
            with self._election_lock:
                self.election_in_progress = False

    def _declare_victory(self) -> None:
        self.is_global  = True
        self.global_id  = self.node_id
        self.log.info("*** node %d elected as GLOBAL ***", self.node_id)

        with self._election_lock:
            self.election_in_progress = False

        # Notify all peers
        for peer in self.cfg["peers"]:
            send_tcp_message(
                peer["control_addr"], peer["control_port"],
                {"type": MSG_VICTORY, "from": self.node_id},
                key=self._ring_key)

        # Re-sync local BMv2 state
        self._sync_local()

    def handle_message(self, msg: dict) -> Optional[dict]:
        """Dispatch an incoming TCP control message."""
        mtype = msg.get("type")

        if mtype == MSG_ELECTION:
            # Respond ALIVE if our node_id is higher
            sender_id = msg.get("from", 0)
            if self.node_id > sender_id:
                # Signal that a higher node is alive
                self.log.debug("received ELECTION from %d, sending ALIVE", sender_id)
                # Start our own election to propagate upward
                threading.Thread(target=self.start_election, daemon=True).start()
                return {"type": MSG_ALIVE, "from": self.node_id}

        elif mtype == MSG_ALIVE:
            self._alive_received.set()

        elif mtype == MSG_VICTORY:
            winner_id = msg.get("from", 0)
            self.global_id = winner_id
            if winner_id != self.node_id:
                self.is_global = False
                self.log.info("node %d is the new Global — I am Local", winner_id)
            with self._election_lock:
                self.election_in_progress = False
            self._alive_received.set()  # unblock any waiting election

        elif mtype == MSG_ENROLL:
            if not self.is_global:
                self._apply_enroll(msg["device"])

        elif mtype == MSG_EPOCH_PREP:
            self._apply_epoch_prepare(msg["pending_epoch"],
                                       msg.get("entries", []))

        elif mtype == MSG_EPOCH_COMMIT:
            self._apply_epoch_commit(msg["new_epoch"])

        elif mtype == MSG_QUARANTINE:
            self._apply_quarantine(msg["identity_id"], msg["on"])

        elif mtype == MSG_RF_UPDATE:
            self._apply_rf_update(msg["leaves"])

        elif mtype == MSG_STATE_DUMP:
            # Newly joining node requests full state snapshot
            return self._build_state_dump()

        return {"ok": True}

    # -----------------------------------------------------------------------
    # Policy operations (Global only)
    # -----------------------------------------------------------------------

    def enroll_device(self, mac: str, intended_class: str,
                       name: Optional[str] = None) -> dict:
        """Enroll a device and propagate to all peers."""
        dev = cp.enroll(mac, intended_class, name)
        # Sync local switch
        self._sync_local()
        # Propagate to Locals
        if self.cfg.get("enable_d1", True):
            self._broadcast({"type": MSG_ENROLL, "device": dev})
        return dev

    def rotate_epoch(self) -> None:
        """Two-phase epoch rotation: prepare → commit."""
        if not self.is_global:
            self.log.warning("rotate_epoch called on non-Global node")
            return

        old_epoch = int(self.policy["epoch"])
        new_epoch = old_epoch + 1

        # Phase 1: install new epoch entries on all switches (including self)
        self.log.info("epoch_prepare: %d → %d", old_epoch, new_epoch)
        self.policy = cp.load_policy()
        self.inventory = cp.load_inventory()
        self.policy["epoch"] = new_epoch
        for mac in list(self.inventory["devices"]):
            cp.issue_token_for(mac, self.policy, self.inventory, self.master_key)
        cp.save_json(cp.POLICY_FILE, self.policy)
        cp.save_json(cp.INVENTORY_FILE, self.inventory)

        entries = cp.build_identity_commands(self.policy, self.inventory)
        self._apply_epoch_prepare(new_epoch, entries)  # local
        if self.cfg.get("enable_d1", True):
            self._broadcast({"type": MSG_EPOCH_PREP,
                             "pending_epoch": new_epoch,
                             "entries": entries})

        # Brief grace window so all switches install the new entries
        time.sleep(1.0)

        # Phase 2: activate new epoch on all switches simultaneously
        self.log.info("epoch_commit: activating epoch %d", new_epoch)
        self._apply_epoch_commit(new_epoch)  # local
        if self.cfg.get("enable_d1", True):
            self._broadcast({"type": MSG_EPOCH_COMMIT, "new_epoch": new_epoch})

    def quarantine_federated(self, identity_id: int, on: bool) -> None:
        """Quarantine/release an identity on all switches in the federation."""
        cp.set_quarantine(identity_id, on,
                          thrift_port=self.cfg["thrift_port"])
        if self.cfg.get("enable_d1", True):
            self._broadcast({"type": MSG_QUARANTINE,
                             "identity_id": identity_id, "on": on})

    # -----------------------------------------------------------------------
    # Local apply operations (called on Local nodes from received messages)
    # -----------------------------------------------------------------------

    def _apply_enroll(self, device: dict) -> None:
        mac = device["mac"]
        self.inventory["devices"][mac] = device
        cp.save_json(cp.INVENTORY_FILE, self.inventory)
        # Install token in local switch
        cmds = cp.build_identity_commands(self.policy, self.inventory)
        run_cli(cmds, self.cfg["thrift_port"])
        self.log.info("applied enroll for %s (id=%d)",
                      mac, device.get("identity_id", -1))

    def _apply_epoch_prepare(self, pending_epoch: int,
                               entries: List[str]) -> None:
        """Phase 1: install new epoch entries without activating yet."""
        self._pending_epoch = pending_epoch
        # Add entries for the pending epoch alongside current entries
        run_cli(entries, self.cfg["thrift_port"])
        self.log.info("epoch_prepare: installed entries for epoch %d", pending_epoch)

    def _apply_epoch_commit(self, new_epoch: int) -> None:
        """Phase 2: advance current_epoch and prev_epoch registers."""
        tp = self.cfg["thrift_port"]
        # Read current epoch to store as prev
        out, _ = run_cli(["register_read current_epoch 0"], tp)
        old_ep = 0
        for line in out.splitlines():
            if "current_epoch[0]" in line and "=" in line:
                try:
                    old_ep = int(line.split("=")[-1].strip())
                except ValueError:
                    pass
        run_cli([
            f"register_write prev_epoch 0 {old_ep}",
            f"register_write current_epoch 0 {new_epoch}",
        ], tp)
        self._pending_epoch = None
        self.log.info("epoch_commit: epoch now %d (prev=%d)", new_epoch, old_ep)

    def _apply_quarantine(self, identity_id: int, on: bool) -> None:
        cp.set_quarantine(identity_id, on, thrift_port=self.cfg["thrift_port"])
        self.log.info("quarantine identity %d = %s", identity_id, on)

    def _apply_rf_update(self, leaves: List[dict]) -> None:
        tree = {"leaves": leaves}
        cmds = cp.build_behavior_commands(tree)
        run_cli(cmds, self.cfg["thrift_port"])
        self.log.info("rf_update: installed %d classifier leaves", len(leaves))

    # -----------------------------------------------------------------------
    # D2: Feature digest handling (Global only)
    # -----------------------------------------------------------------------

    def _handle_digests(self) -> None:
        """Poll digest_pending registers and retrain if ready."""
        tp = self.cfg["thrift_port"]
        max_id = min(64, cp.MAX_IDENTITIES)

        # Read digest_pending flags
        cmds = [f"register_read digest_pending {i}" for i in range(max_id)]
        out, _ = run_cli(cmds, tp)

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
            return

        self.log.info("D2 digest: %d identities ready for ML update", len(pending_ids))

        # Read feature counters for pending identities
        snap = cp.read_feature_registers(thrift_port=tp, max_identity=max_id)
        id_to_class = {d["identity_id"]: d.get("intended_class", "unknown")
                       for d in self.inventory["devices"].values()}

        result = self.trainer.update(snap, id_to_class)
        if result:
            leaves = result["leaves"]["leaves"]
            thresholds = result["thresholds"]
            self.log.info("D2: retrained RF v%d (%d samples) — "
                          "thr_fanout=%d thr_syn=%d",
                          result["version"], result["n_samples"],
                          thresholds["threshold_fanout"],
                          thresholds["threshold_syn"])

            # Install new classifier
            cmds = cp.build_behavior_commands(result["leaves"])
            # Update threshold registers
            cmds += [
                f"register_write threshold_fanout 0 {thresholds['threshold_fanout']}",
                f"register_write threshold_syn    0 {thresholds['threshold_syn']}",
            ]
            run_cli(cmds, tp)

            # Propagate to Locals
            if self.cfg.get("enable_d1", True):
                self._broadcast({"type": MSG_RF_UPDATE, "leaves": leaves})
                for peer in self.cfg["peers"]:
                    send_tcp_message(
                        peer["control_addr"], peer["control_port"],
                        {"type": MSG_RF_UPDATE,
                         "thr_fanout": thresholds["threshold_fanout"],
                         "thr_syn": thresholds["threshold_syn"]},
                        key=self._ring_key)

        # Reset pending flags for processed IDs
        reset_cmds = [f"register_write digest_pending {i} 0"
                      for i in pending_ids]
        run_cli(reset_cmds, tp)

    # -----------------------------------------------------------------------
    # State synchronisation
    # -----------------------------------------------------------------------

    def _build_state_dump(self) -> dict:
        """Return a full state snapshot for a bootstrapping node."""
        return {
            "type": "state_dump_reply",
            "policy": self.policy,
            "inventory": self.inventory,
            "global_id": self.node_id,
        }

    def request_state_dump(self) -> None:
        """Newly-joined node: fetch full state from the current Global."""
        for peer in sorted(self.cfg["peers"],
                           key=lambda p: p["node_id"], reverse=True):
            reply = send_tcp_message(
                peer["control_addr"], peer["control_port"],
                {"type": MSG_STATE_DUMP},
                key=self._ring_key)
            if reply and reply.get("type") == "state_dump_reply":
                self.policy    = reply["policy"]
                self.inventory = reply["inventory"]
                self.global_id = reply.get("global_id")
                cp.save_json(cp.POLICY_FILE,    self.policy)
                cp.save_json(cp.INVENTORY_FILE, self.inventory)
                self._sync_local()
                self.log.info("state_dump from node %d applied",
                              reply.get("global_id", "?"))
                return
        self.log.warning("could not fetch state_dump from any peer")

    def _sync_local(self) -> None:
        """Push full policy+inventory to the local BMv2 switch."""
        tp = self.cfg["thrift_port"]
        # Build port map from inventory (port is not tracked in all entries;
        # we install what we have and let mac_forwarding flood for unknowns)
        port_map: Dict[str, int] = {
            mac: d.get("port", 0)
            for mac, d in self.inventory["devices"].items()
            if d.get("port")
        }
        try:
            cp.sync_switch(port_map, thrift_port=tp)
            # D2: initialize threshold registers with defaults if not already set
            run_cli([
                "register_write threshold_fanout 0 50",
                "register_write threshold_syn    0 100",
            ], tp)
            self.log.info("local BMv2 synced (thrift port %d)", tp)
        except Exception as e:
            self.log.error("sync_local failed: %s", e)

    def _broadcast(self, msg: dict) -> None:
        """Send a signed message to all peers (fire-and-forget)."""
        for peer in self.cfg["peers"]:
            threading.Thread(
                target=send_tcp_message,
                args=(peer["control_addr"], peer["control_port"], msg),
                kwargs={"key": self._ring_key},
                daemon=True,
            ).start()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser(description="Nó controlador da segmentação por identidade")
    ap.add_argument("config", help="path to config_s{1,2,3}.json")
    ap.add_argument("--request-state-dump", action="store_true",
                    help="fetch full state from Global before starting")
    args = ap.parse_args()

    with open(args.config) as f:
        cfg = json.load(f)

    node = CtrlNode(cfg)
    node.log.info("starting node_id=%d name=%s thrift=%d",
                  cfg["node_id"], cfg["node_name"], cfg["thrift_port"])

    if args.request_state_dump:
        # Re-entering node (E12): fetch state first, then join as Local
        time.sleep(1.0)  # let peers stabilise
        node.request_state_dump()

    try:
        node.start()
    except KeyboardInterrupt:
        node.log.info("shutting down")


if __name__ == "__main__":
    main()
