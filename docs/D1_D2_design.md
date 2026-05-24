# D1 / D2 / Resilience — Design Decisions

This document records the architectural decisions, trade-offs, and
implementation constraints for the extensions added to the Identity-Defined
Colorless Ports PoC.  Intended audience: dissertation readers who need to
understand *why* choices were made, not just what was implemented.

---

## D2 — In-network ML with Temporal Features

### Why register-based digest instead of P4 `digest()`?

P4v16 v1model provides a `digest<T>(receiver_id, data)` primitive that
pushes a struct to the controller via the BMv2 learning Thrift RPC
(`bm_learning_get_digest`).  This would be the most correct implementation,
but it requires:

1. A dedicated learning socket listener separate from the existing CLI-based
   control plane.
2. Thrift method bindings (`bm_learning_get_digest`) not exposed by
   `simple_switch_CLI`.

The dissertation control plane (control_plane.py) already uses `simple_switch_CLI`
exclusively.  Migrating to the Thrift learning API would require adding the
`thrift` Python package and wrapping `BmLearningId` calls — a non-trivial
change that would obscure the core identity-networking contribution.

**Decision**: Use a `digest_pending[MAX_IDENTITIES]` register.  The data
plane sets `digest_pending[id] = 1` when `features_ready` transitions 0→1.
The controller polls this register at the same cadence as feature registers.
`control_plane.handle_feature_digest()` resets the flag after processing.

**Honest limitation**: This is pull (polling) rather than push.  The latency
is bounded by the polling interval (default 2 s).  For the dissertation
experiments E5 (digest latency vs. polling) this is the baseline being
compared against.  A production system should use the native digest mechanism.

### Temporal window and the 72-minute overflow note

`ingress_global_timestamp` is `bit<48>` in v1model, representing
microseconds since an arbitrary epoch.  The elapsed-time subtraction
`current_ts - first_seen` uses full 48-bit arithmetic on BMv2 and does not
overflow for ~278 days of continuous operation.

**However**, on ASIC targets (Tofino, Spectrum) that implement hardware
timestamps as 32-bit microsecond counters:
```
2^32 μs / 1 000 000 / 60 ≈ 71.6 minutes
```
A flow that runs longer than ~71 minutes would produce a negative (wrapped)
elapsed value, causing the temporal window check to misfire.

**Mitigation for hardware deployment**: The controller should reset
`first_seen[id]` (write 0) before this boundary, effectively restarting the
observation window.  Alternatively, use a 48-bit timestamp field in a
custom externs register if the target supports it.

BMv2 is unaffected — the note is a portability annotation for hardware
validation of this dissertation's results.

### 13-feature RF vs. 4-feature data plane

The Random Forest is trained on 13 features (4 raw + 5 derived + 4 temporal)
for classification accuracy.  The compiled Decision Tree that is installed
in the `behavior_classifier` P4 table uses only the 4 raw features because
the P4 data plane cannot compute floating-point ratios at line rate.

This is intentional:

- The RF runs at the controller, off the critical path.
- The DT is then *re-trained on raw features only*, using the RF's
  predictions as pseudo-labels.  This distillation preserves most of the
  RF's accuracy while emitting only range rules on `{pkts, bytes_total,
  syn_total, fanout}`.
- Accuracy loss from distillation: expected < 5% on the synthetic benchmark
  (measured in experiment E6: synthetic vs. real vs. mixed datasets).

### Autonomous quarantine without controller round-trip

When the temporal window closes (`elapsed >= 60 s`) and thresholds are
exceeded, the data plane immediately flips `quarantine_state[id] = 1` and
redirects traffic to VLAN 999.  No controller packet is involved.

The controller is notified asynchronously via `digest_pending`.  It can:

- Override the autonomous decision (call `register_write quarantine_state id 0`).
- Update thresholds for future windows.

This satisfies the requirement from the dissertation: sub-millisecond
autonomous reaction without changing the control-plane polling loop.

---

## D1 — Multi-switch Federation via VXLAN

### Why not P4Runtime?

The original PoC uses Thrift exclusively.  Migrating to P4Runtime (gRPC)
would provide a cleaner API but requires:

- `grpcio` Python bindings and protobuf compilation.
- A `simple_switch_grpc` binary instead of `simple_switch`.
- Rewriting all `run_cli` calls as protobuf RPCs.

Scope decision: retain Thrift for PoC continuity.  The federation layer
(ctrl_node.py) adds multi-switch coordination above the existing Thrift
interface.  P4Runtime migration is left as future work.

### VXLAN decap as header swap in the ingress apply block

The P4 parser cannot alias headers — once `hdr.ethernet` is extracted from
the packet bytes, those bytes cannot be re-extracted into a different header
instance.  For VXLAN packets, the outer Ethernet must be kept separate from
the inner Ethernet.

**Design**: outer Ethernet/IPv4/UDP/VXLAN extracted into `hdr.outer_*` and
`hdr.inner_*`; at the top of the ingress `apply` block, a header-swap
(`hdr.ethernet = hdr.inner_ethernet; hdr.inner_ethernet.setInvalid()`, etc.)
moves the inner frame into the standard positions.  All existing Stage A/B/C
logic operates on `hdr.ethernet`, `hdr.identity`, `hdr.ipv4`, `hdr.tcp`
without modification.

**Why this preserves the identity shim**: The inner frame carries the
`0x88B5` identity shim immediately after the inner Ethernet header.  After
the swap, `hdr.identity.isValid()` is true and Stage A proceeds normally.

### VNI mapping convention

VNI = 10 000 + VLAN_ID

Examples:
- VLAN 10 (PC)      → VNI 10010
- VLAN 20 (IoT)     → VNI 10020
- VLAN 30 (printer) → VNI 10030
- VLAN 999 (quarantine) → VNI 10999

The `vtep_encap` table is keyed on `(assigned_vlan, dst_mac)`.  The
controller installs entries for every known remote MAC.  Unknown remote MACs
fall through to `flood_vlan` (the switch floods within the VLAN locally;
in a real deployment a MAC learning protocol would populate the table).

### UDP checksum for VXLAN outer

RFC 7348 §5 allows the UDP checksum to be set to 0 for VXLAN-over-IPv4.
BMv2 does not recompute UDP checksums automatically, so we set
`outer_udp.checksum = 0`.  This is correct per the RFC.

The outer IPv4 checksum is recomputed in `MyComputeChecksum` using
`update_checksum()`.  BMv2 calls this after egress, so the wire packet has
a valid IP checksum.

### Uplink port selection for 3-node ring

The ring is `s1 → s2 → s3 → s1` (clockwise via port 3 of each switch).
The counter-clockwise direction uses port 4.  For any two-hop path (e.g.,
s1 → s3), the clockwise direction (1 hop: s1-port3 → s2-port4, then
s2-port3 → s3-port4) is used.  With 3 nodes all paths are at most 2 hops,
so no routing protocol is needed; a simple static table suffices.

---

## Resilience — Bully Election

### Algorithm selection: Bully over Raft/ZooKeeper

Requirements from the dissertation spec:
- Pure Python implementation
- No external consensus libraries

Bully was chosen because:
1. It is simple enough to implement correctly in ~100 lines of Python.
2. With 3 nodes the election is deterministic and easy to validate
   (kill the highest-ID node, second-highest wins).
3. No persistent log or quorum arithmetic required.

**Known limitation**: Bully has O(n²) message complexity and is vulnerable
to split-brain if the network partitions asymmetrically.  For a 3-node lab,
this does not occur; the dissertation explicitly restricts the scenario.

### Two-phase epoch rotation

Epoch rotation is the only operation that can disrupt authenticated traffic
if not coordinated.  A single-phase rotation (write new epoch to all
switches sequentially) creates a window where some switches accept the new
epoch and others still require the old one.

**Two-phase commit protocol**:

1. **epoch_prepare** (broadcast): All switches install entries for
   `new_epoch` in `identity_classification` without changing `current_epoch`.
   Old entries remain valid.  Token holders can authenticate with either
   epoch.

2. **epoch_commit** (broadcast, after 1 s grace): All switches write
   `prev_epoch ← old_epoch` and `current_epoch ← new_epoch`.  Old entries
   can be cleaned up in a subsequent sweep.

The `prev_epoch` register in the P4 pipeline means tokens from the previous
epoch are still accepted for one additional rotation cycle, covering the
commit propagation delay.

### Heartbeat parameters

| Parameter | Value | Rationale |
|-----------|-------|-----------|
| Heartbeat interval | 2 s | Low enough to detect failures in < 3 × interval |
| Heartbeat timeout | 6 s | = 3 × interval; tolerates 2 dropped UDP packets |
| Election timeout | 3 s | Conservative; BMv2+Python is not sub-second |

These values are configurable in `config_s{1,2,3}.json`.

### State dump for re-entering nodes (E12)

When a previously-failed node restarts with `--request-state-dump`, it:

1. Does NOT start an election immediately.
2. Sends `MSG_STATE_DUMP` to the current Global.
3. Receives a full snapshot: `policy`, `inventory`, `global_id`.
4. Installs the snapshot into the local BMv2 via Thrift.
5. Only then begins normal operation as a Local.

This prevents the re-entering node from overwriting fresh state with stale
data from its last shutdown.

---

## Control-ring authentication

### What is implemented: HMAC-SHA256 with timestamp anti-replay

Every TCP message and UDP heartbeat exchanged on the control ring carries
two additional fields:

| Field | Type | Purpose |
|-------|------|---------|
| `timestamp` | float (Unix seconds) | Anti-replay: receiver rejects if `|now − ts| > 30 s` |
| `sig` | hex string (64 chars) | HMAC-SHA256 of the canonical message (all fields except `sig`, JSON-sorted keys, no whitespace) |

**Key derivation**: the ring subkey is derived from the master HMAC key that
already lives in `secrets.json`:

```python
ring_key = HMAC-SHA256(master_key, b"colorless-ctrl-ring-v1")
```

Deriving a separate subkey keeps the identity-shim HMAC path and the
control-ring HMAC path cryptographically isolated.  A compromised ring
message (e.g. replayed `epoch_commit`) cannot be used to forge an identity
token, and vice-versa.

**Why this is sufficient for a dissertation lab**:
- All three ctrl_node processes run on the same host (loopback) or inside
  the same Docker network, so confidentiality is not a concern.
- The shared master key is already rotatable via `control_plane.py rotate-epoch`.
- No PKI or certificate distribution infrastructure is required.

**Honest limitation**: HMAC with a shared secret provides *integrity* and
*anti-replay* but not *per-peer authentication*.  All three nodes share the
same derived key; a compromised node can forge messages that appear valid
to the other two.  In a production deployment, mTLS would be the correct
mechanism.

---

### What production should use: mTLS

Mutual TLS (mTLS) replaces the HMAC layer with proper per-node certificates.
It provides:

- **Per-peer authentication**: each node has its own private key; a
  compromised node cannot forge messages that appear to come from another
  node because it does not hold that node's private key.
- **Confidentiality**: the TCP payload is encrypted; an observer on the
  management VLAN cannot read policy or inventory data.
- **Replay protection**: TLS session keys are ephemeral (TLS 1.3 mandatory
  forward secrecy); a recorded session cannot be replayed.

#### Generating self-signed certificates (one per node + a shared CA)

```bash
# 1. Create a small lab CA (one-time)
openssl req -x509 -newkey rsa:4096 -days 3650 -nodes \
    -keyout ca.key -out ca.crt \
    -subj "/CN=colorless-ctrl-ca"

# 2. For each node (repeat for s2, s3)
openssl req -newkey rsa:2048 -nodes \
    -keyout s1.key -out s1.csr \
    -subj "/CN=colorless-ctrl-s1"

openssl x509 -req -in s1.csr -CA ca.crt -CAkey ca.key \
    -CAcreateserial -days 365 -out s1.crt
```

Place `ca.crt`, `s{n}.crt`, `s{n}.key` in a directory readable only by
the controller process (e.g. `/etc/colorless-ctrl/pki/`, `chmod 700`).

#### Wrapping the ControlServer with ssl.wrap_socket

The only change to `ctrl_node.py` business logic is in `ControlServer.run`
and in `send_tcp_message`.  The election, epoch rotation, and state-dump
logic is untouched.

**Server side** (`ControlServer.run`):

```python
import ssl

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("s1.crt", "s1.key")
ctx.load_verify_locations("ca.crt")
ctx.verify_mode = ssl.CERT_REQUIRED  # require client cert (mTLS)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3

raw_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
raw_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
raw_srv.bind(self._addr)
raw_srv.listen(16)
srv = ctx.wrap_socket(raw_srv, server_side=True)

# accept loop unchanged — srv.accept() returns TLS-wrapped sockets
```

**Client side** (`send_tcp_message`):

```python
import ssl

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.load_cert_chain("s1.crt", "s1.key")  # present our cert to the peer
ctx.load_verify_locations("ca.crt")       # trust only our lab CA
ctx.minimum_version = ssl.TLSVersion.TLSv1_3

with socket.create_connection((addr, port), timeout=timeout) as raw_sock:
    with ctx.wrap_socket(raw_sock, server_hostname=peer_cn) as sock:
        # framing and JSON dispatch unchanged
        data = json.dumps(msg).encode("utf-8")
        sock.sendall(len(data).to_bytes(4, "big") + data)
        ...
```

With mTLS in place, the `sign_message` / `verify_message` HMAC layer can
be removed because TLS itself guarantees integrity and peer identity.
The `timestamp` anti-replay field would also become redundant since TLS
session keys are per-connection and ephemeral.

#### Why mTLS was not implemented in the dissertation

1. Certificate generation and distribution adds ~50 lines of infrastructure
   that are orthogonal to the identity-networking contribution.
2. `ssl.SSLContext` requires file-system paths to PEM files, which
   complicates the single-host Mininet/Docker lab setup.
3. The threat model for this lab (3 nodes on the same host, loopback
   communication) does not require confidentiality.

The HMAC layer provides the minimum integrity guarantee needed to satisfy
the dissertation requirement "P12: add authenticated control messages".
A production deployment would replace it with mTLS as described above.

---

## File inventory

| File | Purpose |
|------|---------|
| `p4src/colorless.p4` | Extended P4 pipeline (D1 VXLAN + D2 temporal ML) |
| `ml/__init__.py` | ML package marker |
| `ml/rf_trainer.py` | TemporalRFTrainer: 13-feature RF → 4-feature DT |
| `ml/models/` | Versioned model snapshots (JSON) |
| `ctrl_node.py` | Autonomous controller with Bully election |
| `topology_d1.py` | 3-switch Mininet ring topology |
| `experiments_d1.py` | E8–E12 experiment runner |
| `config_s{1,2,3}.json` | Per-switch runtime configuration |
| `colorless-controller.service` | systemd unit for auto-restart |
| `control_plane.py` | Extended with `handle_feature_digest`, `digest-poll` |

Unchanged originals: `colorless.p4` (root), `topo.py`, `experiments.py`.
