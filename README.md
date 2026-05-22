# Identity-Defined Colorless Ports — P4_16 / BMv2 Research Lab

This repository started as a teaching PoC of "colorless ports" — dynamic VLAN
assignment on an access switch — but has been reworked into a research-oriented
laboratory exploring three ideas that go beyond the commercial colorless feature
found in Juniper / Aruba / Cisco / Fortinet products:

- **Stage A — Cryptographic identity (instead of MAC).** The classification key
  is no longer the ingress port nor the source MAC, but an HMAC-bound 64-bit
  token transported in an L2 shim header (EtherType `0x88B5`). The control plane
  computes `HMAC-SHA256(master_key, mac || epoch)` offline and installs the
  resulting token in the data plane. Stale epochs are rejected.

- **Stage B — Behavioural classification in the data plane.** The pipeline
  maintains per-identity registers — packets, bytes, TCP SYNs, destination
  fan-out (Bloom filter) — and runs a small decision tree compiled from
  scikit-learn into a `range`-keyed ternary table. The output is a device class
  (`pc | iot | printer | suspect`).

- **Stage C — Autonomous quarantine.** A `quarantine_state` register, indexed by
  `identity_id`, can force any identity into VLAN 999 with no controller
  round-trip per packet. The controller flips the bit when a watched identity
  drifts from its declared profile.

The goal of this lab is **research**, not production. The HMAC happens in the
controller; the data plane only does exact-match verification, because that is
what P4 / Tofino-class hardware can actually do at line rate today.

---

## Repository layout

| File | Role |
|---|---|
| `colorless.p4` | P4_16 pipeline implementing Stages A + B + C |
| `control_plane.py` | Identity controller: HMAC, tokens, tree training, quarantine |
| `identity_client.py` | Mininet-host scapy helper that wraps frames in `identity_t` |
| `topo.py` | Mininet topology that boots the lab and bootstraps the controller |
| `experiments.py` | E1–E4 measurement scripts that emit JSON to `results/` |
| `bootstrap_container.sh` | Installs scapy + scikit-learn + numpy inside the BMv2 container |
| `docker-compose.yml` | BMv2 container, privileged, bind-mounted on this folder |
| `policy.json` | Generated. Editable. VLAN profiles, current epoch |
| `inventory.json` | Generated. Enrolled devices, tokens, identity_ids |
| `secrets.json` | Generated, **chmod 600**. HMAC master key |
| `behavior_tree.json` | Generated. Last compiled decision tree |
| `results/<timestamp>/*.jsonl` | One file per experiment, machine-readable |

> The old `rules.txt` was removed. The control plane is the only authority on
> table contents now. The old `Colorless_Ports_PoC_Relatorio_Tecnico.pdf` and
> `generate_pdf.py` describe the previous port-based pipeline and are kept only
> for reference.

---

## Quick start

```bash
# host
docker compose up -d
docker exec -it p4-colorless-poc bash

# inside the container
cd /root/colorless_poc
./bootstrap_container.sh                  # installs scapy + sklearn (first run)
p4c --target bmv2 --arch v1model colorless.p4
python3 topo.py
```

`topo.py`:
1. starts BMv2 with the compiled pipeline,
2. brings up three Mininet hosts (`h1`, `h2`, `h3`),
3. calls `control_plane.bootstrap_from_topology(net)` which auto-enrols the
   hosts (h1=pc, h2=iot, h3=printer), mints HMAC tokens, installs them in
   `identity_classification`, and pushes the bootstrap decision tree into
   `behavior_classifier`,
4. configures multicast groups for VLAN flooding,
5. drops you into the Mininet CLI.

---

## Demo scenarios

Before running any scenario, clean state from previous runs:

```bash
pkill -9 simple_switch 2>/dev/null; mn -c >/dev/null 2>&1
rm -f policy.json inventory.json secrets.json behavior_tree.json
python3 topo.py
```

Then inside the Mininet CLI (`mininet> `):

### Scenario 1 — Legitimate identity-tagged traffic

```bash
# inside Mininet CLI
h3 python3 identity_client.py serve &
h1 python3 identity_client.py ping --dst 10.0.0.3 -n 3
```

`h3` should see the identity shim and the inner IP. Pings succeed because both
`h1` and `h3` are enrolled and on VLAN 10.

### Scenario 2 — Token tampering (Stage A defence)

```bash
h1 python3 identity_client.py send --dst 10.0.0.3 --tamper-token
```

The token no longer matches `identity_classification`, so the packet is forced
into the quarantine VLAN (999) and dropped at `mac_forwarding` (no rule for
VLAN 999 + dstMAC, default action `flood`, but that VLAN has no peers).

### Scenario 3 — Stale epoch replay

```bash
# on host (outside Mininet), rotate the epoch:
docker exec -it p4-colorless-poc python3 /root/colorless_poc/control_plane.py rotate-epoch
docker exec -it p4-colorless-poc python3 /root/colorless_poc/control_plane.py sync

# inside Mininet, replay an old-epoch packet:
h1 python3 identity_client.py send --dst 10.0.0.3 --tamper-epoch -1
```

`current_epoch` register now exceeds the replayed `epoch`. The packet is
quarantined.

### Scenario 4 — Stage C autonomous reaction

```bash
# Terminal 1 (host): start the autonomous watcher
docker exec -it p4-colorless-poc python3 /root/colorless_poc/control_plane.py watch

# Terminal 2 (inside Mininet): h2 is enrolled as an IoT device but starts
# behaving like a port scanner
mininet> h2 python3 identity_client.py flood --syn -n 600 -i 0
```

Within seconds the watcher should print something like:

```
[12:04:11] QUARANTINE id=2 mac=00:00:00:00:00:02 :: iot fanout 73 > 5
```

Subsequent packets from `h2` go to VLAN 999. To release:

```bash
python3 control_plane.py release --identity-id 2
```

### Scenario 5 — Continuous behavioural learning

While the lab is running, you can retrain the tree from the current register
state:

```bash
python3 control_plane.py train --max-depth 4
```

The tree is pushed live into `behavior_classifier`. The leaves are saved in
`behavior_tree.json` so you can inspect what was learned.

---

## Experiments (for the academic paper)

Each experiment expects a clean lab state. Start fresh before a run:

```bash
pkill -9 simple_switch 2>/dev/null; mn -c >/dev/null 2>&1
rm -f policy.json inventory.json secrets.json behavior_tree.json
python3 topo.py
```

Then in a second terminal (or from the Mininet CLI):

```bash
docker exec -it p4-colorless-poc bash
cd /root/colorless_poc
```

`experiments.py` writes machine-readable results to `results/<run>/*.jsonl`.

| Experiment | Question answered | Command |
|---|---|---|
| E1 — token correctness | How many tampered / stale packets does Stage A actually block? | `python3 experiments.py e1-token --dst 10.0.0.3 --repeat 100` |
| E2 — rotation impact | What is the packet loss during an epoch rotation? | `python3 experiments.py e2-rotation --identity-id 1 --observe-seconds 5` |
| E3 — reaction latency | How fast is autonomous quarantine compared to a RADIUS+CoA round trip? | `python3 experiments.py e3-reaction --identity-id 2 --flood-count 600` |
| E4 — classifier accuracy | What is the confusion matrix of Stage B under labelled traffic? | `python3 experiments.py e4-accuracy --duration 60` |

For E4 you drive each host with a labelled traffic profile (one terminal per
host) using `identity_client.py` and post-process the snapshots offline.

---

## Smoke test (automated sanity)

`_smoketest.py` brings the lab up, runs six scenarios, prints PASS/FAIL for
each check, and tears down. Use it to verify a fresh checkout works.

```bash
docker exec -it p4-colorless-poc bash -c \
  "cd /root/colorless_poc && pkill -9 simple_switch 2>/dev/null; mn -c >/dev/null 2>&1; \
   rm -f policy.json inventory.json secrets.json behavior_tree.json; \
   python3 _smoketest.py"
```

Expected output: `8 / 8 checks passed`.

The checks cover: identity-tagged delivery (Stage A), token tampering being
quarantined (Stage A), stale-epoch rejection (Stage A), counter increments
under flood (Stage B: pkts, syn, fanout via Bloom), quarantine register
preventing Stage B accounting (Stage C), and epoch rotation bumping the
`current_epoch` register.

---

## Limitations and honest scope notes

1. **HMAC is not computed in the data plane.** P4_16 / v1model has no native
   crypto. The data plane does exact-match verification of a pre-computed
   token. This is portable to Tofino. Putting HMAC inside the BMv2 binary
   (extern) is feasible but would not port to hardware and is therefore
   considered a dead-end for this work.
2. **Anti-replay is coarse.** Only `epoch` is checked; per-packet nonces would
   be the proper countermeasure. That is left for future work.
3. **Bloom filter sizing** in `colorless.p4` is generous (4096 bits × 1024
   identities) because BMv2 has no memory pressure. A Tofino port would shrink
   this and accept the higher false-positive rate.
4. **Decision tree is trained offline.** That is the correct architectural
   choice for P4 — see Planter, IIsy, pForest. Online training in the data
   plane is not realistic with current targets.
5. **Stage C reaction in the current code lives in the controller** (`watch`
   loop). Moving the trigger fully into the data plane (e.g., compare a
   feature against a per-class threshold register and flip `quarantine_state`
   in P4) is a small but well-scoped extension that would push the
   contribution further from existing literature.
6. **Single switch.** Cross-switch identity continuity (does the identity
   shim survive a trunk hop?) is not addressed. Multi-switch federation is a
   natural follow-up.

---

## Roadmap (mestrado-defendable contributions, ordered by effort)

1. Quantify E1–E4 under different traffic mixes and write up. **Required.**
2. Move Stage C trigger fully into P4 (no controller in the reaction path).
   Add an explicit comparison: controller-driven CoA vs. in-DP register flip.
3. Add a multi-switch topology with two BMv2 switches and a trunk; verify
   identity continuity across the trunk.
4. Replace the synthetic priors in `synth_training_data()` with a captured
   trace (CICIDS, IoT-23) and report classifier accuracy in that regime.
5. Port to Tofino (real hardware) and report resource usage (stages, SRAM,
   TCAM, register width).

Items 1–3 are a tight mestrado scope. Items 4–5 push toward doctorate territory.

---

## References worth reading before submitting anything

- Hauser et al., **P4sec** (IEEE Access 2023) — 802.1X / MACsec / IPsec in P4
- Hauser et al., **P4-MACsec** (IEEE Access 2020)
- Kang et al., **Poise** (USENIX Security 2020) — context-aware BYOD in P4
- Fink et al., **P4Ward** (IEEE LCN 2025) — MUD-based access control in P4
- Zheng et al., **Planter** / **IIsy** / **pForest** — ML trees compiled to P4
- Mazloum et al., 2022 — survey on P4 security applications (Computer Networks)
