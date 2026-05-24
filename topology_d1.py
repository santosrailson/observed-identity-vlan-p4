#!/usr/bin/env python3
"""topology_d1.py — D1: Mininet topology with 3 BMv2 switches in a ring.

Topology:
    s1 ── s2
    │      │
    └──s3──┘   (data ring: each pair connected with a VXLAN uplink)

Hosts:
    h1, h2  on s1  (10.0.1.1/24, 10.0.1.2/24)
    h3, h4  on s2  (10.0.2.1/24, 10.0.2.2/24)
    h5, h6  on s3  (10.0.3.1/24, 10.0.3.2/24)

VTEP addresses (assigned to the switch loopback for VXLAN outer IP):
    s1 = 10.0.100.1
    s2 = 10.0.100.2
    s3 = 10.0.100.3

Control ring (ctrl_node.py instances, run separately):
    s1: listen 127.0.0.1:9292  heartbeat 9191  thrift 9090
    s2: listen 127.0.0.1:9293  heartbeat 9192  thrift 9091
    s3: listen 127.0.0.1:9294  heartbeat 9193  thrift 9092

Coexistence: the original topo.py / colorless.p4 remain untouched.
This file uses p4src/colorless.p4 (D1+D2 extended).

After startup, run ctrl_node.py in three separate terminals:
    python3 ctrl_node.py config_s1.json
    python3 ctrl_node.py config_s2.json
    python3 ctrl_node.py config_s3.json
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time

from mininet.cli import CLI
from mininet.log import info, setLogLevel
from mininet.net import Mininet
from mininet.node import Host, Switch
from mininet.topo import Topo

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
P4_SRC      = os.path.join(PROJECT_DIR, "p4src", "colorless.p4")
# Compiled JSON for D1/D2 extended pipeline
P4_JSON     = os.path.join(PROJECT_DIR, "p4src", "colorless_d1d2.json")

# Per-switch Thrift ports
THRIFT_PORTS = {
    "s1": 9090,
    "s2": 9091,
    "s3": 9092,
}

# VTEP IPs assigned to each switch (used in VXLAN outer IP headers)
VTEP_IPS = {
    "s1": "10.0.100.1",
    "s2": "10.0.100.2",
    "s3": "10.0.100.3",
}


# ---------------------------------------------------------------------------
# Host / Switch helpers (reuse patterns from topo.py)
# ---------------------------------------------------------------------------

class P4Host(Host):
    def config(self, **params):
        r = super().config(**params)
        intf = self.defaultIntf().name
        for off in ("rx", "tx", "sg"):
            self.cmd(f"/sbin/ethtool --offload {intf} {off} off 2>/dev/null")
        self.cmd("sysctl -w net.ipv6.conf.all.disable_ipv6=1")
        self.cmd("sysctl -w net.ipv6.conf.default.disable_ipv6=1")
        return r


class P4Switch(Switch):
    """BMv2 simple_switch wrapper — one instance per ring node."""

    def __init__(self, name, json_path=P4_JSON, thrift_port=9090,
                 device_id=1, **kwargs):
        kwargs.setdefault("inNamespace", False)
        super().__init__(name, **kwargs)
        self.json_path   = json_path
        self.thrift_port = thrift_port
        self.device_id   = device_id
        self.nanolog     = f"ipc:///tmp/bm-{device_id}-log.ipc"
        self._pid: int   = 0

    def _wait_thrift(self, timeout: float = 15.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.settimeout(0.3)
                if s.connect_ex(("127.0.0.1", self.thrift_port)) == 0:
                    return True
            finally:
                s.close()
            time.sleep(0.2)
        return False

    def start(self, controllers):
        # Bring up all interfaces
        for port, intf in sorted(self.intfs.items()):
            if not intf.IP():
                self.cmd(f"ip link set {intf.name} up 2>/dev/null")

        logfile = f"/tmp/p4s.{self.name}.log"
        pidfile = f"/tmp/p4s.{self.name}.pid"

        args = ["simple_switch",
                "--thrift-port",  str(self.thrift_port),
                "--nanolog",      self.nanolog,
                "--device-id",    str(self.device_id),
                "--log-console"]

        for port, intf in sorted(self.intfs.items()):
            if not intf.IP():
                args += ["-i", f"{port}@{intf.name}"]

        args.append(self.json_path)

        cmd = " ".join(args) + f" > {logfile} 2>&1 & echo $! > {pidfile}"
        info(f"[*] Starting {self.name} (device_id={self.device_id} "
             f"thrift={self.thrift_port})\n")
        self.cmd(cmd)

        # Read PID
        for _ in range(20):
            try:
                with open(pidfile) as f:
                    self._pid = int(f.read().strip())
                break
            except (IOError, ValueError):
                time.sleep(0.2)

        try:
            os.unlink(pidfile)
        except OSError:
            pass

        if not self._wait_thrift():
            raise RuntimeError(f"BMv2 switch {self.name} did not start")
        info(f"[*] {self.name} Thrift ready on port {self.thrift_port}\n")

    def stop(self, deleteIntfs=True):
        if self._pid:
            self.cmd(f"kill {self._pid} 2>/dev/null")
        super().stop(deleteIntfs)


# ---------------------------------------------------------------------------
# Ring topology
# ---------------------------------------------------------------------------

class RingTopo(Topo):
    """3-switch ring with 2 hosts per switch.

    Port assignments (per switch):
        1, 2  — host-facing access ports
        3     — uplink to next switch (clockwise)
        4     — uplink from previous switch (counter-clockwise)
    """

    def build(self):
        # Switches — each gets its own Thrift port and device_id
        s1 = self.addSwitch("s1", thrift_port=9090, device_id=1)
        s2 = self.addSwitch("s2", thrift_port=9091, device_id=2)
        s3 = self.addSwitch("s3", thrift_port=9092, device_id=3)

        # Hosts — IPs in /24 subnets per switch
        h1 = self.addHost("h1", ip="10.0.1.1/24", mac="00:00:00:01:00:01")
        h2 = self.addHost("h2", ip="10.0.1.2/24", mac="00:00:00:01:00:02")
        h3 = self.addHost("h3", ip="10.0.2.1/24", mac="00:00:00:02:00:01")
        h4 = self.addHost("h4", ip="10.0.2.2/24", mac="00:00:00:02:00:02")
        h5 = self.addHost("h5", ip="10.0.3.1/24", mac="00:00:00:03:00:01")
        h6 = self.addHost("h6", ip="10.0.3.2/24", mac="00:00:00:03:00:02")

        # Host → switch links
        self.addLink(h1, s1, port2=1)
        self.addLink(h2, s1, port2=2)
        self.addLink(h3, s2, port2=1)
        self.addLink(h4, s2, port2=2)
        self.addLink(h5, s3, port2=1)
        self.addLink(h6, s3, port2=2)

        # Ring inter-switch links (data plane VXLAN uplinks)
        # s1-port3 ↔ s2-port4 (s1→s2 direction)
        # s2-port3 ↔ s3-port4 (s2→s3 direction)
        # s3-port3 ↔ s1-port4 (s3→s1 direction, closes the ring)
        self.addLink(s1, s2, port1=3, port2=4)
        self.addLink(s2, s3, port1=3, port2=4)
        self.addLink(s3, s1, port1=3, port2=4)


# ---------------------------------------------------------------------------
# P4 compilation
# ---------------------------------------------------------------------------

def ensure_compiled() -> None:
    if os.path.isfile(P4_JSON):
        info("[*] Found p4src/colorless_d1d2.json, skipping compilation.\n")
        return
    info(f"[*] Compiling {P4_SRC}...\n")
    try:
        subprocess.check_call(
            ["p4c", "--target", "bmv2", "--arch", "v1model",
             "--output", os.path.dirname(P4_JSON),
             P4_SRC],
            cwd=PROJECT_DIR)
        # p4c outputs <filename>.json; rename if needed
        default_out = os.path.join(os.path.dirname(P4_JSON), "colorless.json")
        if os.path.isfile(default_out) and not os.path.isfile(P4_JSON):
            os.rename(default_out, P4_JSON)
        info(f"[*] Compilation OK → {P4_JSON}\n")
    except Exception as e:
        info(f"[!] Compilation failed: {e}\n"
             "    Compile manually: p4c --target bmv2 --arch v1model "
             f"p4src/colorless.p4\n")
        sys.exit(1)


# ---------------------------------------------------------------------------
# CLI helper for switch management
# ---------------------------------------------------------------------------

def run_cli(commands, thrift_port):
    payload = "\n".join(commands) + "\n"
    proc = subprocess.Popen(
        ["simple_switch_CLI", "--thrift-port", str(thrift_port)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = proc.communicate(payload.encode())
    return out.decode(), err.decode()


def setup_multicast_groups(net, inventory, policy):
    """Create VLAN flooding multicast groups on each switch."""
    for sw in net.switches:
        tp   = THRIFT_PORTS[sw.name]
        vlan_to_ports: dict = {}

        for host in net.hosts:
            conns = host.connectionsTo(sw)
            if not conns:
                continue
            _, sw_intf = conns[0]
            port = int(sw_intf.name.split("eth")[-1])
            mac  = host.MAC().lower()
            dev  = inventory["devices"].get(mac)
            if dev:
                vlan_to_ports.setdefault(dev["vlan"], set()).add(port)

        # Quarantine flood group: all host ports on this switch
        host_ports = set()
        for host in net.hosts:
            conns = host.connectionsTo(sw)
            if conns:
                _, si = conns[0]
                host_ports.add(int(si.name.split("eth")[-1]))
        if host_ports:
            vlan_to_ports.setdefault(policy.get("quarantine_vlan", 999),
                                     set()).update(host_ports)

        for vid, ports in vlan_to_ports.items():
            mgid = vid + 100
            cmds = [f"mc_mgrp_create {mgid}"]
            for p in sorted(ports):
                cmds.append(f"mc_node_create 0 {p}")
            proc = subprocess.Popen(
                ["simple_switch_CLI", "--thrift-port", str(tp)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE)
            out, _ = proc.communicate(("\n".join(cmds) + "\n").encode())
            handles = [ln.split()[-1]
                       for ln in out.decode().splitlines()
                       if "node was created with handle" in ln]
            for h in handles:
                p2 = subprocess.Popen(
                    ["simple_switch_CLI", "--thrift-port", str(tp)],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE)
                p2.communicate(f"mc_node_associate {mgid} {h}\n".encode())


def install_vtep_tables(net, inventory):
    """Install vtep_encap table entries for inter-switch MAC reachability.

    For each device on switch A, install a vtep_encap entry on switch B
    and C so they know how to reach it via VXLAN.

    VLAN → VNI mapping: VNI = 10000 + VLAN_ID
    """
    # Map: mac → (switch_name, access_port)
    mac_to_sw: dict = {}
    for sw in net.switches:
        for host in net.hosts:
            conns = host.connectionsTo(sw)
            if not conns:
                continue
            _, sw_intf = conns[0]
            port = int(sw_intf.name.split("eth")[-1])
            mac_to_sw[host.MAC().lower()] = (sw.name, port)

    # For each switch, install entries for MACs on OTHER switches
    for sw in net.switches:
        tp   = THRIFT_PORTS[sw.name]
        cmds = ["table_clear vtep_encap"]

        for mac, dev in inventory["devices"].items():
            home_sw, _ = mac_to_sw.get(mac, (None, None))
            if home_sw is None or home_sw == sw.name:
                continue  # local MAC — no VTEP needed

            vlan = dev["vlan"]
            vni  = 10000 + vlan

            # VTEP IPs / MACs: src = this switch, dst = home switch
            src_vtep_ip  = _ip_to_int(VTEP_IPS[sw.name])
            dst_vtep_ip  = _ip_to_int(VTEP_IPS[home_sw])
            # Uplink port on this switch toward home_sw
            uplink_port  = _uplink_port(sw.name, home_sw)
            # Use placeholder MACs for the outer Ethernet (ARP would resolve in real net)
            src_vtep_mac = _mac_to_int(f"aa:bb:cc:00:0{sw.name[-1]}:00")
            dst_vtep_mac = _mac_to_int(f"aa:bb:cc:00:0{home_sw[-1]}:00")

            cmds.append(
                f"table_add vtep_encap do_vxlan_encap "
                f"{vlan} {mac} => "
                f"{dst_vtep_ip} {dst_vtep_mac} "
                f"{src_vtep_ip} {src_vtep_mac} "
                f"{vni} {uplink_port}"
            )

        run_cli(cmds, tp)
        info(f"[*] {sw.name}: installed {len(cmds) - 1} vtep_encap entries\n")


def _uplink_port(src: str, dst: str) -> int:
    """Return the uplink port on src toward dst in the ring s1↔s2↔s3↔s1."""
    # Ring order: s1-port3→s2, s2-port3→s3, s3-port3→s1
    # Reverse: s1-port4←s3, s2-port4←s1, s3-port4←s2
    ring = {"s1": "s2", "s2": "s3", "s3": "s1"}   # clockwise
    rev  = {"s1": "s3", "s2": "s1", "s3": "s2"}   # counter-clockwise
    if ring[src] == dst:
        return 3
    if rev[src] == dst:
        return 4
    # Indirect: 2 hops — use clockwise uplink (simple shortest-path for 3 nodes)
    return 3


def _ip_to_int(ip: str) -> int:
    parts = [int(x) for x in ip.split(".")]
    return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]


def _mac_to_int(mac: str) -> int:
    return int(mac.replace(":", ""), 16)


# ---------------------------------------------------------------------------
# Bootstrap
# ---------------------------------------------------------------------------

def bootstrap_all_switches(net):
    """Enrol hosts, sync tokens, set up multicast and VTEP tables."""
    import control_plane as cp
    policy    = cp.load_policy()
    inventory = cp.load_inventory()
    master_key = cp.load_or_create_master_key()

    # Auto-enrol each host if not already in inventory
    host_class_map = {
        "h1": "pc",  "h2": "iot",
        "h3": "pc",  "h4": "iot",
        "h5": "pc",  "h6": "printer",
    }
    for sw in net.switches:
        for host in net.hosts:
            conns = host.connectionsTo(sw)
            if not conns:
                continue
            _, sw_intf = conns[0]
            port = int(sw_intf.name.split("eth")[-1])
            mac  = cp.normalize_mac(host.MAC())
            intended = host_class_map.get(host.name, "pc")

            if mac not in inventory["devices"]:
                dev = {
                    "mac": mac,
                    "name": host.name,
                    "identity_id": cp.allocate_identity_id(inventory),
                    "intended_class": intended,
                    "vlan": policy["vlan_profiles"][intended]["vlan"],
                    "port": port,
                }
                inventory["devices"][mac] = dev
            else:
                inventory["devices"][mac]["port"] = port

            cp.issue_token_for(mac, policy, inventory, master_key)

    cp.save_json(cp.POLICY_FILE,    policy)
    cp.save_json(cp.INVENTORY_FILE, inventory)

    # Sync each switch
    for sw in net.switches:
        tp = THRIFT_PORTS[sw.name]
        port_map = {}
        for host in net.hosts:
            conns = host.connectionsTo(sw)
            if conns:
                _, si = conns[0]
                port_map[cp.normalize_mac(host.MAC())] = int(
                    si.name.split("eth")[-1])
        cp.sync_switch(port_map, thrift_port=tp)
        # Initialise threshold registers for D2
        from topology_d1 import run_cli as _cli
        _cli([
            "register_write threshold_fanout 0 50",
            "register_write threshold_syn    0 100",
        ], tp)
        info(f"[*] {sw.name} synced on thrift port {tp}\n")

    setup_multicast_groups(net, inventory, policy)
    if True:  # enable_d1
        install_vtep_tables(net, inventory)

    return inventory, policy


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    setLogLevel("info")
    ensure_compiled()

    topo = RingTopo()
    net  = Mininet(
        topo=topo,
        host=P4Host,
        switch=lambda name, **kw: P4Switch(
            name,
            json_path=P4_JSON,
            thrift_port=THRIFT_PORTS[name],
            device_id=int(name[1]),
            **kw),
        controller=None,
    )
    net.start()
    net.staticArp()
    time.sleep(1.5)

    info("[*] Bootstrapping all switches...\n")
    inventory, policy = bootstrap_all_switches(net)

    info("\n[*] 3-switch ring topology ready.\n")
    info("    Run ctrl_node.py in separate terminals:\n")
    info("      python3 ctrl_node.py config_s1.json\n")
    info("      python3 ctrl_node.py config_s2.json\n")
    info("      python3 ctrl_node.py config_s3.json\n")
    info("\n    Experiments: python3 experiments_d1.py e8-mobility ...\n\n")

    CLI(net)
    net.stop()


if __name__ == "__main__":
    main()
