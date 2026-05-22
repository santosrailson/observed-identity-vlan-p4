#!/usr/bin/env python3
"""topo.py - Mininet topology for the Identity-Defined Colorless Ports lab.

What changed compared to the original PoC
-----------------------------------------

* The classification key is no longer the ingress port nor the source MAC.
  It is now an HMAC-bound token carried in an L2 shim header
  (EtherType 0x88B5), verified inside the P4 pipeline.
* The control plane (control_plane.py) does HMAC offline and pushes
  (token, epoch) entries to the data plane. It also installs a small
  decision tree compiled from a sklearn classifier.
* This script only:
    1) makes sure colorless.p4 is compiled
    2) brings up Mininet with a BMv2 switch and three hosts
    3) calls control_plane.bootstrap_from_topology(net), which
       auto-enrols every host, mints tokens, and pushes everything
       into the switch
    4) sets up VLAN multicast groups
    5) drops into the Mininet CLI

The old rules.txt is intentionally not loaded anymore — the new pipeline
expects identity_classification + behavior_classifier entries that come
from the controller, and the old rules.txt would alias to tables that no
longer exist with that schema.
"""

from __future__ import print_function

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

from control_plane import bootstrap_from_topology, load_policy

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
P4_JSON_CANDIDATES = (
    os.path.join(PROJECT_DIR, "colorless.json"),
    os.path.join(PROJECT_DIR, "colorless_compiled.json"),
)
P4_SOURCE = os.path.join(PROJECT_DIR, "colorless.p4")
THRIFT_PORT = 9090


def find_switch_binary():
    for binary in ("simple_switch", "simple_switch_grpc"):
        try:
            with open(os.devnull, "w") as devnull:
                subprocess.check_call(["which", binary],
                                      stdout=devnull, stderr=devnull)
            return binary
        except Exception:
            continue
    return "simple_switch"


class P4Host(Host):
    """Host profile aligned with the BMv2 Mininet examples."""

    def config(self, **params):
        r = super(P4Host, self).config(**params)
        intf = self.defaultIntf().name
        for offload in ("rx", "tx", "sg"):
            self.cmd("/sbin/ethtool --offload %s %s off" % (intf, offload))
        self.cmd("sysctl -w net.ipv6.conf.all.disable_ipv6=1")
        self.cmd("sysctl -w net.ipv6.conf.default.disable_ipv6=1")
        self.cmd("sysctl -w net.ipv6.conf.lo.disable_ipv6=1")
        return r


class P4Switch(Switch):
    """BMv2 switch wrapper with explicit interface and readiness handling."""

    def __init__(self, name, sw_path=None, json_path=None,
                 thrift_port=THRIFT_PORT, **kwargs):
        kwargs.setdefault("inNamespace", False)
        super(P4Switch, self).__init__(name, **kwargs)
        self.sw_path = sw_path or find_switch_binary()
        self.json_path = json_path or next(
            (p for p in P4_JSON_CANDIDATES if os.path.isfile(p)), None)
        self.thrift_port = thrift_port
        self.device_id = 0
        self.nanolog = "ipc:///tmp/bm-{}-log.ipc".format(self.device_id)

    def _wait_for_thrift(self, pid):
        while True:
            if not os.path.exists(os.path.join("/proc", str(pid))):
                return False
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.settimeout(0.5)
                if s.connect_ex(("127.0.0.1", self.thrift_port)) == 0:
                    return True
            finally:
                s.close()

    def _wait_for_interfaces(self, timeout=15):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                out = self.cmd("ip link show 2>/dev/null | wc -l")
                if out.strip() and int(out.strip()) > 2:
                    return True
            except Exception:
                pass
            time.sleep(0.2)
        return False

    def start(self, controllers):
        if not self._wait_for_interfaces():
            raise RuntimeError("Switch interfaces not ready in time")

        for port, intf in sorted(self.intfs.items()):
            if not intf.IP():
                self.cmd("ip link set %s up" % intf.name)

        args = [self.sw_path]
        args.extend(["--thrift-port", str(self.thrift_port)])
        args.extend(["--nanolog", self.nanolog])
        args.extend(["--device-id", str(self.device_id)])
        args.append("--log-console")

        for port, intf in sorted(self.intfs.items()):
            if not intf.IP():
                args.extend(["-i", "%s@%s" % (port, intf.name)])

        EXTRA_PORTS = 24
        existing = sorted(
            p for p in self.intfs.keys()
            if isinstance(p, (int, str)) and str(p).isdigit())
        last_port = max(int(p) for p in existing) if existing else 0
        for port_num in range(last_port + 1, EXTRA_PORTS + 1):
            ifname = "s1-extra-%d" % port_num
            self.cmd("ip link add %s type veth peer name %s-peer 2>/dev/null"
                     % (ifname, ifname))
            self.cmd("ip link set %s up" % ifname)
            self.cmd("ip link set %s-peer up" % ifname)
            args.extend(["-i", "%d@%s" % (port_num, ifname)])

        if not self.json_path:
            raise RuntimeError(
                "Compiled P4 JSON not found. Expected one of: %s"
                % ", ".join(P4_JSON_CANDIDATES))

        args.append(self.json_path)

        logfile = "/tmp/p4s.%s.log" % self.name
        pidfile = "/tmp/p4s.%s.pid" % self.name
        command = " ".join(args) + " > %s 2>&1 & echo $! > %s" % (logfile, pidfile)
        info("[*] Starting BMv2 Switch %s using binary %s\n"
             % (self.name, self.sw_path))
        info("[*] Command: %s\n" % command)

        self.cmd(command)
        pid = None
        for _ in range(20):
            try:
                with open(pidfile, "r") as f:
                    pid = int(f.read().strip())
                    break
            except (IOError, ValueError):
                time.sleep(0.2)
        if pid is None:
            raise RuntimeError("BMv2 switch %s PID file not found" % self.name)
        try:
            os.unlink(pidfile)
        except OSError:
            pass
        self.pid = pid
        if not self._wait_for_thrift(pid):
            raise RuntimeError("BMv2 switch %s did not start" % self.name)

    def stop(self, deleteIntfs=True):
        info("[*] Stopping BMv2 Switch %s\n" % self.name)
        if getattr(self, "pid", None):
            self.cmd("kill %s" % self.pid)
        for port_num in range(4, 25):
            ifname = "s1-extra-%d" % port_num
            self.cmd("ip link delete %s 2>/dev/null" % ifname)
        super(P4Switch, self).stop(deleteIntfs)


class IdentityTopo(Topo):
    """One switch, three hosts. Names map to intended classes in
    control_plane.bootstrap_from_topology."""

    def build(self):
        s1 = self.addSwitch("s1")
        h1 = self.addHost("h1", ip="10.0.0.1/24", mac="00:00:00:00:00:01")
        h2 = self.addHost("h2", ip="10.0.0.2/24", mac="00:00:00:00:00:02")
        h3 = self.addHost("h3", ip="10.0.0.3/24", mac="00:00:00:00:00:03")
        self.addLink(h1, s1, port2=1)
        self.addLink(h2, s1, port2=2)
        self.addLink(h3, s1, port2=3)


def check_compilation():
    if any(os.path.isfile(p) for p in P4_JSON_CANDIDATES):
        info("[*] Found compiled P4 JSON, skipping compilation.\n")
        return
    info("[*] Compiling %s with p4c...\n" % P4_SOURCE)
    try:
        with open(os.devnull, "w") as devnull:
            subprocess.check_call(["which", "p4c"],
                                  stdout=devnull, stderr=devnull)
        subprocess.check_call(
            ["p4c", "--target", "bmv2", "--arch", "v1model", P4_SOURCE],
            cwd=PROJECT_DIR)
        info("[*] P4 compilation OK: %s\n" % P4_JSON_CANDIDATES[0])
    except Exception:
        info("[!] p4c not found or compilation failed. "
             "Compile colorless.p4 on the host first.\n")
        sys.exit(1)


def build_vlan_port_map(policy, port_of_mac, inventory):
    """For multicast: collect, per VLAN, the set of ports that belong to it."""
    vlan_to_ports = {}
    for mac, dev in inventory["devices"].items():
        port = port_of_mac.get(mac)
        if port is None:
            continue
        vlan_to_ports.setdefault(dev["vlan"], set()).add(port)
    # also a quarantine flood group: every host
    if port_of_mac:
        vlan_to_ports.setdefault(policy.get("quarantine_vlan", 999),
                                 set()).update(port_of_mac.values())
    return {vid: sorted(ports) for vid, ports in vlan_to_ports.items()}


def setup_multicast_groups(net):
    info("[*] Setting up multicast groups for VLAN flooding...\n")
    from control_plane import load_inventory, load_policy
    policy = load_policy()
    inventory = load_inventory()

    port_of_mac = {}
    switch = net.switches[0]
    for host in net.hosts:
        conns = host.connectionsTo(switch)
        if not conns:
            continue
        _, switch_intf = conns[0]
        port_of_mac[host.MAC().lower()] = int(switch_intf.name.split("eth")[-1])

    vlan_to_ports = build_vlan_port_map(policy, port_of_mac, inventory)
    for vid, ports in vlan_to_ports.items():
        mgid = vid + 100
        cmds = [f"mc_mgrp_create {mgid}"]
        for port in ports:
            cmds.append(f"mc_node_create 0 {port}")
        proc = subprocess.Popen(
            ["simple_switch_CLI", "--thrift-port", str(THRIFT_PORT)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, _ = proc.communicate(("\n".join(cmds) + "\n").encode())
        handles = []
        for line in out.decode().splitlines():
            if "node was created with handle" in line:
                handles.append(line.split()[-1])
        for h in handles:
            p2 = subprocess.Popen(
                ["simple_switch_CLI", "--thrift-port", str(THRIFT_PORT)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            p2.communicate(("mc_node_associate %d %s\n" % (mgid, h)).encode())


def main():
    setLogLevel("info")
    check_compilation()

    topo = IdentityTopo()
    net = Mininet(topo=topo, host=P4Host, switch=P4Switch, controller=None)
    net.start()

    info("[*] Static ARP for the lab...\n")
    net.staticArp()

    time.sleep(1.0)
    info("[*] Bootstrapping identity-defined control plane...\n")
    bootstrap_from_topology(net)
    setup_multicast_groups(net)

    info("\n[*] Mininet CLI ready.\n")
    info("    Suggested experiments:\n")
    info("      h1 python3 identity_client.py show\n")
    info("      h1 python3 identity_client.py ping --dst 10.0.0.3 -n 3\n")
    info("      h1 python3 identity_client.py send --dst 10.0.0.3 --tamper-token\n")
    info("      h2 python3 identity_client.py flood --syn -n 600 -i 0\n")
    info("      then on the host: python3 control_plane.py watch\n\n")

    CLI(net)
    net.stop()


if __name__ == "__main__":
    main()
