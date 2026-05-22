#!/usr/bin/env python3
"""admission.py — Controlador de Admissão com Fingerprinting + ML.

Substitui a lógica de enroll direto do registrar.py para dispositivos
de infraestrutura (bypass). Pipeline de 4 fases:

  Fase 1 — Detecção
    Sniffa interfaces do switch. Novo MAC → inicia coleta.

  Fase 2 — Fingerprinting passivo (COLLECT_WINDOW segundos)
    DHCP options (vendor class, hostname, param list)
    ARP → descobre IP do dispositivo
    mDNS → serviços anunciados (_ipp, _http, _airport, etc.)
    LLDP → system description (equipamentos enterprise)
    IP/TCP → TTL, window size (stack fingerprint)

  Fase 3 — Probe ativo
    HTTP GET nas portas 80/8080/443 → banner do painel de gestão

  Fase 4 — Classificação e decisão
    ML: RandomForest treinado em fingerprints sintéticos
    Registry: confronta com device_registry.db
    Lógica: admit / reject / hold (admin manual)

  Resultado:
    Admit  → enroll() + mac_bypass atualizado → VLAN final (210/220/...)
    Reject → quarantine_state → VLAN 999
    Hold   → permanece em VLAN 200 (staging) + log para admin

Segurança:
  - Staging VLAN 200 isolada: só o servidor de admissão acessível
  - ML detecta inconsistências (MAC spoof: fingerprint ≠ identidade esperada)
  - Histórico de decisões no audit_log do device_registry

Uso:
    sudo python3 admission.py --ifaces s1-eth1 s1-eth2 s1-eth3
    sudo python3 admission.py --ifaces s1-eth1 s1-eth2 --collect-window 10
"""

from __future__ import annotations

import argparse
import re
import socket
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

try:
    from scapy.all import (
        AsyncSniffer, Ether, IP, TCP, ARP,
        DHCP, BOOTP, UDP, DNS, Dot3,
    )
except ImportError:
    raise SystemExit("pip3 install scapy")

import device_registry as reg
import control_plane as cp

PROJECT_DIR = Path(__file__).resolve().parent

COLLECT_WINDOW   = 8    # segundos de coleta passiva antes de decidir
HTTP_TIMEOUT     = 2    # segundos para probe HTTP
HTTP_PORTS       = (80, 8080, 443, 8443)
STAGING_VLAN     = cp.STAGING_VLAN


# --------------------------------------------------------------------------- #
#  Estrutura de fingerprint
# --------------------------------------------------------------------------- #

@dataclass
class Fingerprint:
    mac:              str
    port:             int
    ip:               Optional[str]    = None
    # DHCP
    dhcp_vendor:      str              = ""
    dhcp_hostname:    str              = ""
    dhcp_param_count: int              = 0
    # LLDP
    has_lldp:         bool             = False
    lldp_desc:        str              = ""
    # mDNS
    mdns_services:    List[str]        = field(default_factory=list)
    # HTTP probe
    http_reachable:   bool             = False
    http_status:      int              = 0
    http_server:      str              = ""
    # IP stack
    ttl:              int              = 0
    tcp_window:       int              = 0
    # controle
    first_seen:       float            = field(default_factory=time.time)
    decided:          bool             = False

    # ------------------------------------------------------------------ #
    #  Vetor de features para o ML                                        #
    # ------------------------------------------------------------------ #

    def to_features(self) -> List[float]:
        vendor = self.dhcp_vendor.lower()
        hostname = self.dhcp_hostname.lower()

        def kw(*words):
            return float(any(w in vendor or w in hostname for w in words))

        # TTL category: 0=desconhecido 1=≤64(Linux/Android) 2=≤128(Win) 3=255(Cisco)
        ttl_cat = (
            0 if self.ttl == 0 else
            1 if self.ttl <= 64 else
            2 if self.ttl <= 128 else
            3
        )
        # TCP window category: 0=desconhecido 1=pequena(<8k) 2=média 3=grande(≥65k)
        win_cat = (
            0 if self.tcp_window == 0 else
            1 if self.tcp_window < 8192 else
            2 if self.tcp_window < 65535 else
            3
        )

        return [
            float(self.dhcp_param_count),
            kw("ap", "wap", "access point", "cisco", "ubiquiti",
               "unifi", "aruba", "ruckus", "meraki"),
            kw("camera", "ipcam", "hikvision", "dahua", "axis",
               "hanwha", "bosch", "rtsp"),
            kw("printer", "laserjet", "brother", "xerox", "epson",
               "canon", "kyocera"),
            kw("iot", "sensor", "esp", "arduino", "nodemcu",
               "tasmota", "shelly", "mqtt"),
            float(self.has_lldp),
            float(any("_ipp" in s or "_print" in s
                      for s in self.mdns_services)),   # impressora mDNS
            float(any("_airport" in s or "_sleep-proxy" in s
                      for s in self.mdns_services)),   # AP Apple
            float(any("_http" in s or "_https" in s
                      for s in self.mdns_services)),   # web service
            float(self.http_reachable),
            float(self.http_status == 200),
            float(ttl_cat),
            float(win_cat),
        ]


FEATURE_NAMES = [
    "dhcp_param_count", "kw_ap", "kw_camera", "kw_printer", "kw_iot",
    "has_lldp", "mdns_ipp", "mdns_airport", "mdns_http",
    "http_reachable", "http_200", "ttl_cat", "win_cat",
]


# --------------------------------------------------------------------------- #
#  Dados sintéticos de treino
# --------------------------------------------------------------------------- #

def _synthetic_training() -> Tuple[List[List[float]], List[str]]:
    """
    Vetores: [dhcp_params, kw_ap, kw_cam, kw_prt, kw_iot,
              lldp, mdns_ipp, mdns_airport, mdns_http,
              http, http200, ttl_cat, win_cat]
    """
    X, y = [], []

    # Access Points enterprise (Cisco/Aruba): LLDP, vendor AP, TTL=3(255),
    # HTTP painel de gestão, TCP window grande
    for _ in range(60):
        X.append([8, 1, 0, 0, 0, 1, 0, 0, 0, 1, 1, 3, 3]); y.append("accesspoint")
    # APs consumer (Ubiquiti/TP-Link): sem LLDP, mDNS airport, HTTP
    for _ in range(40):
        X.append([6, 1, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 2]); y.append("accesspoint")
    # APs minimalistas: só LLDP ou só vendor
    for _ in range(20):
        X.append([4, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 3, 2]); y.append("accesspoint")

    # Câmeras IP: HTTP (RTSP/web), vendor camera, sem LLDP, TTL=1(≤64)
    for _ in range(50):
        X.append([4, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1]); y.append("camera")
    # Câmeras sem web (apenas RTSP): não respondem HTTP
    for _ in range(30):
        X.append([3, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1]); y.append("camera")

    # Impressoras: HTTP painel, mDNS _ipp, TTL=1 ou 2
    for _ in range(50):
        X.append([8, 0, 0, 1, 0, 0, 1, 0, 1, 1, 1, 1, 2]); y.append("printer")
    for _ in range(30):
        X.append([6, 0, 0, 1, 0, 0, 1, 0, 0, 1, 1, 2, 2]); y.append("printer")

    # IoT: DHCP mínimo, sem LLDP, sem HTTP, TTL=1, window pequena
    for _ in range(60):
        X.append([2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1]); y.append("iot")
    for _ in range(40):
        X.append([3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1]); y.append("iot")

    # PCs (Linux): muitos params DHCP, mDNS http, TTL=1, window grande
    for _ in range(60):
        X.append([12, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 3]); y.append("pc")
    # PCs (Windows): TTL=2, window grande
    for _ in range(60):
        X.append([10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3]); y.append("pc")

    return X, y


def _train_classifier():
    try:
        from sklearn.ensemble import RandomForestClassifier
        import numpy as np
        X, y = _synthetic_training()
        clf = RandomForestClassifier(n_estimators=100, max_depth=8,
                                     random_state=42, n_jobs=-1)
        clf.fit(np.array(X, dtype=float), y)
        return clf
    except ImportError:
        return None


# --------------------------------------------------------------------------- #
#  Probe HTTP ativo
# --------------------------------------------------------------------------- #

def http_probe(ip: str) -> Tuple[int, str]:
    """Tenta GET / em várias portas. Retorna (status, server_header)."""
    for port in HTTP_PORTS:
        try:
            with socket.create_connection((ip, port), timeout=HTTP_TIMEOUT) as s:
                s.sendall(
                    f"GET / HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n"
                    .encode()
                )
                data = s.recv(1024).decode("utf-8", errors="replace")
            status, server = 0, ""
            for line in data.splitlines():
                if line.startswith("HTTP/") and not status:
                    try:
                        status = int(line.split()[1])
                    except (IndexError, ValueError):
                        pass
                if line.lower().startswith("server:"):
                    server = line.split(":", 1)[1].strip()
            if status:
                return status, server
        except OSError:
            continue
    return 0, ""


# --------------------------------------------------------------------------- #
#  Controlador de Admissão
# --------------------------------------------------------------------------- #

class AdmissionController:

    def __init__(self, collect_window: float = COLLECT_WINDOW,
                 thrift_port: int = cp.THRIFT_PORT):
        self.collect_window = collect_window
        self.thrift_port    = thrift_port
        self._fps: Dict[str, Fingerprint] = {}
        self._lock          = threading.Lock()
        self._port_of_mac:  Dict[str, int] = {}
        self._seen:         set = set()
        self.clf            = _train_classifier()

        # Pré-carrega MACs já enrollados
        for mac in cp.load_inventory()["devices"]:
            self._seen.add(cp.normalize_mac(mac))

        if self.clf:
            classes = sorted(set(self.clf.classes_))
            print(f"[*] ML pronto — classes: {classes}")
        else:
            print("[!] sklearn ausente — usando heurísticas")

    # ------------------------------------------------------------------
    #  Callback de pacotes
    # ------------------------------------------------------------------

    def on_packet(self, pkt):
        if not pkt.haslayer(Ether):
            return
        mac = cp.normalize_mac(pkt[Ether].src)
        # ignora broadcast, multicast e MACs já processados
        if (mac == "ff:ff:ff:ff:ff:ff"
                or int(mac.replace(":", ""), 16) & 0x010000000000
                or mac in self._seen):
            return

        iface = getattr(pkt, "sniffed_on", "?")
        port  = self._port_from_iface(iface)

        with self._lock:
            if mac not in self._fps:
                # re-checa inventory (pode ter sido enrollado por outro caminho)
                inv = cp.load_inventory()
                if mac in inv["devices"]:
                    self._seen.add(mac)
                    return
                fp = Fingerprint(mac=mac, port=port or 0)
                self._fps[mac] = fp
                print(f"[{_ts()}] NOVO  {mac} porta={port} — coletando {self.collect_window}s…")
                t = threading.Timer(self.collect_window, self._decide, args=(mac,))
                t.daemon = True
                t.start()
            fp = self._fps[mac]

        self._parse_packet(fp, pkt, port)

    def _parse_packet(self, fp: Fingerprint, pkt, port: Optional[int]):
        with self._lock:
            if port and not fp.port:
                fp.port = port
            if pkt.haslayer(IP):
                if not fp.ip:
                    fp.ip = pkt[IP].src
                if not fp.ttl:
                    fp.ttl = pkt[IP].ttl
            if pkt.haslayer(TCP) and not fp.tcp_window:
                fp.tcp_window = pkt[TCP].window
            if pkt.haslayer(ARP) and not fp.ip:
                fp.ip = pkt[ARP].psrc
            if pkt.haslayer(DHCP):
                self._parse_dhcp(fp, pkt)
            if (pkt.haslayer(UDP)
                    and pkt[UDP].dport == 5353
                    and pkt.haslayer(DNS)):
                self._parse_mdns(fp, pkt)
            # LLDP usa Dot3 (802.3 raw) com EtherType 0x88cc
            if pkt.haslayer(Dot3) or (
                    pkt.haslayer(Ether)
                    and pkt[Ether].type == 0x88cc):
                fp.has_lldp = True

    def _parse_dhcp(self, fp: Fingerprint, pkt):
        if not pkt.haslayer(BOOTP):
            return
        options = pkt[DHCP].options if pkt.haslayer(DHCP) else []
        for opt in options:
            if not isinstance(opt, tuple) or len(opt) < 2:
                continue
            name, val = opt[0], opt[1]
            if name == "vendor_class_id":
                fp.dhcp_vendor = (val.decode("utf-8", errors="replace")
                                  if isinstance(val, bytes) else str(val))
            elif name == "hostname":
                fp.dhcp_hostname = (val.decode("utf-8", errors="replace")
                                    if isinstance(val, bytes) else str(val))
            elif name == "param_req_list":
                fp.dhcp_param_count = len(val) if hasattr(val, "__len__") else 0

    def _parse_mdns(self, fp: Fingerprint, pkt):
        dns = pkt[DNS]
        for section in (dns.an, dns.ns, dns.ar):
            rr = section
            while rr and hasattr(rr, "rrname"):
                try:
                    name = (rr.rrname.decode("utf-8", errors="replace")
                            if isinstance(rr.rrname, bytes)
                            else str(rr.rrname))
                    if name and name not in fp.mdns_services:
                        fp.mdns_services.append(name)
                except Exception:
                    pass
                rr = getattr(rr, "payload", None)
                if rr and not hasattr(rr, "rrname"):
                    break

    # ------------------------------------------------------------------
    #  Decisão
    # ------------------------------------------------------------------

    def _decide(self, mac: str):
        with self._lock:
            fp = self._fps.get(mac)
            if not fp or fp.decided:
                return
            fp.decided = True

        # Probe HTTP ativo
        if fp.ip:
            status, server = http_probe(fp.ip)
            with self._lock:
                fp.http_reachable = status > 0
                fp.http_status    = status
                fp.http_server    = server

        ml_class, ml_conf = self._classify(fp)
        db_dev  = reg.lookup(mac)
        db_ok   = False
        db_class = None
        if db_dev:
            db_ok, _ = reg.is_valid(db_dev)
            db_class  = db_dev.get("intended_class")

        print(f"\n[{_ts()}] DECISÃO {mac}")
        print(f"  fingerprint: ip={fp.ip} lldp={fp.has_lldp} "
              f"http={fp.http_reachable}({fp.http_status}) "
              f"ttl={fp.ttl} dhcp_params={fp.dhcp_param_count}")
        print(f"  vendor='{fp.dhcp_vendor}' hostname='{fp.dhcp_hostname}'")
        print(f"  mDNS={fp.mdns_services[:3]}")
        print(f"  ML={ml_class}({ml_conf:.0%}) registry={db_class or 'ausente'}")

        final_class, vlan, action, reason = self._logic(
            fp, ml_class, ml_conf, db_dev, db_ok, db_class)

        if action == "admit":
            self._admit(mac, fp, final_class, vlan, reason)
        elif action == "reject":
            self._reject(mac, reason)
        else:
            print(f"[{_ts()}]   → HOLD: {reason}")
            reg.log_action("hold", mac=mac, detail=reason)

    def _classify(self, fp: Fingerprint) -> Tuple[str, float]:
        if self.clf is not None:
            try:
                import numpy as np
                fv   = np.array([fp.to_features()], dtype=float)
                pred = self.clf.predict(fv)[0]
                prob = float(self.clf.predict_proba(fv)[0].max())
                return pred, prob
            except Exception:
                pass

        # Heurística de fallback
        if fp.has_lldp or "ap" in fp.dhcp_vendor.lower():
            return "accesspoint", 0.70
        if any("_ipp" in s for s in fp.mdns_services) and fp.http_reachable:
            return "printer", 0.70
        if "camera" in fp.dhcp_vendor.lower() or "ipcam" in fp.dhcp_vendor.lower():
            return "camera", 0.70
        if fp.dhcp_param_count <= 3:
            return "iot", 0.60
        return "pc", 0.55

    def _logic(self, fp, ml_class, ml_conf,
               db_dev, db_ok, db_class) -> Tuple:
        """Retorna (final_class, vlan, action, reason)."""
        policy   = cp.load_policy()
        profiles = policy["vlan_profiles"]

        # --- Dispositivo pré-cadastrado e válido ---
        if db_dev and db_ok:
            if db_class == ml_class:
                # Registry e ML concordam → admit com alta confiança
                vlan = profiles.get(db_class, {}).get("vlan", STAGING_VLAN)
                return db_class, vlan, "admit", \
                    f"registry+ML concordam: {db_class}"

            if ml_conf >= 0.85:
                # ML muito confiante e discorda do registry → possível MAC spoof
                return None, None, "hold", (
                    f"ALERTA: registry='{db_class}' mas ML='{ml_class}' "
                    f"({ml_conf:.0%}) — possível MAC spoof ou dispositivo trocado"
                )

            # ML incerto → confia no registry
            vlan = profiles.get(db_class, {}).get("vlan", STAGING_VLAN)
            return db_class, vlan, "admit", \
                f"registry: {db_class} (ML incerto {ml_conf:.0%})"

        # --- Não cadastrado, ML confiante em classe bypass conhecida ---
        bypass_classes = {k for k, v in profiles.items() if v.get("bypass")}
        if ml_conf >= 0.80 and ml_class in bypass_classes:
            vlan = profiles[ml_class]["vlan"]
            return ml_class, vlan, "admit", \
                f"ML auto-classificou: {ml_class} ({ml_conf:.0%})"

        # --- Não cadastrado, ML incerto ou classe desconhecida ---
        return None, None, "reject", (
            f"não cadastrado; ML={ml_class}({ml_conf:.0%}) insuficiente"
        )

    # ------------------------------------------------------------------
    #  Ações terminais
    # ------------------------------------------------------------------

    def _admit(self, mac, fp, final_class, vlan, reason):
        try:
            dev = cp.enroll(mac, final_class,
                            name=fp.dhcp_hostname or fp.dhcp_vendor or mac)
            # Salva snapshot do fingerprint no inventory para rastreabilidade
            inv   = cp.load_inventory()
            entry = inv["devices"][mac]
            entry["fingerprint_snapshot"] = {
                "ip": fp.ip, "dhcp_vendor": fp.dhcp_vendor,
                "dhcp_hostname": fp.dhcp_hostname,
                "has_lldp": fp.has_lldp, "http_server": fp.http_server,
                "ttl": fp.ttl, "mdns": fp.mdns_services[:5],
            }
            cp.save_json(cp.INVENTORY_FILE, inv)

            if fp.port:
                self._port_of_mac[mac] = fp.port
            self._partial_sync()
            self._seen.add(mac)

            reg.log_action("admitted", mac=mac,
                           detail=f"class={final_class} vlan={vlan} | {reason}")
            print(f"[{_ts()}]   → ADMITIDO: {final_class} → VLAN {vlan} | {reason}")
        except Exception as exc:
            reg.log_action("admit_error", mac=mac, detail=str(exc))
            print(f"[{_ts()}]   ! Erro ao admitir: {exc}", file=sys.stderr)

    def _reject(self, mac, reason):
        # Tenta colocar em quarentena explícita se já tiver identity_id
        try:
            inv = cp.load_inventory()
            if mac in inv["devices"]:
                iid = inv["devices"][mac].get("identity_id", 0)
                cp.run_cli([f"register_write quarantine_state {iid} 1"],
                           thrift_port=self.thrift_port, quiet=True)
        except Exception:
            pass
        self._seen.add(mac)
        reg.log_action("rejected", mac=mac, detail=reason)
        print(f"[{_ts()}]   → REJEITADO → quarentena | {reason}")

    # ------------------------------------------------------------------
    #  Sync parcial (não toca quarantine_state)
    # ------------------------------------------------------------------

    def _partial_sync(self):
        policy    = cp.load_policy()
        inventory = cp.load_inventory()
        cmds      = []
        cmds.extend(cp.build_identity_commands(policy, inventory))
        cmds.extend(cp.build_mac_forwarding_commands(
            policy, inventory, self._port_of_mac))
        cmds.extend(cp.build_mac_bypass_commands(inventory))
        tree = cp._load_json(cp.TREE_FILE, {"leaves": []})
        if not tree.get("leaves"):
            tree = cp.train_tree(cp.synth_training_data(), max_depth=3)
            cp.save_json(cp.TREE_FILE, tree)
        cmds.extend(cp.build_behavior_commands(tree))
        cp.run_cli(cmds, thrift_port=self.thrift_port, quiet=True)

    # ------------------------------------------------------------------
    #  Utilitários
    # ------------------------------------------------------------------

    @staticmethod
    def _port_from_iface(iface: str) -> Optional[int]:
        m = re.search(r"eth(\d+)$", iface)
        return int(m.group(1)) if m else None


def _ts() -> str:
    return time.strftime("%H:%M:%S")


# --------------------------------------------------------------------------- #
#  Relatório de fingerprints coletados (diagnóstico)
# --------------------------------------------------------------------------- #

def _print_report(ctrl: AdmissionController):
    with ctrl._lock:
        fps = list(ctrl._fps.values())
    if not fps:
        print("Nenhum dispositivo processado ainda.")
        return
    print(f"\n{'MAC':<20} {'IP':<16} {'CLASSE':<14} {'LLDP':<6} "
          f"{'HTTP':<6} {'TTL':<5} {'VENDOR'}")
    print("-" * 90)
    for fp in fps:
        print(f"{fp.mac:<20} {(fp.ip or '?'):<16} "
              f"{'decidido' if fp.decided else 'pendente':<14} "
              f"{str(fp.has_lldp):<6} {str(fp.http_reachable):<6} "
              f"{fp.ttl:<5} {fp.dhcp_vendor[:30]}")


# --------------------------------------------------------------------------- #
#  Entry point
# --------------------------------------------------------------------------- #

def main(argv=None):
    p = argparse.ArgumentParser(
        description="Admission Controller — fingerprinting + ML + admissão automática")
    p.add_argument("--ifaces", nargs="+", required=True,
                   help="Interfaces do switch (ex: s1-eth1 s1-eth2 s1-eth3)")
    p.add_argument("--collect-window", type=float, default=COLLECT_WINDOW,
                   help=f"Segundos de coleta passiva (padrão: {COLLECT_WINDOW})")
    p.add_argument("--thrift-port", type=int, default=cp.THRIFT_PORT)
    p.add_argument("--report", action="store_true",
                   help="Imprime relatório de fingerprints a cada 30s")
    args = p.parse_args(argv)

    ctrl = AdmissionController(
        collect_window=args.collect_window,
        thrift_port=args.thrift_port,
    )

    print(f"[*] Admission Controller iniciado")
    print(f"[*] Interfaces  : {', '.join(args.ifaces)}")
    print(f"[*] Coleta      : {args.collect_window}s por dispositivo")
    print(f"[*] VLAN staging: {STAGING_VLAN} (espera) → VLANs finais após admissão")
    print(f"[*] MACs já conhecidos: {len(ctrl._seen)}")
    print(f"[*] Ctrl-C para parar\n")

    sniffers = []
    for iface in args.ifaces:
        s = AsyncSniffer(iface=iface, prn=ctrl.on_packet, store=False)
        s.start()
        sniffers.append(s)

    try:
        tick = 0
        while True:
            time.sleep(1)
            tick += 1
            if args.report and tick % 30 == 0:
                _print_report(ctrl)
    except KeyboardInterrupt:
        print("\n[*] Parando...")
    finally:
        for s in sniffers:
            try:
                s.stop()
            except Exception:
                pass


if __name__ == "__main__":
    main()
