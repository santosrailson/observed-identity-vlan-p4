"""Cenário 802.1X/RADIUS real, sobre as mesmas portas do switch BMv2.

Três programas conhecidos fazem a autenticação EAP-TLS:

* ``wpa_supplicant`` é o suplicante, na interface do dispositivo (``p4hN``);
* ``hostapd`` é o autenticador, na interface do switch (``p4sN``);
* ``FreeRADIUS`` é o servidor, com usuários e sessões em SQLite.

O ``hostapd`` não programa o BMv2. Quem faz isso é a classe ``Dot1xLab``: quando
o ``hostapd`` autoriza o dispositivo, ela lê a VLAN no Access-Accept e pede à
controladora a mesma entrada (porta, MAC) → VLAN usada pela identidade observada.
Quando a sessão termina, ela pede a retirada.

As chaves e os certificados são gerados a cada execução e ficam em ``/run``.
"""

from __future__ import annotations

import errno
import re
import select
import shutil
import socket
import sqlite3
import struct
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from avaliacao.bmv2.cliente import Controller, lab_signals
from avaliacao.bmv2.sondas import NEW_PORT, OLD_PORT, interface_of, set_link
from controladora.enlace import LinkMonitor
from controladora.mab import signal_pairs, user_name

LAB = Path("/run/dot1x")
CONFIG = Path(__file__).resolve().parent / "radius"
SCHEMA = Path("/etc/freeradius/3.0/mods-config/sql/main/sqlite/schema.sql")
PORTS = (OLD_PORT, NEW_PORT)
PRINCIPAL, VLAN, SECRET = "pc-01@lab.example", 10, "laboratorio"
NAS = "switch-p4"
LEGITIMATE, FORGED = "dispositivo", "clone"
ETH_P_IP, ETH_P_PAE = 0x0800, 0x888E
TUNNEL_PRIVATE_GROUP_ID = 81
# Porta em que o cenário MAB recebe a desconexão pedida pelo operador.
MAB_DAS_PORT = 3799
RADIUS_CODES = {
    1: "Access-Request", 2: "Access-Accept", 3: "Access-Reject", 4: "Accounting-Request", 5: "Accounting-Response",
    11: "Access-Challenge", 40: "Disconnect-Request", 41: "Disconnect-ACK", 42: "Disconnect-NAK",
}  # fmt: skip


@dataclass(frozen=True)
class Message:
    """Uma mensagem EAPOL ou RADIUS vista na interface."""

    moment_ns: int
    port: int
    name: str

    @property
    def protocol(self) -> str:
        return "EAPOL" if self.name.startswith("EAPOL") else "RADIUS"


def das_port(port: int) -> int:
    return 3790 + port


def radius_attributes(packet: bytes) -> dict[int, bytes]:
    attributes: dict[int, bytes] = {}
    offset, end = 20, min(len(packet), int.from_bytes(packet[2:4], "big"))
    while offset + 2 <= end and packet[offset + 1] >= 2:
        kind, size = packet[offset], packet[offset + 1]
        attributes.setdefault(kind, packet[offset + 2 : offset + size])
        offset += size
    return attributes


def tunnel_vlan(attributes: dict[int, bytes]) -> int | None:
    """VLAN do Tunnel-Private-Group-ID, com ou sem o octeto de etiqueta."""

    value = attributes.get(TUNNEL_PRIVATE_GROUP_ID)
    if not value:
        return None
    return int((value[1:] if value[0] <= 0x1F else value).decode())


class ControlSocket:
    """Interface de controle do hostapd e do wpa_supplicant."""

    _counter = 0

    def __init__(self, path: Path) -> None:
        ControlSocket._counter += 1
        self._local = LAB / f"ctl-{ControlSocket._counter}"
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.socket.bind(str(self._local))
        self.socket.settimeout(2)
        self.socket.connect(str(path))

    def command(self, text: str) -> str:
        self.socket.send(text.encode())
        while True:
            reply = self.socket.recv(8192).decode(errors="replace")
            if not reply.startswith("<"):  # os eventos começam com a prioridade
                return reply.strip()

    def close(self) -> None:
        self.socket.close()
        self._local.unlink(missing_ok=True)


class Dot1xLab:
    """Inicia os três programas e liga as sessões do hostapd à controladora."""

    def __init__(self) -> None:
        self.mac = lab_signals()["source_mac"]
        self.controller = Controller()
        self.messages: list[Message] = []
        self.errors: list[str] = []
        self._processes: list[subprocess.Popen[bytes]] = []
        self._stop, self._started = threading.Event(), threading.Event()
        self._nas_ports: dict[int, int] = {}
        self._granted: dict[int, int] = {}

    # Preparação ---------------------------------------------------------

    def __enter__(self) -> "Dot1xLab":
        shutil.rmtree(LAB, ignore_errors=True)
        LAB.mkdir(mode=0o700)
        self._certificates()
        with sqlite3.connect(LAB / "radius.db") as database:
            database.executescript(SCHEMA.read_text(encoding="utf-8"))
            # O FreeRADIUS só devolve atributos de um usuário com ao menos um
            # critério de verificação.
            database.execute(
                "INSERT INTO radcheck (username, attribute, op, value) VALUES (?, 'NAS-Identifier', '==', ?)", (PRINCIPAL, NAS)
            )
            database.executemany(
                "INSERT INTO radreply (username, attribute, op, value) VALUES (?, ?, ':=', ?)",
                [
                    (PRINCIPAL, "Tunnel-Type", "VLAN"),
                    (PRINCIPAL, "Tunnel-Medium-Type", "IEEE-802"),
                    (PRINCIPAL, "Tunnel-Private-Group-Id", str(VLAN)),
                ],
            )
        for port in PORTS:
            # As sondas também usam este MAC. O suplicante usa o da interface.
            subprocess.run(["ip", "link", "set", "dev", interface_of(port), "address", self.mac], check=True)
        try:
            self._start("radiusd", "freeradius", "-f", "-d", str(CONFIG), "-n", "radiusd")
            self._wait(lambda: "Ready to process requests" in self._read("radius.log"), "FreeRADIUS")
            self._register_mab_device()
            for port in PORTS:
                # Um processo por porta. Em um só processo, o hostapd aplica a
                # regra de roaming do Wi-Fi: um MAC visto em outra interface
                # encerra a sessão anterior, antes mesmo de se autenticar.
                self._start(f"hostapd-{port}", "hostapd", str(self._hostapd_config(port)))
                self._start(
                    f"wpa-{port}", "wpa_supplicant", "-D", "wired", "-i", interface_of(port), "-c", str(self._supplicant_config(port))
                )  # fmt: skip
            paths = [LAB / "hostapd" / f"p4s{port}" for port in PORTS] + [LAB / "wpa" / interface_of(port) for port in PORTS]
            self._wait(lambda: all(path.exists() for path in paths), "hostapd e wpa_supplicant")
            self._hostapd = {port: ControlSocket(LAB / "hostapd" / f"p4s{port}") for port in PORTS}
            self._supplicant = {port: ControlSocket(LAB / "wpa" / interface_of(port)) for port in PORTS}
            self._watch = threading.Thread(target=self._loop, daemon=True)
            self._watch.start()
            if not self._started.wait(5):
                raise RuntimeError(f"o autenticador não iniciou: {self.errors}")
            self._enable(False)
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_: object) -> None:
        self._stop.set()
        if hasattr(self, "_watch"):
            self._watch.join(timeout=5)
        for process in reversed(self._processes):
            process.terminate()
        for process in self._processes:
            process.wait(timeout=10)
        self.controller.close()

    def _register_mab_device(self) -> None:
        """Cadastra o mesmo dispositivo para o MAB, com os sinais da coleta DHCP."""

        user, signals = user_name(self.mac), lab_signals()
        checks = [("NAS-Identifier", "==", NAS)]
        checks += [("Cisco-AVPair", "==", pair) for pair in signal_pairs(signals["dhcp_fingerprint"], signals["manufacturer"])]
        checks += [("Auth-Type", ":=", "Accept")]
        with sqlite3.connect(LAB / "radius.db", timeout=5) as database:
            database.executemany("INSERT INTO radcheck (username, attribute, op, value) VALUES (?, ?, ?, ?)", [(user, *check) for check in checks])
            database.execute(
                "INSERT INTO radreply (username, attribute, op, value) VALUES (?, 'Tunnel-Private-Group-Id', ':=', ?)", (user, str(VLAN))
            )

    def _enable(self, enabled: bool) -> None:
        # Fora dos casos 802.1X, o hostapd não deve reagir ao tráfego das portas.
        for port in PORTS:
            command = "ENABLE" if enabled else "DISABLE"
            if self._hostapd[port].command(command) != "OK":
                raise RuntimeError(f"o hostapd recusou {command}")

    def _start(self, name: str, *command: str) -> None:
        with (LAB / f"{name}.out").open("wb") as output:
            self._processes.append(subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT))

    def _read(self, name: str) -> str:
        path = LAB / name
        return path.read_text(errors="replace") if path.exists() else ""

    def _wait(self, condition, what: str, timeout_s: float = 10.0) -> None:
        deadline = time.monotonic() + timeout_s
        while not condition():
            if time.monotonic() > deadline or any(process.poll() is not None for process in self._processes):
                logs = "\n".join(path.read_text(errors="replace")[-1500:] for path in sorted(LAB.glob("*.out")))
                raise RuntimeError(f"{what} não respondeu como esperado\n{logs}\n{self._read('radius.log')[-1500:]}")
            time.sleep(0.005)

    def _certificates(self) -> None:
        def openssl(*arguments: str) -> None:
            subprocess.run(["openssl", *arguments], check=True, capture_output=True, cwd=LAB, umask=0o077)

        new_key = ("-newkey", "rsa:2048", "-nodes", "-sha256")
        for authority in ("ca", "outra-ca"):
            openssl("req", "-x509", *new_key, "-days", "30", "-keyout", f"{authority}.key", "-out", f"{authority}.pem", "-subj", f"/CN={authority}")
        # O clone copia o nome do dispositivo, mas não a chave. O certificado
        # dele vem de uma autoridade que o servidor não reconhece.
        for name, subject, authority in (
            ("servidor", "radius.lab.example", "ca"), (LEGITIMATE, PRINCIPAL, "ca"), (FORGED, PRINCIPAL, "outra-ca"),
        ):  # fmt: skip
            openssl("req", *new_key, "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={subject}")
            openssl(
                "x509", "-req", "-days", "30", "-in", f"{name}.csr", "-CA", f"{authority}.pem", "-CAkey", f"{authority}.key",
                "-CAcreateserial", "-out", f"{name}.pem",
            )  # fmt: skip

    def _hostapd_config(self, port: int) -> Path:
        path = LAB / f"hostapd-{port}.conf"
        path.write_text(
            f"""interface=p4s{port}
driver=wired
ieee8021x=1
use_pae_group_addr=1
eapol_version=2
eap_reauth_period=0
ctrl_interface={LAB}/hostapd
own_ip_addr=127.0.0.1
nas_identifier={NAS}
radius_auth_req_attr=5:d:{port}
radius_acct_req_attr=5:d:{port}
auth_server_addr=127.0.0.1
auth_server_port=1812
auth_server_shared_secret={SECRET}
acct_server_addr=127.0.0.1
acct_server_port=1813
acct_server_shared_secret={SECRET}
radius_das_port={das_port(port)}
radius_das_client=127.0.0.1 {SECRET}
"""
        )
        return path

    def _supplicant_config(self, port: int) -> Path:
        networks = "".join(
            f"""network={{
    disabled=1
    key_mgmt=IEEE8021X
    eapol_flags=0
    eap=TLS
    identity="{PRINCIPAL}"
    ca_cert="{LAB}/ca.pem"
    client_cert="{LAB}/{credential}.pem"
    private_key="{LAB}/{credential}.key"
}}
"""
            for credential in (LEGITIMATE, FORGED)
        )
        path = LAB / f"wpa-{port}.conf"
        path.write_text(f"ctrl_interface={LAB}/wpa\nap_scan=0\n{networks}")
        return path

    # Autenticador -------------------------------------------------------

    def _loop(self) -> None:
        try:
            self._serve()
        except Exception as exc:  # o teste principal precisa saber da falha
            self.errors.append(f"{type(exc).__name__}: {exc}")

    def _serve(self) -> None:
        controller = Controller()
        monitor = LinkMonitor({f"p4s{port}": port for port in PORTS})
        eapol = {}
        for port in PORTS:
            for name in (interface_of(port), f"p4s{port}"):
                # Um soquete em cada ponta recebe uma direção, sem repetição.
                capture = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_PAE))
                capture.bind((name, ETH_P_PAE))
                eapol[capture] = port
        radius = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_IP))
        radius.bind(("lo", ETH_P_IP))
        radius.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
        events = {port: ControlSocket(LAB / "hostapd" / f"p4s{port}") for port in PORTS}
        for control in events.values():
            if control.command("ATTACH") != "OK":
                raise RuntimeError("o hostapd recusou o registro de eventos")
        self._started.set()
        everything = [monitor, radius, *eapol, *(control.socket for control in events.values())]
        while not self._stop.is_set():
            ready = select.select(everything, [], [], 0.1)[0]
            for port in monitor.ports_down():
                # O switch encerra a sessão da porta que perdeu o enlace. A
                # controladora retira a entrada pelo próprio evento do kernel.
                events[port].socket.send(f"DEAUTHENTICATE {self.mac} tx=0".encode())
            for capture in eapol:
                if capture not in ready:
                    continue
                try:
                    self._on_eapol(capture.recv(2048), eapol[capture])
                except OSError as exc:
                    if exc.errno != errno.ENETDOWN:  # enlace derrubado pelo teste
                        raise
            # O Access-Accept é lido antes do aviso do hostapd que ele causou.
            while select.select([radius], [], [], 0)[0]:
                self._on_ip(radius.recv(65_535))
            for port, control in events.items():
                if control.socket not in ready:
                    continue
                event = control.socket.recv(4096).decode(errors="replace")
                if f"AP-STA-CONNECTED {self.mac}" in event:
                    controller.call("authorize", port=port, source_mac=self.mac, vlan=self._granted.pop(port))
                elif f"AP-STA-DISCONNECTED {self.mac}" in event:
                    controller.call("deauthorize", port=port, source_mac=self.mac)

    def _on_eapol(self, frame: bytes, port: int) -> None:
        moment = time.monotonic_ns()
        kind = {0: "EAPOL-EAP", 1: "EAPOL-Start", 2: "EAPOL-Logoff"}.get(frame[15], f"EAPOL-{frame[15]}")
        self.messages.append(Message(moment, port, kind))

    def _on_ip(self, packet: bytes) -> None:
        moment = time.monotonic_ns()
        header = (packet[0] & 0xF) * 4
        if packet[9] != socket.IPPROTO_UDP or len(packet) < header + 28:
            return
        source, destination = struct.unpack_from("!HH", packet, header)
        data = packet[header + 8 :]
        services = {1812, 1813}
        if not {source, destination} & (services | {MAB_DAS_PORT} | {das_port(port) for port in PORTS}):
            return
        attributes = radius_attributes(data)
        if destination in services:
            # O hostapd usa um soquete por porta do switch: o NAS-Port do
            # pedido identifica também as respostas.
            self._nas_ports[source] = int.from_bytes(attributes[5], "big")
        if {source, destination} & services:
            port = self._nas_ports.get(source if destination in services else destination, 0)
        else:
            # Desconexão: a porta efêmera do operador pode repetir a de uma
            # autenticação antiga, então só a porta de serviço identifica.
            port = next((port for port in PORTS if das_port(port) in (source, destination)), 0)
        name = RADIUS_CODES.get(data[0], f"código {data[0]}")
        if name == "Access-Accept":
            vlan = tunnel_vlan(attributes)
            if vlan is None:
                raise RuntimeError("o Access-Accept não trouxe a VLAN")
            self._granted[port] = vlan
        self.messages.append(Message(moment, port, name))

    # Operações dos casos --------------------------------------------------

    def check(self) -> None:
        if self.errors:
            raise RuntimeError(f"autenticador: {self.errors[0]}")

    def wait_message(self, port: int, name: str, since: int = 0, timeout_s: float = 5.0) -> Message:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            self.check()
            for message in self.messages[since:]:
                if message.port == port and message.name == name:
                    return message
            time.sleep(0.001)
        seen = [f"{message.port}:{message.name}" for message in self.messages[since:]]
        raise TimeoutError(f"porta {port}: {name} não foi visto em {seen}")

    def connect(self, port: int, credential: str) -> None:
        """Pede uma autenticação nova com a credencial indicada."""

        self.leave(port)
        network = (LEGITIMATE, FORGED).index(credential)
        if self._supplicant[port].command(f"SELECT_NETWORK {network}") != "OK":
            raise RuntimeError("o suplicante recusou a rede")

    def leave(self, port: int) -> None:
        """O dispositivo não está mais nesta porta."""

        self._supplicant[port].command("DISCONNECT")

    def authorized_ports(self) -> list[int]:
        return [lease["port"] for lease in self.controller.call("state")["leases"]]

    def wait_authorized(self, ports: list[int], timeout_s: float = 5.0) -> None:
        deadline = time.monotonic() + timeout_s
        while self.authorized_ports() != ports:
            self.check()
            if time.monotonic() > deadline:
                raise TimeoutError(f"portas autorizadas: {self.authorized_ports()}, esperado: {ports}")
            time.sleep(0.002)

    def revoke(self) -> None:
        """Ação do operador: bloqueia o usuário e desconecta a sessão ativa."""

        with sqlite3.connect(LAB / "radius.db", timeout=5) as database:
            database.execute(
                "INSERT INTO radcheck (username, attribute, op, value) VALUES (?, 'Auth-Type', ':=', 'Reject')", (PRINCIPAL,)
            )
        subprocess.run(
            ["radclient", "-q", f"127.0.0.1:{das_port(OLD_PORT)}", "disconnect", SECRET],
            input=f'User-Name = "{PRINCIPAL}"\nCalling-Station-Id = "{self.mac.replace(":", "-")}"\n'.encode(),
            check=True,
            capture_output=True,
        )

    def revoke_mab(self) -> None:
        """Ação do operador no cenário MAB: bloqueia o MAC e desconecta a sessão."""

        self._set_mab_authentication("Reject")
        subprocess.run(
            ["radclient", "-q", f"127.0.0.1:{MAB_DAS_PORT}", "disconnect", SECRET],
            input=f'User-Name = "{user_name(self.mac)}"\nCalling-Station-Id = "{self.mac.replace(":", "-")}"\n'.encode(),
            check=True,
            capture_output=True,
        )

    def restore_mab(self) -> None:
        self._set_mab_authentication("Accept")

    def _set_mab_authentication(self, value: str) -> None:
        with sqlite3.connect(LAB / "radius.db", timeout=5) as database:
            database.execute("UPDATE radcheck SET value = ? WHERE attribute = 'Auth-Type' AND username = ?", (value, user_name(self.mac)))

    def prepare(self) -> None:
        """Estado inicial: dispositivo legítimo autenticado na porta antiga."""

        self.controller.call("reset", admission="external")
        self._enable(True)
        self.connect(OLD_PORT, LEGITIMATE)
        self.wait_authorized([OLD_PORT])
        # A preparação termina quando o início da sessão está registrado.
        time.sleep(0.05)
        self.check()

    def release(self) -> None:
        """Encerra as sessões e desfaz a revogação, para o caso seguinte."""

        for port in PORTS:
            set_link(port, True)
            self.leave(port)
        # Desligar a interface descarta também o período de espera que o
        # hostapd impõe depois de uma recusa.
        self._enable(False)
        with sqlite3.connect(LAB / "radius.db", timeout=5) as database:
            database.execute("DELETE FROM radcheck WHERE attribute = 'Auth-Type' AND username = ?", (PRINCIPAL,))
        time.sleep(0.05)  # avisos das sessões encerradas acima
        self.check()

    def count(self, since: int, until: int | None = None, *, port: int | None = None) -> dict[str, int]:
        selected = [message for message in self.messages[since:until] if port is None or message.port == port]
        return {
            "mensagens_eapol": sum(message.protocol == "EAPOL" for message in selected),
            "mensagens_radius": sum(message.protocol == "RADIUS" for message in selected),
        }


def versions() -> dict[str, str]:
    """Versões dos programas usados na coleta."""

    found = {}
    for name, command in (("FreeRADIUS", "freeradius"), ("hostapd", "hostapd"), ("wpa_supplicant", "wpa_supplicant")):
        output = subprocess.run([command, "-v"], capture_output=True, text=True)
        match = re.search(r"(?:Version |v)(\d+(?:\.\d+)+)", output.stdout + output.stderr)
        found[name] = match.group(1) if match else "desconhecida"
    return found

