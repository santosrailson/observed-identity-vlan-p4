from __future__ import annotations

import base64
import os
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote
from unittest.mock import patch

from fastapi.testclient import TestClient

from controladora.painel.app import create_app
from controladora.painel.security import SecuritySettings, SessionManager
from controladora.painel.service import ControllerSettings


class ControllerWebIntegrationTests(unittest.TestCase):
    SERVER_KEY = b"controller-web-test-secret-that-never-enters-the-browser"

    def _app(self, database: Path, *, password: str | None = None, demo: bool = False):
        settings = ControllerSettings(
            database_path=database,
            p4runtime_address="127.0.0.1:1",
            lease_ttl_s=300,
            bootstrap_demo_inventory=demo,
        )
        sessions = SessionManager(
            SecuritySettings(
                admin_password=password,
                session_secret="s" * 48,
            )
        )
        return create_app(settings, session_manager=sessions)

    @staticmethod
    def _enrollment_payload() -> dict[str, object]:
        return {
            "device_class": "printer",
            "vlan": 30,
            "source_mac": "02:00:00:00:30:01",
            "dhcp_fingerprint": "1,3,6,15,31,33,43,44",
            "manufacturer": "office-printer",
            "traffic_profile": "periodic-printing",
        }

    @classmethod
    def _observation_payload(cls, port: int) -> dict[str, object]:
        enrollment = cls._enrollment_payload()
        return {
            "port": port,
            "source_mac": enrollment["source_mac"],
            "dhcp_fingerprint": enrollment["dhcp_fingerprint"],
            "manufacturer": enrollment["manufacturer"],
            "traffic_profile": enrollment["traffic_profile"],
        }

    @staticmethod
    def _unknown_observation_payload(port: int = 7) -> dict[str, object]:
        return {
            "port": port,
            "source_mac": "02:00:00:00:40:07",
            "dhcp_fingerprint": "1,3,6,15,42,121",
            "manufacturer": "acme-environment-sensor",
            "traffic_profile": "periodic-sensor",
        }

    def test_local_dashboard_enrolls_observes_and_contains_duplicate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="controller-web-") as directory:
            database = Path(directory) / "private" / "controller.sqlite3"
            encoded_key = base64.b64encode(self.SERVER_KEY).decode("ascii")
            with patch.dict(os.environ, {"CONTROLADORA_SERVER_KEY": encoded_key}, clear=False), TestClient(self._app(database)) as client:
                page = client.get("/")
                self.assertEqual(page.status_code, 200)
                self.assertIn("Segmentação de VLANs por Identidade Observada em P4", page.text)
                self.assertIn("/static/app.css", page.text)
                self.assertEqual(client.get("/static/favicon.svg").status_code, 200)
                initial = client.get("/api/dashboard")
                self.assertEqual(initial.status_code, 200)
                self.assertEqual(initial.json()["stats"]["approved_assets"], 0)
                self.assertIn("Content-Security-Policy", initial.headers)
                self.assertEqual(initial.headers["X-Frame-Options"], "DENY")

                enrollment = client.post("/api/inventory", json=self._enrollment_payload())
                self.assertEqual(enrollment.status_code, 201)
                profile = enrollment.json()
                self.assertTrue(profile["fingerprint_tag"].startswith("ft:v1:"))
                self.assertNotIn("record_uuid", enrollment.text)
                self.assertNotIn(encoded_key, enrollment.text)

                observed = client.post("/api/observations", json=self._observation_payload(1))
                self.assertEqual(observed.status_code, 200)
                self.assertTrue(observed.json()["accepted"])
                self.assertEqual(observed.json()["assigned_vlan"], 30)

                duplicate = client.post("/api/observations", json=self._observation_payload(3))
                self.assertEqual(duplicate.status_code, 200)
                self.assertFalse(duplicate.json()["accepted"])
                self.assertEqual(duplicate.json()["failure_reason"], "duplicate_fingerprint_tag_active_on_multiple_ports")

                events = client.get("/api/events").json()
                self.assertEqual(len(events["conflicts"]), 1)
                conflict = events["conflicts"][0]
                self.assertEqual(conflict["ports"], [1, 3])
                resolved = client.post(f"/api/conflicts/{quote(conflict['conflict_id'], safe='')}/resolve", json={})
                self.assertEqual(resolved.status_code, 200)
                self.assertTrue(resolved.json()["resolved"])

    def test_history_refuses_only_the_clone_and_is_visible_in_the_panel(self) -> None:
        with tempfile.TemporaryDirectory(prefix="controller-web-history-") as directory:
            encoded_key = base64.b64encode(self.SERVER_KEY).decode("ascii")
            app = self._app(Path(directory) / "controller.sqlite3")
            with patch.dict(os.environ, {"CONTROLADORA_SERVER_KEY": encoded_key}, clear=False), TestClient(app) as client:
                client.post("/api/inventory", json=self._enrollment_payload())
                self.assertTrue(client.post("/api/observations", json=self._observation_payload(1)).json()["accepted"])
                client.app.state.controller_service._engine.minimum_history_ns = 1
                clone = client.post("/api/observations", json=self._observation_payload(3)).json()
                self.assertEqual((clone["accepted"], clone["failure_reason"]), (False, "clone_refused_by_port_history"))
                events = client.get("/api/events").json()
                self.assertEqual(events["conflicts"], [])
                self.assertEqual(events["history"][0]["event_type"], "clone_refused")
                self.assertEqual([(item["port"], item["end_reason"]) for item in events["connections"]], [(1, None)])

    def test_provisional_access_is_shown_and_released_by_the_operator(self) -> None:
        with tempfile.TemporaryDirectory(prefix="controller-web-provisional-") as directory:
            encoded_key = base64.b64encode(self.SERVER_KEY).decode("ascii")
            app = self._app(Path(directory) / "controller.sqlite3")
            with patch.dict(os.environ, {"CONTROLADORA_SERVER_KEY": encoded_key}, clear=False), TestClient(app) as client:
                client.post("/api/inventory", json=self._enrollment_payload())
                client.app.state.controller_service._engine.minimum_history_ns = 1
                client.post("/api/observations", json=self._observation_payload(1))
                client.post("/api/link-down", json={"port": 1})
                moved = client.post("/api/observations", json=self._observation_payload(3)).json()
                self.assertEqual((moved["accepted"], moved["access"]), (True, "provisional"))
                lease = client.get("/api/leases").json()["leases"][0]
                self.assertEqual((lease["port"], lease["access"]), (3, "provisional"))
                approve = f"/api/leases/{quote(lease['fingerprint_tag'], safe='')}/approve"
                self.assertEqual(client.post(approve, json={}).json()["port"], 3)
                self.assertEqual(client.get("/api/leases").json()["leases"][0]["access"], "full")
                self.assertEqual(client.post(approve, json={}).status_code, 409)
                self.assertEqual(client.get("/api/events").json()["history"][0]["event_type"], "access_released")

    def test_status_change_revokes_lease_without_private_identifier(self) -> None:
        with tempfile.TemporaryDirectory(prefix="controller-web-status-") as directory:
            database = Path(directory) / "controller.sqlite3"
            encoded_key = base64.b64encode(self.SERVER_KEY).decode("ascii")
            with patch.dict(os.environ, {"CONTROLADORA_SERVER_KEY": encoded_key}, clear=False), TestClient(self._app(database)) as client:
                profile = client.post("/api/inventory", json=self._enrollment_payload()).json()
                accepted = client.post("/api/observations", json=self._observation_payload(2))
                self.assertTrue(accepted.json()["accepted"])
                changed = client.patch(
                    f"/api/inventory/{quote(profile['fingerprint_tag'], safe='')}",
                    json={"status": "suspended"},
                )
                self.assertEqual(changed.status_code, 200)
                self.assertEqual(changed.json()["enforcement"]["removed_leases"], 1)
                self.assertEqual(client.get("/api/leases").json()["leases"], [])
                inventory = client.get("/api/inventory").json()["profiles"][0]
                self.assertEqual(inventory["status"], "suspended")
                self.assertNotIn("record_uuid", inventory)

    def test_unknown_device_is_visible_pending_until_operator_approves(self) -> None:
        """A demonstração preserva o desconhecido em quarentena, sem autoaprovação."""

        with tempfile.TemporaryDirectory(prefix="controller-web-pending-") as directory:
            database = Path(directory) / "controller.sqlite3"
            # ``--demo`` pode ser apresentado sem configurar uma chave externa;
            # a chave didática nunca é devolvida pela API ou pelo HTML.
            with patch.dict(os.environ, {"CONTROLADORA_SERVER_KEY": ""}, clear=False), TestClient(self._app(database, demo=True)) as client:
                page = client.get("/")
                self.assertIn('id="pending-panel"', page.text)
                self.assertIn('id="pending-approval-dialog"', page.text)

                observation = client.post("/api/observations", json=self._unknown_observation_payload())
                self.assertEqual(observation.status_code, 200)
                self.assertFalse(observation.json()["accepted"])
                self.assertEqual(observation.json()["action"], "quarantine")
                pending_id = observation.json()["pending_observation"]["pending_observation_id"]

                pending = client.get("/api/pending-observations")
                self.assertEqual(pending.status_code, 200)
                self.assertEqual(len(pending.json()["pending_observations"]), 1)
                self.assertEqual(pending.json()["pending_observations"][0]["port"], 7)
                self.assertEqual(pending.json()["pending_observations"][0]["source_mac"], "02:00:00:00:40:07")
                self.assertEqual(client.get("/api/dashboard").json()["stats"]["pending_approval"], 1)

                approved = client.post(
                    f"/api/pending-observations/{quote(pending_id, safe='')}/approve",
                    json={"device_class": "iot", "vlan": 40},
                )
                self.assertEqual(approved.status_code, 200)
                self.assertTrue(approved.json()["accepted"])
                self.assertEqual(approved.json()["assigned_vlan"], 40)
                self.assertEqual(approved.json()["profile"]["device_class"], "iot")
                self.assertEqual(client.get("/api/pending-observations").json()["pending_observations"], [])
                dashboard = client.get("/api/dashboard").json()
                self.assertEqual(dashboard["stats"]["pending_approval"], 0)
                self.assertTrue(any(lease["port"] == 7 and lease["vlan"] == 40 for lease in dashboard["leases"]))

    def test_switch_simulator_uses_the_same_controller_state(self) -> None:
        """Conectar, mover e clonar no switch virtual usa as regras reais."""

        with tempfile.TemporaryDirectory(prefix="controller-web-switch-") as directory:
            database = Path(directory) / "controller.sqlite3"
            encoded_key = base64.b64encode(self.SERVER_KEY).decode("ascii")
            with patch.dict(os.environ, {"CONTROLADORA_SERVER_KEY": encoded_key}, clear=False), TestClient(self._app(database)) as client:
                simulator_page = client.get("/switch-simulator")
                self.assertEqual(simulator_page.status_code, 200)
                self.assertIn("Switch de acesso virtual", simulator_page.text)
                self.assertIn("/static/switch.js", simulator_page.text)
                self.assertIn('id="switch-model"', simulator_page.text)

                enrolled = client.post("/api/inventory", json=self._enrollment_payload())
                self.assertEqual(enrolled.status_code, 201)
                first = client.post("/api/simulator/connect", json=self._observation_payload(1))
                self.assertEqual(first.status_code, 200)
                self.assertTrue(first.json()["accepted"])
                dashboard_after_connect = client.get("/api/dashboard").json()
                self.assertEqual(dashboard_after_connect["simulator"]["summary"]["active_leases"], 1)
                self.assertEqual(dashboard_after_connect["simulator"]["summary"]["free_ports"], 23)
                first_snapshot = client.get("/api/simulator/switch").json()
                self.assertEqual(len(first_snapshot["ports"]), 24)
                self.assertEqual([trunk["port"] for trunk in first_snapshot["switch"]["trunk_ports"]], [25, 26])
                port_one = next(port for port in first_snapshot["ports"] if port["port"] == 1)
                self.assertEqual(port_one["state"], "lease")
                self.assertEqual(port_one["connection"]["retention"], "link_down")
                self.assertIsNone(port_one["connection"]["ttl_seconds"])
                self.assertTrue(any(profile["active_ports"] == [1] for profile in first_snapshot["known_profiles"]))
                self.assertNotIn("record_uuid", str(first_snapshot))

                service = client.app.state.controller_service
                for lease in service._engine.leases.values():
                    lease["expires_ns"] = 0
                after_ttl = client.get("/api/simulator/switch").json()
                self.assertEqual(next(port for port in after_ttl["ports"] if port["port"] == 1)["state"], "lease")

                moved = client.post("/api/simulator/move", json={"source_port": 1, "target_port": 2})
                self.assertEqual(moved.status_code, 200)
                self.assertTrue(moved.json()["accepted"])
                self.assertEqual(moved.json()["simulator_operation"], "move")
                moved_snapshot = client.get("/api/simulator/switch").json()
                self.assertEqual(next(port for port in moved_snapshot["ports"] if port["port"] == 1)["state"], "free")
                self.assertEqual(next(port for port in moved_snapshot["ports"] if port["port"] == 2)["state"], "lease")

                clone = client.post("/api/simulator/connect", json=self._observation_payload(3))
                self.assertEqual(clone.status_code, 200)
                self.assertFalse(clone.json()["accepted"])
                self.assertEqual(clone.json()["failure_reason"], "duplicate_fingerprint_tag_active_on_multiple_ports")
                blocked_snapshot = client.get("/api/simulator/switch").json()
                self.assertEqual(next(port for port in blocked_snapshot["ports"] if port["port"] == 2)["state"], "blocked")
                self.assertEqual(next(port for port in blocked_snapshot["ports"] if port["port"] == 3)["state"], "blocked")

                unknown = client.post("/api/simulator/connect", json=self._unknown_observation_payload(4))
                self.assertEqual(unknown.status_code, 200)
                self.assertFalse(unknown.json()["accepted"])
                pending_snapshot = client.get("/api/simulator/switch").json()
                self.assertEqual(next(port for port in pending_snapshot["ports"] if port["port"] == 4)["state"], "pending")

                pending_move = client.post("/api/simulator/move", json={"source_port": 4, "target_port": 5})
                self.assertEqual(pending_move.status_code, 200)
                self.assertFalse(pending_move.json()["accepted"])
                self.assertEqual(pending_move.json()["simulator_operation"], "move_pending")
                pending_disconnect = client.post("/api/simulator/ports/5/disconnect", json={})
                self.assertEqual(pending_disconnect.status_code, 200)
                self.assertTrue(pending_disconnect.json()["dismissed_pending_observation"])
                final_snapshot = client.get("/api/simulator/switch").json()
                self.assertEqual(next(port for port in final_snapshot["ports"] if port["port"] == 5)["state"], "free")

                unknown_to_approve = client.post("/api/simulator/connect", json=self._unknown_observation_payload(6))
                self.assertEqual(unknown_to_approve.status_code, 200)
                pending_id = unknown_to_approve.json()["pending_observation"]["pending_observation_id"]
                approved = client.post(
                    f"/api/pending-observations/{quote(pending_id, safe='')}/approve",
                    json={"device_class": "iot", "vlan": 40},
                )
                self.assertEqual(approved.status_code, 200)
                approved_snapshot = client.get("/api/simulator/switch").json()
                port_six = next(port for port in approved_snapshot["ports"] if port["port"] == 6)
                self.assertEqual(port_six["state"], "lease")
                self.assertEqual(port_six["connection"]["retention"], "link_down")

    def test_password_mode_requires_session_and_csrf_for_write(self) -> None:
        with tempfile.TemporaryDirectory(prefix="controller-web-auth-") as directory:
            app = self._app(Path(directory) / "controller.sqlite3", password="operator-password")
            with TestClient(app) as client:
                self.assertEqual(client.get("/api/dashboard").status_code, 401)
                self.assertEqual(client.post("/api/session", json={"password": "wrong"}).status_code, 401)
                login = client.post("/api/session", json={"password": "operator-password"})
                self.assertEqual(login.status_code, 200)
                self.assertIn("csrf_token", login.json())
                without_csrf = client.post("/api/link-down", json={"port": 1})
                self.assertEqual(without_csrf.status_code, 403)
                with_csrf = client.post(
                    "/api/link-down",
                    json={"port": 1},
                    headers={"X-CSRF-Token": login.json()["csrf_token"]},
                )
                self.assertEqual(with_csrf.status_code, 200)


if __name__ == "__main__":
    unittest.main()
