#!/usr/bin/env python3
"""Adaptador legado para a segmentação por identidade criptográfica.

O nome ``ColorlessEngine`` é mantido como identificador de compatibilidade.

Ele usa HMAC-SHA256 real e o ``TemporalRFTrainer`` copiado do PoC para validar
as regras de admissão. A simulação representa a semântica da pipeline D2:

* token de 64 bits + epoch para identidade;
* RF com 13 features, destilado a regras de árvore de decisão P4;
* limiar temporal que leva a uma escrita autônoma de ``quarantine_state``;
* identidade independente da porta física.

Não substitui um benchmark de throughput BMv2. Os eventos expõem explicitamente
o tempo de observação D2 e o tempo de enforcement após o limiar ser alcançado.
"""
from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

import numpy as np

from ml.rf_trainer import ALL_FEATURES, CLASS_NAMES, TemporalRFTrainer, _derive_features


QUARANTINE_VLAN = 999
OBSERVATION_WINDOW_MS = 60_000  # espelha WINDOW_DURATION_US = 60_000_000 no P4 D2
_TRAINER: Optional[TemporalRFTrainer] = None


@dataclass(frozen=True)
class Identity:
    mac: str
    identity_id: int
    intended_class: str
    vlan: int
    token: int
    epoch: int


def _trainer() -> TemporalRFTrainer:
    global _TRAINER
    if _TRAINER is None:
        _TRAINER = TemporalRFTrainer.bootstrap()
    return _TRAINER


def normalize_mac(mac: str) -> str:
    mac = mac.lower()
    if len(mac.split(":")) != 6:
        raise ValueError("MAC inválido")
    int(mac.replace(":", ""), 16)
    return mac


def class_vlan(device_class: str) -> int:
    return {"pc": 10, "iot": 20, "printer": 30}.get(device_class, QUARANTINE_VLAN)


class ColorlessEngine:
    """Modelo de estado mínimo, compatível com as premissas da pipeline P4."""

    def __init__(self, master_key: bytes = b"colorless-lab-key-v1") -> None:
        self.master_key = master_key
        self.epoch = 7
        self._identities: Dict[str, Identity] = {}
        self._tokens: Dict[Tuple[int, int], Identity] = {}
        self.port_of_identity: Dict[int, int] = {}
        self.quarantine: Dict[int, bool] = {}

    def _token(self, mac: str, epoch: int) -> int:
        payload = normalize_mac(mac).encode("ascii") + b"|" + str(epoch).encode("ascii")
        return int.from_bytes(hmac.new(self.master_key, payload, hashlib.sha256).digest()[:8], "big")

    def enroll(self, mac: str, intended_class: str, identity_id: Optional[int] = None) -> Identity:
        mac = normalize_mac(mac)
        if intended_class not in ("pc", "iot", "printer"):
            raise ValueError("classe deve ser pc, iot ou printer")
        existing = self._identities.get(mac)
        if existing:
            return existing
        identity_id = identity_id or len(self._identities) + 1
        ident = Identity(mac, identity_id, intended_class, class_vlan(intended_class),
                         self._token(mac, self.epoch), self.epoch)
        self._identities[mac] = ident
        # A tabela P4 D2 é token+epoch; ela não confere MAC de origem.
        self._tokens[(ident.token, ident.epoch)] = ident
        self.quarantine[ident.identity_id] = False
        return ident

    def validate_token(self, token: int, epoch: int) -> Optional[Identity]:
        return self._tokens.get((token, epoch))

    def classify(self, raw: Dict[str, float]) -> tuple[str, float, bool]:
        trainer = _trainer()
        derived = _derive_features(raw)
        vector = np.array([[derived[name] for name in ALL_FEATURES]], dtype=np.float64)
        probabilities = trainer._rf.predict_proba(vector)[0]  # RF é treinado por bootstrap acima.
        index = int(np.argmax(probabilities))
        class_id = int(trainer._rf.classes_[index])
        return CLASS_NAMES[class_id], float(probabilities[index]), True

    def admit_from_profile(self, mac: str, intended_class: str, raw: Dict[str, float]) -> dict:
        predicted, confidence, compiled = self.classify(raw)
        if predicted != intended_class:
            return {"admitted": False, "reason": f"RF={predicted}; esperado={intended_class}",
                    "rf_class": predicted, "rf_confidence": confidence, "rf_compiled_to_dt": compiled}
        ident = self.enroll(mac, intended_class)
        return {"admitted": True, "identity": ident, "rf_class": predicted,
                "rf_confidence": confidence, "rf_compiled_to_dt": compiled}

    def move(self, identity: Identity, new_port: int) -> bool:
        if self.quarantine.get(identity.identity_id):
            return False
        self.port_of_identity[identity.identity_id] = new_port
        return self.validate_token(identity.token, identity.epoch) == identity

    def trigger_d2_quarantine(self, identity: Identity, raw: Dict[str, float],
                              threshold_fanout: int = 50, threshold_syn: int = 100) -> dict:
        # Esta condição é a mesma decisão de limiar presente no P4 D2 após a
        # janela temporal se fechar; não há ida ao controlador.
        exceeded = raw.get("fanout", 0) > threshold_fanout or raw.get("syn_total", 0) > threshold_syn
        if exceeded:
            self.quarantine[identity.identity_id] = True
        return {"quarantined": exceeded, "vlan": QUARANTINE_VLAN if exceeded else identity.vlan,
                "threshold_fanout": threshold_fanout, "threshold_syn": threshold_syn}

    def unauthenticated_outcome(self, token: int, epoch: int) -> dict:
        ident = self.validate_token(token, epoch)
        if ident is None:
            return {"blocked_from_production": True, "assigned_vlan": QUARANTINE_VLAN,
                    "reason": "token/epoch ausente ou inválido"}
        return {"blocked_from_production": self.quarantine.get(ident.identity_id, False),
                "assigned_vlan": QUARANTINE_VLAN if self.quarantine.get(ident.identity_id, False) else ident.vlan,
                "reason": "token válido"}


def profile_for(device_class: str) -> Dict[str, float]:
    """Perfis sintéticos documentados, compatíveis com o bootstrap temporal."""
    if device_class == "pc":
        return {"pkts": 500, "bytes_total": 400_000, "syn_total": 3, "fanout": 40,
                "elapsed_us": 60_000_000, "window_count": 500,
                "elapsed_since_quarantine_check": 0, "window_completions": 1}
    if device_class == "iot":
        return {"pkts": 30, "bytes_total": 3_600, "syn_total": 0, "fanout": 1,
                "elapsed_us": 60_000_000, "window_count": 30,
                "elapsed_since_quarantine_check": 0, "window_completions": 1}
    if device_class == "printer":
        return {"pkts": 100, "bytes_total": 140_000, "syn_total": 0, "fanout": 3,
                "elapsed_us": 60_000_000, "window_count": 100,
                "elapsed_since_quarantine_check": 0, "window_completions": 1}
    if device_class == "suspect":
        return {"pkts": 5_000, "bytes_total": 300_000, "syn_total": 4_000, "fanout": 500,
                "elapsed_us": 60_000_000, "window_count": 5_000,
                "elapsed_since_quarantine_check": 0, "window_completions": 1}
    raise ValueError(device_class)
