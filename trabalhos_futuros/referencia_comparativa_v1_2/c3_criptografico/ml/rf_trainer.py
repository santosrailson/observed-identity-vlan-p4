#!/usr/bin/env python3
"""ml/rf_trainer.py — D2: Temporal Random Forest trainer for in-network ML.

TemporalRFTrainer extends the original decision-tree approach with:

  13 features per identity:
    Raw (4):     pkts, bytes_total, syn_total, fanout
    Derived (5): bytes_per_pkt, syn_ratio, fanout_per_pkt,
                 bytes_per_sec, pkts_per_sec
    Temporal (4): elapsed_us, window_count, elapsed_since_quarantine_check,
                  window_completions

  The classifier is compiled to range entries for behavior_classifier
  (same table as the original DT, but now trained on a richer feature set).
  Since the P4 data plane only exposes the original 4 raw features as match
  keys, derived and temporal features are used only at training time to build
  better leaf boundaries on the 4 raw keys.

  Threshold computation:
    For each class the trainer computes per-class quantile thresholds for
    fanout and syn_total.  The 95th-percentile of legitimate traffic becomes
    the autonomous-quarantine threshold installed in the data plane.

  Incremental update:
    update(snapshot) appends new samples from BMv2 register snapshots,
    retrains when the buffer reaches MIN_SAMPLES, saves a versioned snapshot
    to ml/models/, and returns the compiled leaf rules + thresholds.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np

try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.tree import DecisionTreeClassifier
except ImportError:
    raise SystemExit("pip3 install scikit-learn numpy")

PROJECT_DIR = Path(__file__).resolve().parent.parent
MODELS_DIR  = PROJECT_DIR / "ml" / "models"

# Raw features exposed by the P4 data plane (match keys in behavior_classifier)
RAW_FEATURES = ("pkts", "bytes_total", "syn_total", "fanout")

# All 13 features used at training time
ALL_FEATURES = (
    # Raw (4)
    "pkts", "bytes_total", "syn_total", "fanout",
    # Derived (5)
    "bytes_per_pkt", "syn_ratio", "fanout_per_pkt",
    "bytes_per_sec", "pkts_per_sec",
    # Temporal (4)
    "elapsed_us", "window_count",
    "elapsed_since_quarantine_check", "window_completions",
)

FEATURE_MAX = {f: (1 << 32) - 1 for f in RAW_FEATURES}

CLASS_NAMES = {0: "unknown", 1: "pc", 2: "iot",
               3: "printer", 4: "suspect", 5: "accesspoint"}
CLASS_IDS   = {v: k for k, v in CLASS_NAMES.items()}

MIN_SAMPLES  = 20   # minimum buffer size before retraining
MAX_DEPTH    = 5    # tree depth for the compiled DT


def _derive_features(raw: Dict[str, float]) -> Dict[str, float]:
    """Compute derived and temporal features from a raw snapshot."""
    pkts    = max(raw.get("pkts", 1), 1)
    elapsed = max(raw.get("elapsed_us", 1), 1)

    return {
        **raw,
        "bytes_per_pkt":  raw.get("bytes_total", 0) / pkts,
        "syn_ratio":      raw.get("syn_total", 0)   / pkts,
        "fanout_per_pkt": raw.get("fanout", 0)      / pkts,
        "bytes_per_sec":  raw.get("bytes_total", 0) / (elapsed / 1e6),
        "pkts_per_sec":   pkts                       / (elapsed / 1e6),
        "elapsed_us":     raw.get("elapsed_us",  0),
        "window_count":   raw.get("window_count", 0),
        "elapsed_since_quarantine_check": raw.get(
            "elapsed_since_quarantine_check", 0),
        "window_completions": raw.get("window_completions", 0),
    }


def _tree_to_leaves(clf: DecisionTreeClassifier,
                    feature_names: Tuple[str, ...]) -> dict:
    """Serialise a fitted sklearn tree as leaf range rules.

    Ranges are expressed on raw feature axes only; derived features
    influenced the split choices during training but are not needed
    at match time in the P4 table.
    """
    t = clf.tree_
    leaves = []

    def walk(node: int, ranges: Dict[str, List[int]]) -> None:
        if t.children_left[node] == t.children_right[node]:  # leaf
            class_id = int(clf.classes_[t.value[node].argmax()])
            leaves.append({
                "ranges":   {k: list(v) for k, v in ranges.items()
                              if k in RAW_FEATURES},
                "class_id": class_id,
                "priority": len(leaves) + 1,
            })
            return
        feat = feature_names[t.feature[node]]
        thr  = int(t.threshold[node])
        lr   = {k: list(v) for k, v in ranges.items()}
        rr   = {k: list(v) for k, v in ranges.items()}
        if feat in lr:
            lr[feat][1] = min(lr[feat][1], thr)
            rr[feat][0] = max(rr[feat][0], thr + 1)
        walk(t.children_left[node],  lr)
        walk(t.children_right[node], rr)

    walk(0, {f: [0, FEATURE_MAX[f]] for f in RAW_FEATURES})
    return {"max_depth": int(clf.get_depth()), "leaves": leaves}


class TemporalRFTrainer:
    """Random Forest trainer that learns thresholds from temporal snapshots.

    Workflow:
      1. Ingest real snapshots via update(snapshot_dict).
      2. When buffer >= MIN_SAMPLES: retrain RF, project to DT over raw
         features, compute per-class thresholds.
      3. Return compiled leaf rules (for behavior_classifier table) and
         thresholds (for threshold_fanout / threshold_syn registers).

    The RF trains on 13 features for best accuracy; the compiled DT uses
    only the 4 raw features that the P4 match-action table can key on.
    """

    def __init__(self, n_estimators: int = 50) -> None:
        self.n_estimators = n_estimators
        self._buffer: List[Tuple[Dict[str, float], int]] = []
        self._rf: Optional[RandomForestClassifier] = None
        self._version = 0

    # ------------------------------------------------------------------
    def add_sample(self, raw: Dict[str, float], class_id: int) -> None:
        """Add one labelled sample (raw counters + class_id) to the buffer."""
        self._buffer.append((_derive_features(raw), class_id))

    def update(self, snapshot: Dict[int, Dict[str, float]],
               id_to_class: Dict[int, str]) -> Optional[dict]:
        """Ingest a full BMv2 register snapshot and retrain if ready.

        snapshot: identity_id → {pkts, bytes_total, syn_total, fanout,
                                   elapsed_us, window_count, ...}
        id_to_class: identity_id → class_name

        Returns a result dict with 'leaves' and 'thresholds' when training
        completes, or None if the buffer is still too small.
        """
        for ident, raw in snapshot.items():
            if raw.get("pkts", 0) == 0:
                continue
            klass = id_to_class.get(ident)
            if klass not in CLASS_IDS:
                continue
            self.add_sample(raw, CLASS_IDS[klass])

        if len(self._buffer) < MIN_SAMPLES:
            return None

        return self._train()

    # ------------------------------------------------------------------
    def _train(self) -> dict:
        X_full  = np.array([[s[f] for f in ALL_FEATURES]
                             for s, _ in self._buffer], dtype=np.float64)
        X_raw   = np.array([[s[f] for f in RAW_FEATURES]
                             for s, _ in self._buffer], dtype=np.int64)
        y       = np.array([c for _, c in self._buffer], dtype=np.int64)

        # Train Random Forest on all 13 features for maximum accuracy
        self._rf = RandomForestClassifier(
            n_estimators=self.n_estimators, max_depth=MAX_DEPTH,
            random_state=42, n_jobs=-1)
        self._rf.fit(X_full, y)

        # Project to a single Decision Tree on raw features only.
        # This DT is what gets compiled into the P4 table.
        y_pred_rf = self._rf.predict(X_full)
        dt = DecisionTreeClassifier(max_depth=MAX_DEPTH, random_state=0)
        dt.fit(X_raw, y_pred_rf)

        leaves = _tree_to_leaves(dt, RAW_FEATURES)
        thresholds = self._compute_thresholds(X_raw, y)

        self._version += 1
        self._save_snapshot(leaves, thresholds)

        return {"leaves": leaves, "thresholds": thresholds,
                "version": self._version, "n_samples": len(self._buffer)}

    def _compute_thresholds(self, X_raw: np.ndarray,
                             y: np.ndarray) -> Dict[str, int]:
        """Compute 95th-percentile fanout/syn_total for legitimate classes.

        Legitimate classes: pc (1), iot (2), printer (3), accesspoint (5).
        The threshold is the 95th percentile across all legitimate samples.
        Values above this mark anomalous behaviour for autonomous quarantine.
        """
        legit_mask = np.isin(y, [1, 2, 3, 5])
        if not legit_mask.any():
            return {"threshold_fanout": 50, "threshold_syn": 100}

        fanout_col  = RAW_FEATURES.index("fanout")
        syn_col     = RAW_FEATURES.index("syn_total")
        X_legit     = X_raw[legit_mask]

        thr_fanout = int(np.percentile(X_legit[:, fanout_col],  95))
        thr_syn    = int(np.percentile(X_legit[:, syn_col],     95))

        # Ensure sane lower bounds
        return {
            "threshold_fanout": max(thr_fanout, 10),
            "threshold_syn":    max(thr_syn,    5),
        }

    def _save_snapshot(self, leaves: dict, thresholds: dict) -> None:
        MODELS_DIR.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        path  = MODELS_DIR / f"rf_v{self._version}_{stamp}.json"
        with path.open("w") as f:
            json.dump({"leaves": leaves, "thresholds": thresholds,
                       "version": self._version,
                       "n_samples": len(self._buffer)},
                      f, indent=2)

    # ------------------------------------------------------------------
    @classmethod
    def synthetic_samples(cls) -> List[Tuple[Dict[str, float], int]]:
        """Synthetic bootstrap dataset matching the original control_plane priors.

        Temporal fields are zero (no window elapsed yet); the DT will ignore
        them for the initial bootstrap.
        """
        ELAPSED = 60_000_000  # one full window
        def mk(pkts, btotal, syn, fanout, klass):
            return ({
                "pkts": pkts, "bytes_total": btotal,
                "syn_total": syn, "fanout": fanout,
                "elapsed_us": ELAPSED, "window_count": pkts,
                "elapsed_since_quarantine_check": 0,
                "window_completions": 1,
            }, CLASS_IDS[klass])

        samples = []
        for _ in range(50):
            samples.append(mk(500, 400_000,  3,   40, "pc"))
        for _ in range(50):
            samples.append(mk(30,    3_600,  0,    1, "iot"))
        for _ in range(30):
            samples.append(mk(100, 140_000,  0,    3, "printer"))
        for _ in range(30):
            samples.append(mk(5000, 300_000, 4000, 500, "suspect"))
        return samples

    @classmethod
    def bootstrap(cls) -> "TemporalRFTrainer":
        """Return a pre-trained trainer from synthetic data."""
        trainer = cls()
        for raw, cid in cls.synthetic_samples():
            trainer.add_sample(raw, cid)
        trainer._train()
        return trainer
