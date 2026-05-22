#!/usr/bin/env bash
# Install the Python dependencies the new control plane and the
# identity_client need. Idempotent. Run inside the BMv2 container.

set -e

PIP="pip3"
command -v "$PIP" >/dev/null 2>&1 || PIP="pip"

echo "[*] installing scapy, scikit-learn, numpy ..."
$PIP install --quiet --no-cache-dir "scapy>=2.4.5" "scikit-learn>=1.0" "numpy>=1.20" || {
    echo "[!] pip install failed. Are you online? Trying with --index-url fallback..."
    $PIP install --no-cache-dir scapy scikit-learn numpy
}
echo "[*] done. Python packages ready."
