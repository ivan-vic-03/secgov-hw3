"""The given network is unchanged and has the figures of the statement (pp. 3-4), and the NVD snapshot is
complete."""

import hashlib
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GIVEN = ROOT / "assignment" / "network.json"
# SHA-256 of network.json as published with the statement.
GIVEN_SHA256 = "036fef52bd4c3698ee6466313aabeb67df8dca6472b805845f1ed5ffec190ca7"
DATA = json.loads(GIVEN.read_text(encoding="utf-8"))
HOSTS = DATA["network"]["hosts"]


def test_given_network_unchanged():
    assert hashlib.sha256(GIVEN.read_bytes()).hexdigest() == GIVEN_SHA256


def test_hosts_per_zone():
    zones = {"dmz": 6, "corp-lan": 6, "server-lan": 7, "db-zone": 3, "dev-lan": 3, "mgmt": 2}
    assert Counter(host["zone"] for host in HOSTS) == zones


def test_22_distinct_cves():
    assert len({v["cve"] for host in HOSTS for v in host["vulnerabilities"]}) == 22


def test_two_misconfigurations_and_nine_trust_relations():
    assert sum(len(host.get("misconfigurations", [])) for host in HOSTS) == 2
    assert len(DATA["network"]["trust_relations"]) == 9


def test_18_mitigations_cost_246700():
    assert len(DATA["mitigations"]) == 18
    assert sum(m["cost"] for m in DATA["mitigations"]) == DATA["total_mitigation_cost"] == 246_700


def test_cvss_snapshot_complete_and_up_to_date():
    # One NVD record per CVE of data/network.json, and data/cvss.csv rebuilt from them (A-10).
    command = [sys.executable, ROOT / "script" / "nvd_snapshot.py", "--check"]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
