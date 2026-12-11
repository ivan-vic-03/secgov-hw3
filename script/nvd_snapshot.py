"""Snapshot of the NVD records of the CVEs in data/network.json, and the one CVSS vector of each (A-10).

    uv run script/nvd_snapshot.py             # download every record again, then write data/cvss.csv
    uv run script/nvd_snapshot.py --offline   # write data/cvss.csv from the saved records only
    uv run script/nvd_snapshot.py --check     # fail if a record is missing or data/cvss.csv is out of date

Tasks 2 to 5 read data/cvss.csv, so that they use the same vectors.
"""

import argparse
import csv
import io
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NETWORK = ROOT / "data" / "network.json"
RECORDS = ROOT / "data" / "nvd.json"
TABLE = ROOT / "data" / "cvss.csv"
API = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
NVD = "nvd@nist.gov"
COLUMNS = ["cve", "version", "vector", "base_score", "source"]
PAUSE = 7  # seconds between requests, to keep the load on the public API low
ATTEMPTS = 4


def network_cves() -> list[str]:
    network = json.loads(NETWORK.read_text(encoding="utf-8"))["network"]
    return sorted({v["cve"] for host in network["hosts"] for v in host.get("vulnerabilities", [])})


def download(cve: str) -> dict:
    request = urllib.request.Request(API + cve, headers={"User-Agent": "nvd-snapshot/1.0"})
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                body = json.loads(response.read().decode("utf-8"))
            break
        except OSError as error:  # HTTPError (403, 429, 503 when throttled) is an OSError too
            if attempt == ATTEMPTS:
                raise RuntimeError(f"{cve}: {error}") from error
            time.sleep(30 * attempt)
    found = [v["cve"]["id"] for v in body.get("vulnerabilities", [])]
    if found != [cve]:
        raise RuntimeError(f"{cve}: NVD returned {found}")
    return body


def records() -> dict:
    """The saved records, one per CVE: when it was downloaded, the request, and NVD's response."""
    return json.loads(RECORDS.read_text(encoding="utf-8")) if RECORDS.exists() else {}


def record(saved: dict, cve: str) -> dict:
    """The CVE object saved for `cve`."""
    found = saved[cve]["response"]["vulnerabilities"][0]["cve"]
    if found["id"] != cve:
        raise ValueError(f"the record saved for {cve} holds {found['id']}")
    return found


def choose(cve: dict) -> dict:
    """A-10: the CVSS v3.1 vector by NVD; else the only v3.1 vector of another source; else v2 by NVD."""
    metrics = cve.get("metrics", {})
    v31 = metrics.get("cvssMetricV31", [])
    by_nvd = [m for m in v31 if m["source"] == NVD]
    if len(by_nvd) == 1:
        chosen = by_nvd[0]
    elif not by_nvd and len({m["cvssData"]["vectorString"] for m in v31}) == 1:
        chosen = v31[0]
    elif not v31:
        v2 = [m for m in metrics.get("cvssMetricV2", []) if m["source"] == NVD]
        if len(v2) != 1:
            raise ValueError(f"{cve['id']}: no CVSS v3.1 vector and {len(v2)} v2 vectors by NVD")
        chosen = v2[0]
    else:
        raise ValueError(f"{cve['id']}: CVSS v3.1 vectors of several sources and none by NVD (A-10)")
    data = chosen["cvssData"]
    return {
        "cve": cve["id"],
        "version": data["version"],
        "vector": data["vectorString"],
        "base_score": data["baseScore"],
        "source": chosen["source"],
    }


def table(cves: list[str], saved: dict) -> str:
    text = io.StringIO()
    writer = csv.DictWriter(text, fieldnames=COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(choose(record(saved, cve)) for cve in cves)
    return text.getvalue()


def check(cves: list[str]) -> list[str]:
    try:
        saved = records()
    except ValueError as error:
        return [f"unusable data/nvd.json: {error!r}"]
    errors = [f"no record for {cve}" for cve in cves if cve not in saved]
    errors += [f"record of {cve}, which is not in data/network.json" for cve in sorted(saved) if cve not in cves]
    if errors:
        return errors
    try:
        expected = table(cves, saved)
    except (ValueError, KeyError, IndexError) as error:
        return [f"unusable record: {error!r}"]
    if not TABLE.exists() or TABLE.read_text(encoding="utf-8") != expected:
        errors.append("data/cvss.csv does not match the records: run with --offline")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--offline", action="store_true", help="only rebuild data/cvss.csv")
    mode.add_argument("--check", action="store_true", help="only check the snapshot")
    args = parser.parse_args()
    cves = network_cves()
    if args.check:
        errors = check(cves)
        for error in errors:
            print(error, file=sys.stderr)
        if not errors:
            print(f"ok       {len(cves)} records and data/cvss.csv")
        return 1 if errors else 0
    if args.offline:
        saved = records()
    else:
        today = date.today().isoformat()
        saved = {}
        for number, cve in enumerate(cves):
            if number:
                time.sleep(PAUSE)
            saved[cve] = {"downloaded": today, "source": API + cve, "response": download(cve)}
            print(f"fetched  {cve}")
        RECORDS.write_text(
            json.dumps(saved, indent=1, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8", newline="\n",
        )
        print(f"saved    data/nvd.json ({len(saved)} records)")
    TABLE.write_text(table(cves, saved), encoding="utf-8", newline="\n")
    print(f"written  data/cvss.csv ({len(cves)} CVEs)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
