"""MAPPER, Task 3: map every weakness of the network, and every threat of Task 2, to attack libraries.

    uv run script/mapper.py

For each vulnerability instance (a CVE on a host) and each misconfiguration it produces the chain
CVE -> CWE -> CAPEC -> ATT&CK technique -> tactic, with a STRIDE tag on each technique; then it gives each threat
of Task 2 the techniques of its triggers. It writes the results to output/task3/.

Chain (justified in the report, section "Task 3"; assumptions A-22, A-23 and A-25 in docs/assumptions.md)
  1. STRICT CHAIN   CVE -> CWE from NVD; CWE -> CAPEC and CAPEC -> ATT&CK from CAPEC's own cross-references
                    (Related_Weaknesses, Taxonomy_Mappings); technique -> tactic from ATT&CK. Always computed
                    and reported (chain.csv, every hop); a hop that fails is recorded with its reason.
  2. TECHNIQUE      the ATT&CK techniques of a CVE come from the CVE -> ATT&CK mappings of MITRE's Center for
                    Threat-Informed Defense (KEV mappings, then the archived "ATT&CK to CVE" set); for a CVE
                    that neither covers, from the exploitation rule of assumption A-22. CTID maps without
                    knowing the network: on a host that the internet cannot reach, its public-facing techniques
                    (T1190, T1133) become T1210, by the same rule.
  3. MISCONFIG      the two misconfigurations have no CVE: a CWE and a CAPEC chosen by hand (A-23), the
                    technique from CAPEC's own mapping.
  4. ATT&CK 20.1    every technique is resolved in the pinned ATT&CK release: a revoked one is replaced by
                    the technique that revokes it, a deprecated one is reported and not used.
  5. STRIDE         one tag per (technique, tactic), from the tactic (TACTIC_STRIDE), with two exceptions that
                    follow the technique: Valid Accounts is Spoofing, Data Manipulation and Defacement are
                    Tampering. Reconnaissance and Resource Development happen outside the network: their
                    techniques get no tag and are counted on no host (status "outside the network").
  6. THREATS        each threat of Task 2 takes the techniques of its triggers (A-25). A weakness (vulnerability,
                    misconfiguration, stored credentials, and every CVE or misconfiguration in the basis of a
                    logging trigger) gives its rows of mapping.csv. A trigger that is no weakness enters CAPEC
                    through one pattern per kind, chosen by hand: trust relation CAPEC-560, unencrypted flow
                    CAPEC-94, internet exposure CAPEC-125, unauthenticated sender CAPEC-194, logging CAPEC-268,
                    and a trust relation in a logging basis CAPEC-560. Its techniques are CAPEC's own ATT&CK
                    mappings, with every tactic but those outside the network and, as A-22 has it, Initial
                    Access on a host that the internet does not reach. A pattern with no technique is a row
                    "no technique".

Inputs: data/network.json if present (the group's network), otherwise assignment/network.json; the shared NVD
snapshot, data/nvd.json (CWEs) and data/cvss.csv (one CVSS vector per CVE, assumption A-10), written by
script/nvd_snapshot.py; the catalogues of data/catalogues.toml, downloaded into data/raw/ and checked against their
SHA-256; output/task1/reachability.csv, for the hosts that the internet reaches; output/task2/threats.csv and
output/task2/triggers.csv, the threats of Task 2 and their triggers.

Outputs, in output/task3/: mapping.csv (one row per weakness instance, technique and tactic), chain.csv (every hop
of the strict chain), coverage.csv (per CVE, how far the strict chain goes and the techniques used),
tactics.csv (per tactic, the techniques and instances, also per zone), heatmap.png (techniques per tactic and zone),
threat_mapping.csv (one row per threat, trigger, weakness or pattern, technique and tactic), threat_heatmap.png
(threats per tactic and STRIDE category), summary.json (the counts) and report.tex (the report's numbers and
tables).
"""

from __future__ import annotations

import bisect
import csv
import hashlib
import io
import json
import re
import sys
import time
import tomllib
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ORIGINAL = ROOT / "assignment" / "network.json"
MODIFIED = ROOT / "data" / "network.json"
NVD_FILE = ROOT / "data" / "nvd.json"
CVSS_TABLE = ROOT / "data" / "cvss.csv"
CATALOGUES = ROOT / "data" / "catalogues.toml"
RAW = ROOT / "data" / "raw"
OUTDIR = ROOT / "output" / "task3"
REACHABILITY = ROOT / "output" / "task1" / "reachability.csv"  # Task 1
THREATS = ROOT / "output" / "task2" / "threats.csv"  # Task 2
TRIGGERS = ROOT / "output" / "task2" / "triggers.csv"  # Task 2

USER_AGENT = "secgov-hw3-mapper/1.0"

CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
NS_CAPEC = "{http://capec.mitre.org/capec-3}"
NS_CWE = "{http://cwe.mitre.org/cwe-8}"
NVD_NO_CWE = {"NVD-CWE-noinfo", "NVD-CWE-Other"}

# A-22: exploitation technique for a CVE that no public CVE -> ATT&CK mapping covers.
INTERNET = "INTERNET"  # the outside world in the Task 1 matrix (A-07)
RULE_LOCAL = "T1068"  # Exploitation for Privilege Escalation
RULE_PUBLIC = "T1190"  # Exploit Public-Facing Application
RULE_REMOTE = "T1210"  # Exploitation of Remote Services
PUBLIC_FACING = ("T1190", "T1133")  # Exploit Public-Facing Application, External Remote Services
INITIAL_ACCESS = "initial-access"

# A-23: the misconfigurations have no CVE; CWE and CAPEC chosen by hand from their descriptions.
MISCONFIGURATIONS = {
    "MC1": ("CWE-1392", "CAPEC-70"),  # default credentials -> Try Common or Default Usernames and Passwords
    "MC2": ("CWE-307", "CAPEC-49"),  # no lockout on password login -> Password Brute Forcing
}

# A-25: a trigger of Task 2 that is no weakness enters CAPEC through one pattern per kind, chosen by hand from
# CAPEC's description; its techniques are CAPEC's own ATT&CK mappings. A trust relation (T1-T9) in the basis of a
# logging trigger enters as a trust trigger does.
TRIGGER_PATTERNS = {
    "trust": "CAPEC-560",  # Use of Known Domain Credentials: the credential that the trust relation stores
    "flow": "CAPEC-94",  # Adversary in the Middle (AiTM): a flow that nothing encrypts
    "internet": "CAPEC-125",  # Flooding: from the internet
    "unauthenticated": "CAPEC-194",  # Fake the Source of Data: a sender that nothing authenticates
    "logging": "CAPEC-268",  # Audit Log Manipulation: the record that stays on the host
}
WEAKNESS_TRIGGERS = ("vulnerability", "misconfiguration")  # the weakness `ref` on the host `element`
TRUST_ID = re.compile(r"^T\d+$")
NO_TECHNIQUE = "no technique"
CATEGORIES = ["Spoofing", "Tampering", "Repudiation", "Information disclosure", "Denial of service",
              "Elevation of privilege"]  # the STRIDE categories of Task 2, in their order
ALL_THREATS = "all threats"  # the first column of the threat heat map

# STRIDE tag of a technique, from the security property that the goal of its tactic violates.
TACTIC_STRIDE = {
    "reconnaissance": "none",  # outside the network (OUTSIDE)
    "resource-development": "none",  # outside the network (OUTSIDE)
    "initial-access": "Elevation of privilege",
    "execution": "Tampering",
    "persistence": "Tampering",
    "privilege-escalation": "Elevation of privilege",
    "stealth": "Repudiation",
    "defense-impairment": "Repudiation",
    "credential-access": "Spoofing",
    "discovery": "Information disclosure",
    "lateral-movement": "Elevation of privilege",
    "collection": "Information disclosure",
    "command-and-control": "Tampering",
    "exfiltration": "Information disclosure",
    "impact": "Denial of service",
}
# Impact techniques that violate integrity rather than availability (and their sub-techniques).
IMPACT_TAMPERING = ("T1565", "T1491")  # Data Manipulation, Defacement
# Techniques that use another identity's credentials, Spoofing whatever their tactic (and their sub-techniques).
CREDENTIAL_USE = ("T1078",)  # Valid Accounts
# Tactics done before the intrusion, from outside the target and on the attacker's own infrastructure: in
# ATT&CK their techniques have the platform PRE only. They are no step on an element of the network, so a
# technique of these tactics gets no STRIDE tag and is counted on no host, nor in the heat maps.
OUTSIDE = ("reconnaissance", "resource-development")
OUTSIDE_STATUS = "outside the network"
# Substrings of the note column that flag a row (section 5 of the report; the heat map marks the counts they raise).
UNREACHED_FLAG = "reached by no host"
PLATFORM_FLAG = " is for "
WHOLE = "whole network"  # the first column of the heat map
PROPERTY = {
    "Spoofing": "authentication",
    "Tampering": "integrity",
    "Repudiation": "non-repudiation",
    "Information disclosure": "confidentiality",
    "Denial of service": "availability",
    "Elevation of privilege": "authorisation",
    "none": "",
}

CTID_ROLES = {  # column of the archived CSV -> role used by the KEV mappings
    "Exploitation Technique": "exploitation_technique",
    "Primary Impact": "primary_impact",
    "Secondary Impact": "secondary_impact",
    "Uncategorized": "uncategorized",
}


class MapperError(Exception):
    """Input that the mapper cannot use. The message says what and where."""


# ===========================================================================
# inputs
# ===========================================================================
@dataclass(frozen=True)
class Weakness:
    host: str
    zone: str
    kind: str  # "cve" or "misconfiguration"
    id: str  # CVE id or misconfiguration id
    service: str
    description: str = ""
    os: str = ""


def network_path() -> Path:
    return MODIFIED if MODIFIED.exists() else ORIGINAL


def load_weaknesses(network: dict) -> list[Weakness]:
    """Every vulnerability instance and misconfiguration of the network. Malformed entries are errors."""
    errors: list[str] = []
    found: list[Weakness] = []
    hosts = network.get("network", {}).get("hosts")
    if not isinstance(hosts, list) or not hosts:
        raise MapperError("network.hosts: missing or empty")
    for i, host in enumerate(hosts):
        where = f"network.hosts[{i}]"
        if not isinstance(host, dict) or not host.get("id") or not host.get("zone"):
            errors.append(f"{where}: host without id or zone")
            continue
        for j, vuln in enumerate(host.get("vulnerabilities", [])):
            cve = vuln.get("cve") if isinstance(vuln, dict) else None
            if not isinstance(cve, str) or not CVE_ID.match(cve):
                errors.append(f"{where}.vulnerabilities[{j}]: not a CVE id: {cve!r}")
                continue
            found.append(Weakness(host["id"], host["zone"], "cve", cve, vuln.get("service", ""), os=host.get("os", "")))
        for j, mc in enumerate(host.get("misconfigurations", [])):
            if not isinstance(mc, dict) or not mc.get("id"):
                errors.append(f"{where}.misconfigurations[{j}]: misconfiguration without id")
                continue
            found.append(
                Weakness(host["id"], host["zone"], "misconfiguration", mc["id"], mc.get("service", ""),
                         mc.get("description", ""), host.get("os", ""))
            )
    if errors:
        raise MapperError("malformed network:\n  " + "\n  ".join(errors))
    return sorted(found, key=lambda w: (w.host, w.kind, w.id))


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for attempt in range(1, 4):
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                return response.read()
        except OSError:
            if attempt == 3:
                raise
            time.sleep(10 * attempt)
    raise AssertionError("unreachable")


def catalogue(cid: str) -> tuple[Path, dict]:
    """Path of a pinned catalogue in data/raw/, downloaded if missing; its hash must match."""
    entries = {c["id"]: c for c in tomllib.loads(CATALOGUES.read_text(encoding="utf-8"))["catalogue"]}
    if cid not in entries:
        raise MapperError(f"{CATALOGUES.name}: no catalogue {cid!r}")
    entry = entries[cid]
    path = RAW / entry["file"]
    if not path.exists():
        print(f"downloading {entry['name']} {entry['version']}")
        RAW.mkdir(parents=True, exist_ok=True)
        path.write_bytes(fetch(entry["url"]))
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != entry["sha256"]:
        raise MapperError(
            f"{path}: SHA-256 {digest} differs from the pinned {entry['sha256']}; delete it to download again"
        )
    return path, entry


def nvd_records(cves: list[str]) -> dict[str, dict]:
    """The NVD record of each CVE, from the shared snapshot data/nvd.json. A missing record is an error."""
    saved = json.loads(NVD_FILE.read_text(encoding="utf-8")) if NVD_FILE.exists() else {}
    records, missing = {}, []
    for cve in cves:
        if cve not in saved:
            missing.append(cve)
            continue
        response = saved[cve]["response"]
        if response.get("totalResults") != 1:
            raise MapperError(f"{NVD_FILE.relative_to(ROOT)}, {cve}: {response.get('totalResults')} records instead of 1")
        records[cve] = response["vulnerabilities"][0]["cve"]
    if missing:
        raise MapperError(f"no NVD record in {NVD_FILE.relative_to(ROOT)} for {', '.join(missing)}: "
                          "run script/nvd_snapshot.py")
    return records


def cvss_vectors(cves: list[str]) -> dict[str, tuple[str, str, str]]:
    """CVE -> (CVSS version, vector, source), from data/cvss.csv (assumption A-10). A missing CVE is an error."""
    with CVSS_TABLE.open(encoding="utf-8") as f:
        table = {row["cve"]: (row["version"], row["vector"], row["source"]) for row in csv.DictReader(f)}
    missing = [c for c in cves if c not in table]
    if missing:
        raise MapperError(f"no vector in {CVSS_TABLE.relative_to(ROOT)} for {', '.join(missing)}")
    return {c: table[c] for c in cves}


def nvd_cwes(record: dict) -> tuple[list[str], list[str]]:
    """(CWE ids, placeholders such as NVD-CWE-noinfo) of an NVD record, from every source, sorted."""
    cwes, placeholders = set(), set()
    for weakness in record.get("weaknesses", []):
        for description in weakness.get("description", []):
            value = description.get("value", "")
            if value.startswith("CWE-"):
                cwes.add(value)
            elif value in NVD_NO_CWE:
                placeholders.add(value)
            else:
                raise MapperError(f"{record.get('id')}: unknown weakness value {value!r}")
    return sorted(cwes, key=cwe_number), sorted(placeholders)


def attack_vector(vector: str) -> str:
    """The attack vector (N, A, L or P) of a CVSS v3.1 or v2 vector."""
    match = re.search(r"(?:^|/)AV:([NALP])(?:/|$)", vector)
    if not match:
        raise MapperError(f"no attack vector in {vector!r}")
    return match.group(1)


def cwe_number(cwe: str) -> int:
    return int(cwe.split("-")[1])


# ===========================================================================
# catalogues
# ===========================================================================
@dataclass
class Technique:
    id: str
    name: str
    tactics: list[str]
    revoked: bool
    deprecated: bool
    stix_id: str
    platforms: list[str] = field(default_factory=list)


@dataclass
class Attack:
    version: str
    tactics: list[tuple[str, str, str]]  # (short name, TA id, name), in the order of the matrix
    techniques: dict[str, Technique]
    revoked_by: dict[str, str]  # technique id -> technique id that replaces it

    def resolve(self, tid: str) -> tuple[str | None, str]:
        """(current technique id or None, note) for a technique id of any ATT&CK release."""
        seen = set()
        note = ""
        while tid in self.revoked_by and tid not in seen:
            seen.add(tid)
            note = f"{tid} revoked in ATT&CK {self.version}, replaced by {self.revoked_by[tid]}"
            tid = self.revoked_by[tid]
        technique = self.techniques.get(tid)
        if technique is None:
            return None, f"{tid} not in ATT&CK {self.version}"
        if technique.revoked:
            return None, f"{tid} revoked in ATT&CK {self.version} with no replacement"
        if technique.deprecated:
            return None, f"{tid} deprecated in ATT&CK {self.version}"
        return tid, note


def load_attack(bundle: dict, version: str) -> Attack:
    objects = bundle["objects"]
    by_stix = {o["id"]: o for o in objects}

    def external_id(o: dict) -> str | None:
        return next(
            (r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"),
            None,
        )

    techniques: dict[str, Technique] = {}
    for o in objects:
        if o["type"] == "attack-pattern" and external_id(o):
            tid = external_id(o)
            techniques[tid] = Technique(
                tid, o["name"], [p["phase_name"] for p in o.get("kill_chain_phases", [])
                                 if p.get("kill_chain_name") == "mitre-attack"],
                bool(o.get("revoked")), bool(o.get("x_mitre_deprecated")), o["id"],
                list(o.get("x_mitre_platforms", [])),
            )
    revoked_by = {}
    for o in objects:
        if o["type"] == "relationship" and o.get("relationship_type") == "revoked-by":
            src, dst = by_stix.get(o["source_ref"]), by_stix.get(o["target_ref"])
            if src and dst and src["type"] == "attack-pattern" and external_id(src) and external_id(dst):
                revoked_by[external_id(src)] = external_id(dst)
    matrices = [o for o in objects if o["type"] == "x-mitre-matrix" and not o.get("revoked")]
    if len(matrices) != 1:
        raise MapperError(f"ATT&CK bundle: expected one matrix, found {len(matrices)}")
    tactics = []
    for ref in matrices[0]["tactic_refs"]:
        t = by_stix[ref]
        tactics.append((t["x_mitre_shortname"], external_id(t), t["name"]))
    return Attack(version, tactics, techniques, revoked_by)


@dataclass
class Capec:
    version: str
    names: dict[str, str]
    status: dict[str, str]
    attack: dict[str, list[str]]  # CAPEC id -> ATT&CK technique ids (Taxonomy_Mappings)
    by_cwe: dict[str, list[str]]  # CWE id -> CAPEC ids (Related_Weaknesses)


def load_capec(root: ET.Element) -> Capec:
    names, status, attack, by_cwe = {}, {}, {}, defaultdict(set)
    for ap in root.iter(NS_CAPEC + "Attack_Pattern"):
        cid = "CAPEC-" + ap.get("ID")
        names[cid], status[cid] = ap.get("Name"), ap.get("Status")
        attack[cid] = sorted(
            "T" + tm.find(NS_CAPEC + "Entry_ID").text.strip()
            for tm in ap.iter(NS_CAPEC + "Taxonomy_Mapping")
            if tm.get("Taxonomy_Name") == "ATTACK" and tm.find(NS_CAPEC + "Entry_ID") is not None
        )
        if ap.get("Status") == "Deprecated":
            continue
        for rw in ap.iter(NS_CAPEC + "Related_Weakness"):
            by_cwe["CWE-" + rw.get("CWE_ID")].add(cid)
    key = lambda c: int(c.split("-")[1])
    return Capec(root.get("Version"), names, status, attack,
                 {cwe: sorted(caps, key=key) for cwe, caps in by_cwe.items()})


@dataclass
class Cwe:
    version: str
    names: dict[str, str]
    usage: dict[str, str]  # Mapping_Notes/Usage: Allowed, Allowed-with-Review, Discouraged, Prohibited


def load_cwe(root: ET.Element) -> Cwe:
    names, usage = {}, {}
    for w in root.iter(NS_CWE + "Weakness"):
        wid = "CWE-" + w.get("ID")
        names[wid] = w.get("Name")
        node = w.find(f"{NS_CWE}Mapping_Notes/{NS_CWE}Usage")
        usage[wid] = node.text.strip() if node is not None and node.text else ""
    return Cwe(root.get("Version"), names, usage)


def load_ctid(kev: dict, archived_csv: str) -> dict[str, list[tuple[str, str, str]]]:
    """CVE -> [(role, technique, source)]: the KEV mappings first; the archived set only for other CVEs."""
    found: dict[str, set] = defaultdict(set)
    for o in kev["mapping_objects"]:
        if o.get("attack_object_id"):
            found[o["capability_id"]].add((o["mapping_type"], o["attack_object_id"], "ctid-kev"))
    archived: dict[str, set] = defaultdict(set)
    for row in csv.DictReader(io.StringIO(archived_csv)):
        for column, role in CTID_ROLES.items():
            for tid in (row.get(column) or "").split(";"):
                if tid.strip():
                    archived[row["CVE ID"].strip()].add((role, tid.strip(), "ctid-cve"))
    for cve, entries in archived.items():
        if cve not in found:
            found[cve] = entries
    return {cve: sorted(entries) for cve, entries in found.items()}


# ===========================================================================
# mapping
# ===========================================================================
def stride(tactic: str, technique: str) -> str:
    """STRIDE tag of a technique under one of its tactics: the tactic's, but for the two exceptions."""
    if tactic not in TACTIC_STRIDE:
        raise MapperError(f"no STRIDE rule for tactic {tactic!r}")
    if tactic in OUTSIDE:
        return TACTIC_STRIDE[tactic]
    base = technique.split(".")[0]
    if base in CREDENTIAL_USE:
        return "Spoofing"
    if tactic == "impact" and base in IMPACT_TAMPERING:
        return "Tampering"
    return TACTIC_STRIDE[tactic]


def rule_technique(av: str, internet_facing: bool) -> str:
    """A-22: local -> privilege escalation; network on a host that the internet reaches -> public-facing
    application; network elsewhere -> remote service."""
    if av in ("L", "P"):
        return RULE_LOCAL
    return RULE_PUBLIC if internet_facing else RULE_REMOTE


def reachability() -> tuple[list[str], list[list[str]]]:
    """The Task 1 reachability matrix: header (destinations) and rows (source first)."""
    if not REACHABILITY.exists():
        raise MapperError(f"{REACHABILITY.relative_to(ROOT)} missing: run script/loader.py first")
    with REACHABILITY.open(encoding="utf-8") as f:
        rows = list(csv.reader(f))
    header = rows[0]
    bad = [r[0] if r else "(empty)" for r in rows[1:] if len(r) != len(header)]
    if bad:
        raise MapperError(f"{REACHABILITY.relative_to(ROOT)}: malformed rows {bad}")
    return header, rows[1:]


def internet_facing_hosts() -> set[str]:
    """Hosts that the internet reaches in the Task 1 reachability matrix (a non-empty cell in its row)."""
    header, rows = reachability()
    row = next((r for r in rows if r[0] == INTERNET), None)
    if row is None:
        raise MapperError(f"{REACHABILITY.relative_to(ROOT)}: no {INTERNET} row")
    return {header[i] for i in range(1, len(header)) if row[i].strip()}


def unreached_hosts(network: dict) -> set[str]:
    """Hosts that no other host and not the internet reaches in the Task 1 matrix, and that are the target of no
    trust relation: a weakness there is counted, but no attacker can get to it (Task 4 has no step into them)."""
    header, rows = reachability()
    reached = {header[i] for r in rows for i in range(1, len(header)) if r[i].strip() and r[0] != header[i]}
    reached |= {t.get("to_host") for t in network["network"].get("trust_relations", [])}
    return {h["id"] for h in network["network"]["hosts"]} - reached


@dataclass
class Libraries:
    attack: Attack
    capec: Capec
    cwe: Cwe
    ctid: dict[str, list[tuple[str, str, str]]]
    versions: dict[str, str] = field(default_factory=dict)


@dataclass
class CveResult:
    cve: str
    cwes: list[str]
    placeholders: list[str]
    capecs: list[str]
    chain_techniques: list[str]  # techniques reached by the strict chain, current in ATT&CK
    chain_status: str
    techniques: list[tuple[str, str, str, str]]  # (role, technique, source, note)
    vector: tuple[str, str, str]


def strict_chain(cve: str, cwes: list[str], placeholders: list[str], libs: Libraries) -> tuple[
        list[str], list[str], str, list[dict]]:
    """CAPECs, current techniques, status and the rows of chain.csv of CVE -> CWE -> CAPEC -> ATT&CK."""
    rows = []
    if not cwes:
        return [], [], f"unmapped at CWE: NVD gives {'/'.join(placeholders) or 'no weakness'}", [
            {"cve": cve, "cwe": "/".join(placeholders), "status": "no CWE in NVD"}]
    capecs, techniques = set(), set()
    for cwe in cwes:
        linked = libs.capec.by_cwe.get(cwe, [])
        base = {"cve": cve, "cwe": cwe, "cwe_name": libs.cwe.names.get(cwe, ""),
                "cwe_usage": libs.cwe.usage.get(cwe, "")}
        if cwe not in libs.cwe.names:
            raise MapperError(f"{cve}: {cwe} is not in CWE {libs.cwe.version}")
        if not linked:
            rows.append(base | {"status": "no CAPEC lists this CWE"})
        for cid in linked:
            capecs.add(cid)
            cap = base | {"capec": cid, "capec_name": libs.capec.names[cid], "capec_status": libs.capec.status[cid]}
            if not libs.capec.attack[cid]:
                rows.append(cap | {"status": "no ATT&CK mapping in CAPEC"})
            for tid in libs.capec.attack[cid]:
                current, note = libs.attack.resolve(tid)
                if current:
                    techniques.add(current)
                tactics = ";".join(libs.attack.techniques[current].tactics) if current else ""
                rows.append(cap | {"technique": tid, "current_technique": current or "", "tactics": tactics,
                                   "status": "mapped" if current else note, "note": note if current else ""})
    if not capecs:
        status = "unmapped at CAPEC: no CAPEC lists " + "/".join(cwes)
    elif not techniques:
        status = f"unmapped at ATT&CK: none of {len(capecs)} CAPEC patterns maps to a current technique"
    else:
        status = "mapped"
    return sorted(capecs, key=lambda c: int(c.split("-")[1])), sorted(techniques), status, rows


def map_cves(weaknesses: list[Weakness], records: dict[str, dict], vectors: dict[str, tuple[str, str, str]],
             libs: Libraries) -> tuple[
        dict[str, CveResult], list[dict]]:
    results, chain_rows = {}, []
    zones_of: dict[str, set] = defaultdict(set)
    for w in weaknesses:
        if w.kind == "cve":
            zones_of[w.id].add(w.zone)
    for cve in sorted(zones_of):
        record = records[cve]
        cwes, placeholders = nvd_cwes(record)
        capecs, chain_tech, status, rows = strict_chain(cve, cwes, placeholders, libs)
        chain_rows += rows
        vector = vectors[cve]
        techniques = []
        for role, tid, source in libs.ctid.get(cve, []):
            current, note = libs.attack.resolve(tid)
            techniques.append((role, current or tid, source if current else "dropped", note))
        results[cve] = CveResult(cve, cwes, placeholders, capecs, chain_tech, status, techniques, vector)
    return results, chain_rows


def os_platform(os: str) -> str | None:
    """ATT&CK platform of a host's operating system in network.json; None for appliances and embedded systems."""
    if os.startswith("Windows"):
        return "Windows"
    if os.startswith(("Ubuntu", "Debian")):
        return "Linux"
    return None


def mapping_rows(weaknesses: list[Weakness], results: dict[str, CveResult], libs: Libraries,
                 public: set[str], unreached: set[str] = frozenset()) -> list[dict]:
    """One row per (weakness instance, technique, tactic); unmapped instances keep one row with the reason."""
    rows = []
    for w in weaknesses:
        base = {"host": w.host, "zone": w.zone, "vulnerability": w.id}
        entries: list[tuple[str, str, str, str]] = []  # (role, technique, source, note)
        capec = ""
        if w.kind == "cve":
            r = results[w.id]
            base["cwe"] = ";".join(r.cwes) or ";".join(r.placeholders)
            used = [e for e in r.techniques if e[2] != "dropped"]
            for role, tid, _, note in r.techniques:
                if not any(e[1] == tid for e in used):
                    rows.append(base | {"technique": tid, "role": role, "source": "ctid",
                                        "status": f"dropped: {note}"})
            reach = "reached" if w.host in public else "not reached"
            if used:
                entries = []
                for role, tid, source, note in used:
                    if tid in PUBLIC_FACING and w.host not in public:
                        note = f"CTID gives {tid}; {w.host} is not reached from the internet (Task 1), so A-22"
                        tid = RULE_REMOTE
                    entries.append((role, tid, source, note))
                given = {e[1] for e in entries}
                if w.host in public and RULE_REMOTE in given and not given & set(PUBLIC_FACING):
                    # the converse of the adaptation above: the internet reaches the service (A-22)
                    entries.append(("exploitation_technique", RULE_PUBLIC, "rule A-22",
                                    (f"CTID gives only {RULE_REMOTE}; {w.host} is reached from the internet "
                                    f"(Task 1), so A-22 adds {RULE_PUBLIC}")))
            else:
                version, vector, src = r.vector
                tid = rule_technique(attack_vector(vector), w.host in public)
                entries = [("exploitation_technique", tid, "rule A-22",
                            f"CVSS {version} {vector} ({src}); {w.host} {reach} from the internet")]
        else:
            if w.id not in MISCONFIGURATIONS:
                rows.append(base | {"status": "unmapped: no CWE/CAPEC chosen for this misconfiguration"})
                continue
            cwe, capec = MISCONFIGURATIONS[w.id]
            if cwe not in libs.cwe.names or capec not in libs.capec.names:
                raise MapperError(f"{w.id}: {cwe} or {capec} not in the pinned catalogues")
            base["cwe"] = cwe
            for tid in libs.capec.attack[capec]:
                current, note = libs.attack.resolve(tid)
                if current:
                    entries.append(("capec_mapping", current, "capec A-23", note))
                else:
                    rows.append(base | {"capec": capec, "technique": tid, "source": "capec A-23",
                                        "status": f"dropped: {note}"})
            if not entries:
                rows.append(base | {"capec": capec, "status": f"unmapped: {capec} maps to no current technique"})
                continue
        merged: dict[str, list] = {}
        for role, tid, source, note in entries:
            merged.setdefault(tid, [set(), source, note])[0].add(role)
        tactic_names = {short: name for short, _, name in libs.attack.tactics}
        for tid, (roles, source, note) in sorted(merged.items()):
            technique = libs.attack.techniques[tid]
            if not technique.tactics:
                raise MapperError(f"{tid} has no tactic in ATT&CK {libs.attack.version}")
            common = {"capec": capec, "technique": tid, "technique_name": technique.name,
                      "role": ";".join(sorted(roles)),
                      "source": source.split(" ")[0] if source.startswith("ctid") else source}
            for tactic in [t for t in technique.tactics if t in OUTSIDE]:
                # done before the intrusion, outside the network (section 5.3): kept, but not a step on the host
                outside = (f"{tactic_names.get(tactic, tactic)} is done outside the network (ATT&CK platform PRE): "
                           f"not a step on {w.host}, so no STRIDE tag and not counted")
                rows.append(base | common | {"tactic": tactic, "stride": stride(tactic, tid), "property": "",
                                             "status": OUTSIDE_STATUS,
                                             "note": "; ".join(filter(None, [note, outside]))})
            tactics = [t for t in technique.tactics if t not in OUTSIDE]
            if not tactics:
                continue
            platform = os_platform(w.os)
            # PRE: done on the attacker's own infrastructure, so not about the host (section 5.3)
            if platform and technique.platforms and "PRE" not in technique.platforms and platform not in technique.platforms:
                wrong = f"{tid} is for {', '.join(technique.platforms)}, but {w.host} runs {w.os}; kept as given"
                note = "; ".join(filter(None, [note, wrong]))
            if w.host in unreached:
                note = "; ".join(filter(None, [note, (f"{w.host} is reached by no host and no trust relation "
                                                     "(Task 1): counted as what the weakness would give")]))
            if w.host not in public and INITIAL_ACCESS in tactics:
                # the internet does not reach the host, so the technique cannot be an initial access there
                tactics = [t for t in tactics if t != INITIAL_ACCESS]
                dropped = f"{INITIAL_ACCESS} not counted: {w.host} not reached from the internet (Task 1)"
                note = "; ".join(filter(None, [note, dropped]))
                if not tactics:
                    raise MapperError(f"{w.host} {w.id}: {tid} has no tactic left for a host the internet "
                                      "does not reach")
            for tactic in tactics:
                tag = stride(tactic, tid)
                rows.append(base | common | {"tactic": tactic, "stride": tag, "property": PROPERTY[tag],
                                             "status": "mapped", "note": note})
    return rows


# ---------------------------------------------------------------------------
# the threats of Task 2 (A-25)
# ---------------------------------------------------------------------------
def task2_outputs() -> tuple[list[dict], list[dict]]:
    """The threats of Task 2 and the triggers it considered (output/task2/threats.csv and triggers.csv)."""
    missing = [str(p.relative_to(ROOT)) for p in (THREATS, TRIGGERS) if not p.exists()]
    if missing:
        raise MapperError(f"{' and '.join(missing)} missing: run script/stride.py first")
    tables = []
    for path in (THREATS, TRIGGERS):
        with path.open(encoding="utf-8") as f:
            tables.append(list(csv.DictReader(f)))
    return tables[0], tables[1]


def weakness_rows(host: str, weakness: str, rows: list[dict]) -> list[dict]:
    """The techniques of a weakness on a host: its rows of the mapping with status mapped, with their tactic, STRIDE
    tag and note. A weakness that the mapping leaves without a technique keeps one row with the reason."""
    found = [r for r in rows if r["host"] == host and r["vulnerability"] == weakness]
    if not found:
        raise MapperError(f"Task 2 names {weakness} on {host}, which the mapping does not have")
    mapped = [r for r in found if r["status"] == "mapped"]
    if not mapped:
        reasons = "; ".join(sorted({r["status"] for r in found}))
        return [{"host": host, "status": NO_TECHNIQUE, "note": f"{weakness} on {host} has no technique: {reasons}"}]
    return [{"host": host, "technique": r["technique"], "technique_name": r["technique_name"],
             "tactic": r["tactic"], "stride": r["stride"], "status": "mapped", "note": r["note"]} for r in mapped]


def pattern_rows(cid: str, host: str, os: str, public: set[str], libs: Libraries) -> list[dict]:
    """The techniques of the CAPEC pattern chosen for a trigger (A-25): CAPEC's own ATT&CK mappings, resolved in the
    pinned release, with every tactic but those outside the network and, as for a weakness (A-22), Initial Access on
    a host that the internet does not reach. A technique for another system than the host's is flagged and kept, as
    in the mapping. host is "" where the technique acts on no host of the network (a flow, an external entity)."""
    if cid not in libs.capec.names:
        raise MapperError(f"{cid} is not in CAPEC {libs.capec.version}")
    if not libs.capec.attack[cid]:
        return [{"host": host, "status": NO_TECHNIQUE,
                 "note": f"{cid} {libs.capec.names[cid]} has no ATT&CK technique in CAPEC {libs.capec.version}"}]
    platform = os_platform(os) if host else None
    rows = []
    for tid in libs.capec.attack[cid]:
        current, note = libs.attack.resolve(tid)
        if current is None:
            rows.append({"host": host, "technique": tid, "status": NO_TECHNIQUE, "note": note})
            continue
        technique = libs.attack.techniques[current]
        platforms = technique.platforms
        if platform and platforms and "PRE" not in platforms and platform not in platforms:
            wrong = f"{current} is for {', '.join(technique.platforms)}, but {host} runs {os}; kept as given"
            note = "; ".join(filter(None, [note, wrong]))
        tactics = [t for t in technique.tactics if t not in OUTSIDE]
        if host and host not in public and INITIAL_ACCESS in tactics:
            tactics = [t for t in tactics if t != INITIAL_ACCESS]
            dropped = f"{INITIAL_ACCESS} not counted: {host} not reached from the internet (Task 1)"
            note = "; ".join(filter(None, [note, dropped]))
        if not tactics:
            rows.append({"host": host, "technique": current, "technique_name": technique.name,
                         "status": NO_TECHNIQUE, "note": "; ".join(filter(None, [note, "no tactic in the network"]))})
        for tactic in tactics:
            rows.append({"host": host, "technique": current, "technique_name": technique.name, "tactic": tactic,
                         "stride": stride(tactic, current), "status": "mapped", "note": note})
    return rows


def threat_rows(threats: list[dict], triggers: list[dict], rows: list[dict], libs: Libraries,
                systems: dict[str, str], public: set[str]) -> list[dict]:
    """One row per (threat, trigger, weakness or pattern, technique, tactic) (A-25). The triggers of a threat are
    the rows of triggers.csv with status used that list it; systems gives the operating system of each host."""
    used = [t for t in triggers if t["status"] == "used"]
    out, seen = [], set()
    for threat in threats:
        if threat["category"] not in CATEGORIES:
            raise MapperError(f"{THREATS.name}, {threat['id']}: unknown STRIDE category {threat['category']!r}")
        mine = [t for t in used if threat["id"] in t["threats"].split()]
        if not mine:
            raise MapperError(f"{TRIGGERS.name}: no used trigger lists {threat['id']}")
        for trigger in mine:
            kind, ref, element = trigger["kind"], trigger["ref"], trigger["element"]
            found: list[tuple[str, list[dict]]] = []  # (weakness or pattern, its rows)
            if kind in WEAKNESS_TRIGGERS:
                found.append((ref, weakness_rows(element, ref, rows)))
            elif kind == "credentials":  # credentials that a weakness exposes: the weakness, wherever it is
                holders = sorted({r["host"] for r in rows if r["vulnerability"] == ref})
                if not holders:
                    raise MapperError(f"{TRIGGERS.name}: the credentials of {element} rest on {ref}, which the "
                                      "mapping does not have")
                found += [(ref, weakness_rows(host, ref, rows)) for host in holders]
            elif kind == "logging":  # the weaknesses and trust relations of its basis, then the record on the host
                if ref not in systems:
                    raise MapperError(f"{TRIGGERS.name}: the logging trigger of {element} names {ref!r}, not a host")
                for item in trigger["basis"].split():
                    if TRUST_ID.match(item):
                        found.append((TRIGGER_PATTERNS["trust"],
                                      pattern_rows(TRIGGER_PATTERNS["trust"], ref, systems[ref], public, libs)))
                    else:
                        found.append((item, weakness_rows(ref, item, rows)))
                found.append((TRIGGER_PATTERNS[kind], pattern_rows(TRIGGER_PATTERNS[kind], ref, systems[ref],
                                                                   public, libs)))
            elif kind in TRIGGER_PATTERNS:
                # the technique acts on the target of a trust relation and on a host exposed to the internet; on no
                # host for a flow or an external entity
                host = element if kind == "trust" or (kind == "internet" and element in systems) else ""
                if kind == "trust" and host not in systems:
                    raise MapperError(f"{TRIGGERS.name}: the trust trigger {ref} is on {element!r}, not a host")
                found.append((TRIGGER_PATTERNS[kind], pattern_rows(TRIGGER_PATTERNS[kind], host,
                                                                   systems.get(host, ""), public, libs)))
            else:
                raise MapperError(f"{TRIGGERS.name}: no rule of A-25 for the trigger kind {kind!r} "
                                  f"({element}, {ref})")
            head = {"threat": threat["id"], "element": threat["element"], "category": threat["category"],
                    "trigger": ref, "kind": kind}
            for via, entries in found:
                for entry in entries:
                    row = head | {"via": via} | entry
                    key = tuple(row.get(c, "") for c in THREAT_COLUMNS)
                    if key not in seen:  # two trust relations in one logging basis give the same rows
                        seen.add(key)
                        out.append(row)
    return out


def threat_counts(trows: list[dict], libs: Libraries) -> list[dict]:
    """Per tactic, in the order of the matrix: the threats with at least one technique there, in all and per STRIDE
    category of the threat."""
    mapped = [r for r in trows if r["status"] == "mapped"]
    out = []
    for short, ta, name in libs.attack.tactics:
        in_tactic = [r for r in mapped if r["tactic"] == short]
        row = {"tactic": short, "tactic_id": ta, "tactic_name": name,
               ALL_THREATS: len({r["threat"] for r in in_tactic})}
        for category in CATEGORIES:
            row[category] = len({r["threat"] for r in in_tactic if r["category"] == category})
        out.append(row)
    return out


def threat_summary(threats: list[dict], trows: list[dict], tcounts: list[dict], libs: Libraries,
                   rows: list[dict]) -> dict:
    """The counts of the threat mapping: how many threats have a technique, and through what. rows: the mapping."""
    mapped = [r for r in trows if r["status"] == "mapped"]
    patterns = set(TRIGGER_PATTERNS.values())
    ids = [t["id"] for t in threats]
    with_technique = {r["threat"] for r in mapped}
    through_weakness = {r["threat"] for r in mapped if r["via"] not in patterns}
    through_pattern = {r["threat"] for r in mapped if r["via"] in patterns}
    own_tag = {r["threat"] for r in mapped if r["stride"] == r["category"]}  # a technique tagged with its category

    def count(n: int, d: int) -> dict:
        return {"count": n, "of": d, "percent": round(100 * n / d, 1) if d else 0.0}

    return {
        "threats": len(ids),
        "with_technique": count(len(with_technique), len(ids)),
        "only_through_weakness": len(through_weakness - through_pattern),
        "only_through_pattern": len(through_pattern - through_weakness),
        "through_both": len(through_weakness & through_pattern),
        "no_technique": {t: "; ".join(sorted({r["note"] for r in trows if r["threat"] == t}))
                         for t in ids if t not in with_technique},
        "per_category": {c: count(len({t["id"] for t in threats if t["category"] == c} & with_technique),
                                  sum(t["category"] == c for t in threats)) for c in CATEGORIES},
        "with_own_category_tag": {c: len({t["id"] for t in threats if t["category"] == c} & own_tag)
                                  for c in CATEGORIES},
        "patterns": {cid: {"name": libs.capec.names[cid], "status": libs.capec.status[cid],
                           "techniques": sorted({r["technique"] for r in mapped if r["via"] == cid}),
                           "threats": len({r["threat"] for r in mapped if r["via"] == cid})}
                     for cid in sorted(patterns, key=lambda c: int(c.split("-")[1]))},
        "distinct_techniques": len({r["technique"] for r in mapped}),
        # with those of the mapping: the techniques that the report's table names (report_techniques)
        "distinct_techniques_with_the_mapping": len({r["technique"] for r in [*rows, *trows]
                                                     if r["status"] == "mapped"}),
        "rows": len(trows),
        "per_tactic": {c["tactic"]: {k: c[k] for k in [ALL_THREATS, *CATEGORIES]} for c in tcounts},
    }


# ===========================================================================
# outputs
# ===========================================================================
MAPPING_COLUMNS = ["host", "zone", "vulnerability", "cwe", "capec", "technique", "technique_name", "tactic",
                   "stride", "property", "role", "source", "status", "note"]
CHAIN_COLUMNS = ["cve", "cwe", "cwe_name", "cwe_usage", "capec", "capec_name", "capec_status", "technique",
                 "current_technique", "tactics", "status", "note"]
COVERAGE_COLUMNS = ["cve", "hosts", "cwe", "cwe_usage", "capec_count", "chain_techniques", "chain_status",
                    "technique_source", "techniques", "vector"]
THREAT_COLUMNS = ["threat", "element", "category", "trigger", "kind", "via", "host", "technique", "technique_name",
                  "tactic", "stride", "status", "note"]


def write_csv(path: Path, columns: list[str], rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, columns, restval="", extrasaction="raise", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def coverage(weaknesses: list[Weakness], results: dict[str, CveResult], rows: list[dict],
             libs: Libraries) -> tuple[list[dict], dict]:
    hosts_of: dict[str, list] = defaultdict(list)
    for w in weaknesses:
        if w.kind == "cve":
            hosts_of[w.id].append(w.host)
    table = []
    for cve, r in results.items():
        mapped = sorted({row["technique"] for row in rows if row["vulnerability"] == cve and row["status"] == "mapped"})
        sources = sorted({row["source"] for row in rows if row["vulnerability"] == cve and row["status"] == "mapped"})
        table.append({
            "cve": cve, "hosts": ";".join(sorted(hosts_of[cve])),
            "cwe": ";".join(r.cwes) or ";".join(r.placeholders),
            "cwe_usage": ";".join(libs.cwe.usage.get(c, "") for c in r.cwes),
            "capec_count": len(r.capecs), "chain_techniques": ";".join(r.chain_techniques),
            "chain_status": r.chain_status, "technique_source": ";".join(sources),
            "techniques": ";".join(mapped), "vector": r.vector[1],
        })
    cves = list(results.values())
    instances = [w for w in weaknesses if w.kind == "cve"]
    mapped_cves = {row["vulnerability"] for row in rows if row["status"] == "mapped"}

    def pct(n: int, d: int) -> float:
        return round(100 * n / d, 1) if d else 0.0

    def count(n: int, d: int) -> dict:
        return {"count": n, "of": d, "percent": pct(n, d)}

    by_source = defaultdict(int)
    for t in table:
        by_source[t["technique_source"] or "none"] += 1
    stages = {
        "cwe": sum(bool(r.cwes) for r in cves),
        "capec": sum(bool(r.capecs) for r in cves),
        "attack": sum(bool(r.chain_techniques) for r in cves),
    }
    misconfigs = [w for w in weaknesses if w.kind == "misconfiguration"]
    summary = {
        "versions": libs.versions,
        "distinct_cves": len(cves),
        "cve_instances": len(instances),
        "cve_hosts": len({w.host for w in instances}),
        "misconfigurations": len(misconfigs),
        "strict_chain_per_cve": {k: count(v, len(cves)) for k, v in stages.items()},
        "strict_chain_per_instance": {
            k: count(sum(1 for w in instances if bool(
                {"cwe": results[w.id].cwes, "capec": results[w.id].capecs,
                 "attack": results[w.id].chain_techniques}[k])), len(instances))
            for k in stages
        },
        "mapped_to_attack_per_cve": count(sum(c in mapped_cves for c in results), len(cves)),
        "mapped_to_attack_per_instance": count(sum(w.id in mapped_cves for w in instances), len(instances)),
        "mapped_misconfigurations": count(sum(w.id in mapped_cves for w in misconfigs), len(misconfigs)),
        "technique_source_per_cve": dict(sorted(by_source.items())),
        "unmapped_strict_chain": {r.cve: r.chain_status for r in cves if r.chain_status != "mapped"},
        "dropped": sorted({f"{row['vulnerability']} {row['technique']}: {row['status']}"
                           for row in rows if row["status"].startswith("dropped")}),
        "outside_the_network": sorted({f"{row['host']} {row['vulnerability']} {row['technique']}: {row['tactic']}"
                                       for row in rows if row["status"] == OUTSIDE_STATUS}),
        "distinct_techniques": len({row["technique"] for row in rows if row["status"] == "mapped"}),
    }
    return table, summary


def tactic_counts(rows: list[dict], chain_rows: list[dict], libs: Libraries, zones: list[str]) -> list[dict]:
    mapped = [r for r in rows if r["status"] == "mapped"]
    chain = {(r["current_technique"]) for r in chain_rows if r.get("current_technique")}
    out = []
    for short, ta, name in libs.attack.tactics:
        in_tactic = [r for r in mapped if r["tactic"] == short]
        row = {
            "tactic": short, "tactic_id": ta, "tactic_name": name,
            "stride": TACTIC_STRIDE[short],
            "techniques": len({r["technique"] for r in in_tactic}),
            "instances": len({(r["host"], r["vulnerability"], r["technique"]) for r in in_tactic}),
            "strict_chain_techniques": len({t for t in chain if short in libs.attack.techniques[t].tactics}),
        }
        for zone in zones:
            row[zone] = len({r["technique"] for r in in_tactic if r["zone"] == zone})
        out.append(row)
    return out


MARKS = ((UNREACHED_FLAG, "*"), (PLATFORM_FLAG, "\u2020"))  # flag of the note column -> mark in the heat map


def marked_cells(rows: list[dict], columns: dict[str, Callable[[dict], bool]], unit: str,
                 marks: tuple[tuple[str, str], ...]) -> dict[tuple[str, str], str]:
    """Marks of a heat map, by (tactic, column): the symbol of each flag of the note column without whose rows the
    count of distinct `unit` values in the cell would be lower. columns: name -> test of a row's membership."""
    mapped = [r for r in rows if r["status"] == "mapped"]
    found = {}
    for column, member in columns.items():
        in_column = [r for r in mapped if member(r)]
        for tactic in sorted({r["tactic"] for r in in_column}):
            in_cell = [r for r in in_column if r["tactic"] == tactic]
            count = len({r[unit] for r in in_cell})
            mark = "".join(symbol for flag, symbol in marks
                           if len({r[unit] for r in in_cell if flag not in r["note"]}) < count)
            if mark:
                found[(tactic, column)] = mark
    return found


def cell_marks(rows: list[dict], zones: list[str]) -> dict[tuple[str, str], str]:
    """Marks of the heat map, by (tactic, column): '*' where the count would be lower without the rows on hosts
    that nothing reaches, a dagger where it would be lower without the techniques flagged for another platform."""
    columns = {WHOLE: lambda r: True} | {zone: (lambda r, zone=zone: r["zone"] == zone) for zone in zones}
    return marked_cells(rows, columns, "technique", MARKS)


def threat_marks(trows: list[dict]) -> dict[tuple[str, str], str]:
    """Marks of the threat heat map, by (tactic, column): a dagger where the count of threats would be lower without
    the techniques flagged for another platform. The threats on hosts that nothing reaches are those of Task 2,
    which lists them where a local user can act: they are not marked."""
    columns = {ALL_THREATS: lambda r: True} | {c: (lambda r, c=c: r["category"] == c) for c in CATEGORIES}
    return marked_cells(trows, columns, "threat", tuple(m for m in MARKS if m[0] == PLATFORM_FLAG))


def tex(text: object) -> str:
    """Text escaped for LaTeX."""
    return str(text).replace("\\", r"\textbackslash{}").replace("&", r"\&").replace("_", r"\_").replace(
        "%", r"\%").replace("#", r"\#")


def report_numbers(summary: dict, table: list[dict], counts: list[dict], chain_rows: list[dict],
                   rows: list[dict]) -> str:
    """LaTeX macros with every figure that the report quotes."""
    chain, per_instance = summary["strict_chain_per_cve"], summary["strict_chain_per_instance"]
    source = summary["technique_source_per_cve"]
    versions = summary["versions"]
    tactic = {c["tactic"]: c for c in counts}

    def with_source(name: str) -> int:
        return sum(n for k, n in source.items() if name in k.split(";"))

    def pct(n: int) -> float:
        return round(100 * n / summary["distinct_cves"], 1) if summary["distinct_cves"] else 0.0

    unreached = [r for r in rows if r["status"] == "mapped" and UNREACHED_FLAG in r["note"]]
    reachable = [r for r in rows if r["status"] == "mapped" and UNREACHED_FLAG not in r["note"]]
    ctid = with_source("ctid-kev") + with_source("ctid-cve")
    numbers = {
        "CVEs": summary["distinct_cves"],
        "Instances": summary["cve_instances"],
        "CVEHosts": summary["cve_hosts"],
        "Misconf": summary["misconfigurations"],
        "ChainCWE": chain["cwe"]["count"], "ChainCWEpct": chain["cwe"]["percent"],
        "ChainCAPEC": chain["capec"]["count"], "ChainCAPECpct": chain["capec"]["percent"],
        "ChainATTACK": chain["attack"]["count"], "ChainATTACKpct": chain["attack"]["percent"],
        "ChainATTACKinst": per_instance["attack"]["count"], "ChainATTACKinstpct": per_instance["attack"]["percent"],
        "NoCWE": sum(c["chain_status"].startswith("unmapped at CWE") for c in table),
        "NoCAPEC": sum(c["chain_status"].startswith("unmapped at CAPEC") for c in table),
        "NoATTACK": sum(c["chain_status"].startswith("unmapped at ATT&CK") for c in table),
        "Discouraged": sum("Discouraged" in c["cwe_usage"].split(";") for c in table),
        "ChainTechniques": len({r["current_technique"] for r in chain_rows if r.get("current_technique")}),
        "ChainCAPECs": len({r["capec"] for r in chain_rows if r.get("capec")}),
        "ChainCAPECsMapped": len({r["capec"] for r in chain_rows if r.get("current_technique")}),
        "Mapped": summary["mapped_to_attack_per_cve"]["count"],
        "Mappedpct": summary["mapped_to_attack_per_cve"]["percent"],
        "MappedInst": summary["mapped_to_attack_per_instance"]["count"],
        "MappedInstpct": summary["mapped_to_attack_per_instance"]["percent"],
        "MappedMisconf": summary["mapped_misconfigurations"]["count"],
        "Kev": with_source("ctid-kev"), "CtidCve": with_source("ctid-cve"),
        "Rule": source.get("rule A-22", 0),  # CVEs whose only technique source is the rule
        "Rulepct": pct(source.get("rule A-22", 0)),
        "Ctid": ctid, "Ctidpct": pct(ctid),
        "RuleAdded": sum(n for k, n in source.items() if "rule A-22" in k.split(";") and k != "rule A-22"),
        "Techniques": summary["distinct_techniques"],
        "Dropped": len(summary["dropped"]),
        "TacticsReached": sum(c["techniques"] > 0 for c in counts),
        "TacticsTotal": len(counts),
        "Adapted": len({(r["host"], r["vulnerability"]) for r in rows
                        if r["note"].startswith("CTID gives") and not r["note"].startswith("CTID gives only")}),
        "Unreached": len({r["host"] for r in unreached}),
        "UnreachedHosts": ", ".join(sorted({r["host"] for r in unreached})),
        # the same counts without the weaknesses on hosts that nothing reaches
        "ReachableTechniques": len({r["technique"] for r in reachable}),
        "ReachableTactics": len({r["tactic"] for r in reachable}),
        "ReachableLateral": len({(r["host"], r["vulnerability"], r["technique"]) for r in reachable
                                 if r["tactic"] == "lateral-movement"}),
        "ReachableLateralZones": len({r["zone"] for r in reachable if r["tactic"] == "lateral-movement"}),
        "ReachableImpact": len({r["technique"] for r in reachable if r["tactic"] == "impact"}),
        "ReachableCredential": len({r["technique"] for r in reachable if r["tactic"] == "credential-access"}),
        "ReachableStealth": len({r["technique"] for r in reachable if r["tactic"] == "stealth"}),
        "UnreachedRows": len(unreached),
        "Adds": len({(r["host"], r["vulnerability"]) for r in rows if r["note"].startswith("CTID gives only")}),
        "InitialInstances": tactic["initial-access"]["instances"],
        "LateralInstances": tactic["lateral-movement"]["instances"],
        "ImpactTechniques": tactic["impact"]["techniques"],
        "ChainStealth": tactic["stealth"]["strict_chain_techniques"],
        "AttackVersion": versions["attack"], "CapecVersion": versions["capec"], "CweVersion": versions["cwe"],
    }
    if "threats" in summary:
        numbers |= threat_numbers(summary["threats"])
    lines = ["% Generated by script/mapper.py: do not edit."]
    lines += [f"\\newcommand{{\\tThree{name}}}{{{value}}}" for name, value in numbers.items()]
    return "\n".join(lines) + "\n"


def threat_numbers(threats: dict) -> dict:
    """The macros of the threat mapping, named without their prefix tThree."""
    with_technique, per_tactic = threats["with_technique"], threats["per_tactic"]
    return {
        "Threats": threats["threats"],
        "ThreatsMapped": with_technique["count"], "ThreatsMappedpct": with_technique["percent"],
        "ThreatsWeakness": threats["only_through_weakness"],  # through a weakness only
        "ThreatsPattern": threats["only_through_pattern"],  # through a CAPEC pattern only
        "ThreatsBoth": threats["through_both"],
        "ThreatsNone": len(threats["no_technique"]),
        "ThreatsNoneIds": ", ".join(threats["no_technique"]),
        "ThreatTechniques": threats["distinct_techniques"],
        "ThreatsOwnTag": sum(threats["with_own_category_tag"].values()),  # with a technique tagged their category
        "ThreatTacticsReached": sum(c[ALL_THREATS] > 0 for c in per_tactic.values()),
        "ThreatsInitial": per_tactic[INITIAL_ACCESS][ALL_THREATS],
        "TechniquesListed": threats["distinct_techniques_with_the_mapping"],
        "ThreatsTrust": threats["patterns"][TRIGGER_PATTERNS["trust"]]["threats"],
        "ThreatsLogging": threats["patterns"][TRIGGER_PATTERNS["logging"]]["threats"],
        "ThreatsFlow": threats["patterns"][TRIGGER_PATTERNS["flow"]]["threats"],
        "ThreatsInternet": threats["patterns"][TRIGGER_PATTERNS["internet"]]["threats"],
    }


def report_coverage(table: list[dict]) -> str:
    """LaTeX table: for each CVE, where the strict chain stops and where the technique comes from."""
    stop = {"unmapped at CWE": "CWE", "unmapped at CAPEC": "CAPEC", "unmapped at ATT&CK": "ATT\\&CK"}
    lines = ["% Generated by script/mapper.py: do not edit.",
             r"\begin{tabularx}{\linewidth}{@{}ll>{\raggedright}p{2.4cm}ll>{\raggedright\arraybackslash}X@{}}",
             r"\toprule",
             r"CVE & Hosts & CWE (NVD) & Strict chain & Source & Techniques used \\", r"\midrule"]
    for c in table:
        status = next((v for k, v in stop.items() if c["chain_status"].startswith(k)), None)
        chain = f"stops at {status}" if status else "reaches ATT\\&CK"
        cwe = tex(c["cwe"].replace(";", ", ")).replace("NVD-CWE-noinfo", "none")
        lines.append(" & ".join([c["cve"], tex(c["hosts"].replace(";", ", ")), cwe, chain,
                                 tex(c["technique_source"].replace(";", " + ")), tex(c["techniques"].replace(";", ", "))]) + r" \\")
    lines += [r"\bottomrule", r"\end{tabularx}"]
    return "\n".join(lines) + "\n"


def report_tactics(counts: list[dict]) -> str:
    """LaTeX table: tactic, STRIDE tag, techniques used, instances, techniques of the strict chain alone."""
    lines = ["% Generated by script/mapper.py: do not edit.",
             r"\begin{tabular}{@{}llrrr@{}}", r"\toprule",
             r"Tactic & STRIDE tag & Techniques & Instances & Strict chain \\", r"\midrule"]
    for c in counts:
        tag = f"{c['stride']} (outside the network)" if c["tactic"] in OUTSIDE else c["stride"]
        lines.append(f"{tex(c['tactic_name'])} ({c['tactic_id']}) & {tex(tag)} & {c['techniques']} & "
                     f"{c['instances']} & {c['strict_chain_techniques']} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    return "\n".join(lines) + "\n"


def report_techniques(rows: list[dict], trows: list[dict], libs: Libraries) -> str:
    """LaTeX table: every technique that the mapping or the threat mapping gives (status mapped), by ID, with its
    name in ATT&CK, in two pairs of columns, so that the report names each technique it cites."""
    used = sorted({r["technique"] for r in [*rows, *trows] if r["status"] == "mapped"})
    half = (len(used) + 1) // 2
    lines = ["% Generated by script/mapper.py: do not edit.",
             r"\begin{tabularx}{\linewidth}{@{}l>{\raggedright}X@{\hspace{1.5em}}l>{\raggedright\arraybackslash}X@{}}",
             r"\toprule", r"ID & Technique & ID & Technique \\", r"\midrule"]
    for i in range(half):
        pair = [used[i], tex(libs.attack.techniques[used[i]].name)]
        if i + half < len(used):
            pair += [used[i + half], tex(libs.attack.techniques[used[i + half]].name)]
        else:
            pair += ["", ""]
        lines.append(" & ".join(pair) + r" \\")
    lines += [r"\bottomrule", r"\end{tabularx}"]
    return "\n".join(lines) + "\n"


# one blue hue, light -> dark, one step per bin of counts; zero is the white surface
RAMP = ["#ffffff", "#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"]
DARK = 5  # the steps of RAMP from which a count is written in white


def draw_heatmap(path: Path, tactics: list[tuple[str, str, str]], columns: list[str], data: list[list[int]],
                 labels: list[list[str]], bounds: list[float], title: str, legend: list[str],
                 column_size: float | None = None) -> None:
    """Tactics (rows: short name, TA id, name, in the order of the matrix) by columns, with the bounds of the steps
    of RAMP; the tactics outside the network are hatched. Drawn at the width of the report's text, so that its text
    prints at its own size; column_size, if given, is the font size of the column names."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.colors import BoundaryNorm, ListedColormap
    from matplotlib.patches import Rectangle

    cmap = ListedColormap(RAMP)
    norm = BoundaryNorm(bounds, len(RAMP))

    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8, "hatch.linewidth": 0.5})
    fig, ax = plt.subplots(figsize=(6.3, 4.7), dpi=300)
    ax.imshow(data, cmap=cmap, norm=norm, aspect="auto")
    outside = [y for y, (short, _, _) in enumerate(tactics) if short in OUTSIDE]
    for y in outside:
        ax.add_patch(Rectangle((-0.5, y - 0.5), len(columns), 1, fill=False, hatch="////", edgecolor="#b8b8b8",
                               linewidth=0))
    if outside:
        ax.text((len(columns) - 1) / 2, sum(outside) / len(outside), "outside the network: not counted",
                ha="center", va="center", fontsize=7.5, style="italic", color="#404040",
                bbox={"facecolor": "white", "edgecolor": "none", "pad": 1.5})
    for y, row in enumerate(data):
        for x, value in enumerate(row):
            if value:
                ax.text(x, y, labels[y][x], ha="center", va="center", fontsize=8,
                        color="white" if bisect.bisect_right(bounds, value) - 1 >= DARK else "#1a1a1a",
                        fontweight="bold" if x == 0 else "normal")
    ax.set_yticks(range(len(tactics)), [f"{name} ({ta})" for _, ta, name in tactics])
    ax.set_xticks(range(len(columns)), columns, **({"fontsize": column_size} if column_size else {}))
    ax.xaxis.tick_top()
    ax.set_xticks([x - 0.5 for x in range(1, len(columns))], minor=True)
    ax.set_yticks([y - 0.5 for y in range(1, len(tactics))], minor=True)
    ax.grid(which="minor", color="#e0e0e0", linewidth=0.6)
    ax.axvline(0.5, color="#555555", linewidth=1.0)
    ax.tick_params(which="both", length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.set_title(title, fontsize=8.5, loc="left")
    fig.text(0.01, 0.01, "\n".join(legend), fontsize=7, color="#404040", ha="left", va="bottom", linespacing=1.4)
    fig.tight_layout(rect=(0, 0.035 * len(legend), 1, 1))
    fig.savefig(path, metadata={"Software": None})
    plt.close(fig)


def heatmap(counts: list[dict], zones: list[str], libs: Libraries, path: Path, rows: list[dict]) -> None:
    """Tactics (rows, in the order of the matrix) by zone (columns), cell = distinct techniques in the network.
    The tactics outside the network are hatched, and the counts raised by flagged rows are marked (cell_marks)."""
    keys = [WHOLE] + zones
    data = [[c["techniques"]] + [c[z] for z in zones] for c in counts]
    marks = cell_marks(rows, zones)
    labels = [[f"{value}{marks.get((counts[y]['tactic'], keys[x]), '')}" for x, value in enumerate(row)]
              for y, row in enumerate(data)]
    mapped = [r for r in rows if r["status"] == "mapped"]
    unreached = sorted({r["host"] for r in mapped if UNREACHED_FLAG in r["note"]})
    platform = sorted({f"{r['technique']} on {r['host']}" for r in mapped if PLATFORM_FLAG in r["note"]})
    legend = []
    if unreached:
        legend.append(f"* lower without the weaknesses of the hosts that nothing reaches ({', '.join(unreached)})")
    if platform:
        legend.append(f"\u2020 lower without the techniques given for another system ({', '.join(platform)})")
    # one step per count, the last step for 7 or more
    draw_heatmap(path, [(c["tactic"], c["tactic_id"], c["tactic_name"]) for c in counts], ["Whole\nnetwork"] + zones,
                 data, labels, [v - 0.5 for v in range(len(RAMP))] + [10_000],
                 f"Distinct ATT&CK techniques per tactic and zone (ATT&CK Enterprise {libs.attack.version})", legend)


# Steps of RAMP for the counts of threats: 0, 1-5, 6-10, 11-20, 21-30, 31-50, 51-80, 81 or more.
THREAT_BOUNDS = [-0.5, 0.5, 5.5, 10.5, 20.5, 30.5, 50.5, 80.5, 10_000]


def threat_heatmap(tcounts: list[dict], libs: Libraries, path: Path, trows: list[dict]) -> None:
    """Tactics (rows, in the order of the matrix) by STRIDE category of the threats of Task 2 (columns), cell = the
    threats of the category with at least one technique in the tactic; the first column counts every threat.
    The counts raised by techniques flagged for another platform are marked (threat_marks)."""
    keys = [ALL_THREATS, *CATEGORIES]
    data = [[c[k] for k in keys] for c in tcounts]
    marks = threat_marks(trows)
    labels = [[f"{value}{marks.get((tcounts[y]['tactic'], keys[x]), '')}" for x, value in enumerate(row)]
              for y, row in enumerate(data)]
    # the flagged techniques without which a marked count would be lower
    mapped = [r for r in trows if r["status"] == "mapped"]
    flagged = set()
    for tactic, column in marks:
        in_cell = [r for r in mapped if r["tactic"] == tactic and column in (ALL_THREATS, r["category"])]
        clean = {r["threat"] for r in in_cell if PLATFORM_FLAG not in r["note"]}
        flagged |= {f"{r['technique']} on {r['host']}" for r in in_cell if r["threat"] not in clean}
    legend = []
    if flagged:
        legend.append(f"\u2020 lower without the techniques given for another system ({', '.join(sorted(flagged))})")
    columns = ["All\nthreats", "Spoofing", "Tampering", "Repudiation", "Information\ndisclosure", "Denial of\nservice",
               "Elevation of\nprivilege"]
    # the names of the categories are longer than those of the zones: one point smaller, so that none overlaps
    draw_heatmap(path, [(c["tactic"], c["tactic_id"], c["tactic_name"]) for c in tcounts], columns, data, labels,
                 THREAT_BOUNDS, f"Threats of Task 2 with a technique in the tactic (ATT&CK Enterprise "
                 f"{libs.attack.version})", legend, column_size=7)


# ===========================================================================
def build() -> dict:
    """Run the whole mapping and write output/task3/. Returns the summary."""
    net_path = network_path()
    network = json.loads(net_path.read_text(encoding="utf-8"))
    weaknesses = load_weaknesses(network)
    zones = [z["id"] for z in network["network"].get("zones", []) if z.get("id") != "internet"]
    if not zones:
        raise MapperError("network.zones: missing")
    cves = sorted({w.id for w in weaknesses if w.kind == "cve"})
    records, vectors = nvd_records(cves), cvss_vectors(cves)

    attack_path, attack_entry = catalogue("attack")
    capec_path, capec_entry = catalogue("capec")
    cwe_path, cwe_entry = catalogue("cwe")
    kev_path, kev_entry = catalogue("ctid-kev")
    cve_path, cve_entry = catalogue("ctid-cve")
    with zipfile.ZipFile(cwe_path) as z:
        [member] = [n for n in z.namelist() if n.endswith(".xml")]
        cwe_root = ET.fromstring(z.read(member))
    attack = load_attack(json.loads(attack_path.read_bytes()), attack_entry["version"])
    capec = load_capec(ET.parse(capec_path).getroot())
    cwe = load_cwe(cwe_root)
    if capec.version != capec_entry["version"] or cwe.version != cwe_entry["version"]:
        raise MapperError(f"catalogue versions: CAPEC {capec.version}, CWE {cwe.version} differ from the pins")
    missing = [t for t, _, _ in attack.tactics if t not in TACTIC_STRIDE]
    if missing:
        raise MapperError(f"tactics without a STRIDE rule: {missing}")
    kev = json.loads(kev_path.read_bytes())
    libs = Libraries(attack, capec, cwe, load_ctid(kev, cve_path.read_bytes().decode("utf-8-sig")), {
        "network": net_path.relative_to(ROOT).as_posix(),
        "nvd": f"{NVD_FILE.relative_to(ROOT).as_posix()} and {CVSS_TABLE.relative_to(ROOT).as_posix()}",
        "cwe": cwe.version,
        "capec": capec.version,
        "attack": attack.version,
        "ctid_kev": f"{kev_entry['version']} ({kev['metadata'].get('attack_version')})",
        "ctid_cve": cve_entry["version"],
    })

    results, chain_rows = map_cves(weaknesses, records, vectors, libs)
    public = internet_facing_hosts()
    rows = mapping_rows(weaknesses, results, libs, public, unreached_hosts(network))
    table, summary = coverage(weaknesses, results, rows, libs)
    counts = tactic_counts(rows, chain_rows, libs, zones)
    threats, triggers = task2_outputs()
    systems = {h["id"]: h.get("os", "") for h in network["network"]["hosts"]}
    trows = threat_rows(threats, triggers, rows, libs, systems, public)
    tcounts = threat_counts(trows, libs)
    summary["threats"] = threat_summary(threats, trows, tcounts, libs, rows)

    OUTDIR.mkdir(parents=True, exist_ok=True)
    write_csv(OUTDIR / "mapping.csv", MAPPING_COLUMNS, rows)
    write_csv(OUTDIR / "chain.csv", CHAIN_COLUMNS, chain_rows)
    write_csv(OUTDIR / "coverage.csv", COVERAGE_COLUMNS, table)
    write_csv(OUTDIR / "tactics.csv", ["tactic", "tactic_id", "tactic_name", "stride", "techniques", "instances",
                                       "strict_chain_techniques", *zones], counts)
    write_csv(OUTDIR / "threat_mapping.csv", THREAT_COLUMNS, trows)
    (OUTDIR / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    heatmap(counts, zones, libs, OUTDIR / "heatmap.png", rows)
    threat_heatmap(tcounts, libs, OUTDIR / "threat_heatmap.png", trows)
    tables = {"Coverage": report_coverage(table), "Tactics": report_tactics(counts),
              "Techniques": report_techniques(rows, trows, libs)}
    (OUTDIR / "report.tex").write_text(
        report_numbers(summary, table, counts, chain_rows, rows)
        + "".join(f"\\newcommand{{\\tThreeTable{name}}}{{%\n{text}}}\n" for name, text in tables.items()),
        encoding="utf-8", newline="\n")
    return summary


def main() -> int:
    try:
        summary = build()
    except MapperError as error:
        print(f"MAPPER: {error}", file=sys.stderr)
        return 1
    per_cve = summary["mapped_to_attack_per_cve"]
    chain = summary["strict_chain_per_cve"]["attack"]
    print(f"CVEs mapped to ATT&CK: {per_cve['count']} of {per_cve['of']} ({per_cve['percent']}%); "
          f"by the strict CAPEC chain alone: {chain['count']} ({chain['percent']}%)")
    threats = summary["threats"]
    mapped = threats["with_technique"]
    print(f"threats of Task 2 with an ATT&CK technique: {mapped['count']} of {mapped['of']} ({mapped['percent']}%); "
          f"through a weakness only {threats['only_through_weakness']}, a CAPEC pattern only "
          f"{threats['only_through_pattern']}, both {threats['through_both']}; "
          f"with none: {', '.join(threats['no_technique']) or 'none'}")
    print(f"written to {OUTDIR.relative_to(ROOT)}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
