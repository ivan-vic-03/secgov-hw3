"""LOADER, Task 1: system model of the ACME Retail network.

    uv run script/loader.py                     # the whole Task 1 model, written to output/task1/
    uv run script/loader.py --check FILE        # only validate FILE (exit code 1 if it is rejected)
    uv run script/loader.py --no-render         # skip the PNG files (no Graphviz needed)

Steps
  1. LOADER        read and validate data/network.json, and assignment/network.json as a baseline;
                   malformed input, including anything that is not strict JSON, is rejected with every problem
                   listed at once (JSON path + reason); an unknown key is a warning
  2. MODEL         graph of zones, hosts, services, external entities, flows, rules and trust relations
  3. REACHABILITY  permitted and service-reachable (source, destination, port), with the rules behind each
  4. DFD           Level-1 DFD and the connectivity view, as DOT and PNG (the context-level and Level-0 DFDs
                   are drawn by hand)
  5. EXPORT        output/task1/: model.json, reachability.csv and the tables and numbers of the report

The assumptions cited as A-01 ... A-09 are in docs/assumptions.md.  The tests import this module:
`load_network(path)` returns the validated model, `Reachability(net)` its reachability.
"""

from __future__ import annotations

import argparse
import csv
import itertools
import json
import math
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ORIGINAL = ROOT / "assignment" / "network.json"   # the lecturer's file, never edited
MODIFIED = ROOT / "data" / "network.json"         # the copy with the changes of docs/assumptions.md
OUTDIR = ROOT / "output" / "task1"

INTERNET_ZONE = "internet"   # zone id that the file uses for the outside world
INTERNET = "INTERNET"        # the outside world as one pseudo-node of the model (A-07)

HOST_ID = re.compile(r"^H\d{2,}$")
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
ASSUMPTION_ID = re.compile(r"^A-\d{2}$")
PRIVILEGES = ("none", "user", "root")
GRANTED = ("user", "root")
REQUIRES = ("user on source", "root on source")
CIA = ("confidentiality", "integrity", "availability")
MITIGATION_TYPES = ("patch", "block_flow", "remove_trust", "scale_time", "fix_misconfig", "detect_only")
# The keys of each kind of object of the file.  Any other key is reported as a warning: nothing would use it,
# and it is often a misspelt key.
KEYS = {
    "file": ("metadata", "network", "attacker_scenarios", "goals", "mitigations", "total_mitigation_cost"),
    "metadata": ("name", "version", "hosts", "cvss_version", "note", "derived_from", "changes"),
    "network": ("zones", "hosts", "firewall_rules", "trust_relations", "data_flows"),
    "zone": ("id", "trusted"),
    "host": ("id", "name", "zone", "os", "role", "criticality", "services", "vulnerabilities", "accounts",
             "data_assets", "misconfigurations"),
    "service": ("name", "product", "version", "port", "assumption"),
    "vulnerability": ("cve", "service"),
    "account": ("user", "privilege"),
    "misconfiguration": ("id", "description", "service", "grants"),
    "rule": ("src_zone", "src_host", "dst_zone", "dst_host", "ports", "action"),
    "trust relation": ("id", "from_host", "to_host", "type", "grants", "requires"),
    "data flow": ("id", "src", "dst", "protocol", "data"),
    "scenario": ("id", "name", "entry_zone", "entry_host", "initial_privilege"),
    "goal": ("id", "host", "privilege", "property", "description"),
    "mitigation": ("id", "name", "cost", "type"),
}
MITIGATION_KEYS = {"patch": ("targets",), "fix_misconfig": ("targets",), "block_flow": ("flows",),
                   "remove_trust": ("trusts",), "scale_time": ("factor", "scope"), "detect_only": ()}
MAX_DEPTH = 100          # levels of nesting accepted; the format itself needs at most 7


# ===========================================================================
# 1. the model
# ===========================================================================
@dataclass(frozen=True)
class Zone:
    id: str
    trusted: bool                  # the value declared in the file, not an assessment (A-03)


@dataclass(frozen=True)
class Service:
    name: str
    product: str
    version: str
    port: int                      # 0 = local component, not network surface (A-04)
    assumption: str = ""           # id of the assumption that added it, if any

    @property
    def is_network_service(self) -> bool:
        return self.port > 0


@dataclass(frozen=True)
class Vulnerability:
    cve: str
    service: str


@dataclass(frozen=True)
class Account:
    user: str
    privilege: str


@dataclass(frozen=True)
class Misconfiguration:
    id: str
    description: str
    service: str
    grants: str


@dataclass(frozen=True)
class Host:
    id: str
    name: str
    zone: str
    os: str
    role: str
    criticality: int
    services: tuple[Service, ...]
    vulnerabilities: tuple[Vulnerability, ...]
    accounts: tuple[Account, ...]
    data_assets: tuple[str, ...]
    misconfigurations: tuple[Misconfiguration, ...] = ()

    def services_on_port(self, port: int) -> list[Service]:
        return [s for s in self.services if s.is_network_service and s.port == port]


@dataclass(frozen=True)
class FirewallRule:
    index: int                     # 1-based position in the file: the file has no rule ids
    src_zone: str
    src_host: str                  # host id or "*"
    dst_zone: str
    dst_host: str
    ports: tuple[int, ...]
    action: str

    @property
    def rule_id(self) -> str:
        return f"R{self.index}"


@dataclass(frozen=True)
class TrustRelation:
    id: str
    from_host: str
    to_host: str
    type: str
    grants: str
    requires: str | None = None


@dataclass(frozen=True)
class DataFlow:
    id: str
    src: str                       # host id or external entity (ext-...)
    dst: str
    protocol: str
    data: str


@dataclass
class Network:
    metadata: dict
    zones: dict[str, Zone]
    hosts: dict[str, Host]
    firewall_rules: list[FirewallRule]
    trust_relations: list[TrustRelation]
    data_flows: list[DataFlow]
    external_entities: list[str]                   # the non-host endpoints of the flows (A-07)
    # Used by later tasks; validated here and passed on unchanged.
    attacker_scenarios: list[dict] = field(default_factory=list)
    goals: list[dict] = field(default_factory=list)
    mitigations: list[dict] = field(default_factory=list)
    total_mitigation_cost: int = 0

    @property
    def name(self) -> str:
        return self.metadata.get("name", "")

    def zone_of(self, node: str) -> str:
        """Zone of a host; external entities and the INTERNET node are in the internet zone."""
        return self.hosts[node].zone if node in self.hosts else INTERNET_ZONE

    def hosts_in_zone(self, zone_id: str) -> list[Host]:
        return [h for h in self.hosts.values() if h.zone == zone_id]

    def is_trusted(self, zone_id: str) -> bool:
        return self.zones[zone_id].trusted


def dfd_type(host: Host) -> str:
    """A-08: a host whose declared role says 'database' is a data store; every other host is a process.  The
    database hosts also run code (DBMS, kernel), which Task 2 takes into account."""
    return "data store" if "database" in host.role.lower() else "process"


def data_direction(net: Network, flow: DataFlow) -> tuple[str, str]:
    """(from, to): where the data of a declared flow move, as the DFDs draw it (A-06).  The file's src opens the
    connection, the direction that the rules permit and that the reachability keeps.  The data move towards the
    end that keeps them: when the data assets of the source name the flow's data, as such or in the plural, and
    those of the destination do not, the data move from the destination to the source (F5-F7: db-backup, kept
    by H18 as db-backups)."""
    def keeps(node: str) -> bool:
        host = net.hosts.get(node)
        return host is not None and (flow.data in host.data_assets or f"{flow.data}s" in host.data_assets)
    if keeps(flow.src) and not keeps(flow.dst):
        return flow.dst, flow.src
    return flow.src, flow.dst


def boundary_id(zone_id: str) -> str:
    """One trust boundary per zone."""
    return f"TB-{zone_id}"


# ===========================================================================
# 2. validation
# ===========================================================================
class NetworkValidationError(Exception):
    """The input file is rejected.  `errors` lists every problem found."""

    def __init__(self, errors: list[str], warnings: list[str] | None = None, source: str = ""):
        self.errors = errors
        self.warnings = warnings or []
        self.source = source
        head = f"{len(errors)} problem(s) found" + (f" in {source}" if source else "")
        super().__init__(head + ":\n" + "\n".join(f"  - {e}" for e in errors))


_KIND_TEXT = {"str": "a non-empty string", "int": "an integer", "num": "a finite number",
              "bool": "true/false", "list": "a list", "dict": "an object"}


def _kind_ok(value, kind: str) -> bool:
    if kind == "str":
        return isinstance(value, str) and value.strip() != ""
    if kind == "int":                              # bool is a subclass of int: exclude it
        return isinstance(value, int) and not isinstance(value, bool)
    if kind == "num":                              # NaN and infinities are not JSON numbers
        return (isinstance(value, int) and not isinstance(value, bool)) or (
            isinstance(value, float) and math.isfinite(value))
    if kind == "bool":
        return isinstance(value, bool)
    if kind == "list":
        return isinstance(value, list)
    if kind == "dict":
        return isinstance(value, dict)
    raise ValueError(kind)


def _is_str(value) -> bool:
    return isinstance(value, str)


class _Validator:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def err(self, path: str, msg: str) -> None:
        self.errors.append(f"{path}: {msg}")

    def warn(self, path: str, msg: str) -> None:
        self.warnings.append(f"{path}: {msg}")

    def field(self, obj: dict, key: str, kind: str, path: str):
        """obj[key] if present and of the right kind; otherwise an error is recorded and None returned."""
        if key not in obj:
            self.err(path, f"missing required field '{key}'")
            return None
        value = obj[key]
        if not _kind_ok(value, kind):
            if value == "":
                got = "empty string"
            elif isinstance(value, float) and not math.isfinite(value):
                got = repr(value)
            else:
                got = type(value).__name__
            self.err(f"{path}.{key}", f"must be {_KIND_TEXT[kind]}, got {got}")
            return None
        return value

    def known(self, obj: dict, keys: tuple[str, ...], path: str, why: str = "") -> None:
        """Warn about every key that the format does not have: nothing uses it, and it is often a misspelt key."""
        for key in obj:
            if key not in keys:
                self.warn(path, f"unknown key {key!r}" + (f" ({why})" if why else " (not used)"))

    def no_repeats(self, items, path: str) -> None:
        """An error for every item of a list that repeats an earlier one."""
        first: dict[str, int] = {}
        for j, item in enumerate(items or []):
            key = repr(item)
            if key in first:
                self.err(f"{path}[{j}]", f"repeats {item!r}, already listed at [{first[key]}]")
            else:
                first[key] = j

    def choice(self, obj: dict, key: str, allowed: tuple[str, ...], path: str):
        value = self.field(obj, key, "str", path)
        if value is not None and value not in allowed:
            self.err(f"{path}.{key}", f"must be one of {list(allowed)}, got '{value}'")
            return None
        return value

    def port(self, value, path: str, lowest: int) -> bool:
        if not _kind_ok(value, "int") or not lowest <= value <= 65535:
            self.err(path, f"port must be an integer in {lowest}..65535, got {value!r}")
            return False
        return True

    def unique(self, value, seen: set, path: str, what: str) -> None:
        if value is None:
            return
        if value in seen:
            self.err(path, f"duplicate {what} '{value}'")
        seen.add(value)

    def objects(self, items, path: str):
        """(index, path, item) for every item of a list that is an object; the others are errors."""
        for i, item in enumerate(items or []):
            p = f"{path}[{i}]"
            if _kind_ok(item, "dict"):
                yield i, p, item
            else:
                self.err(p, "must be an object")


def validate(data) -> tuple[list[str], list[str]]:
    """Return (errors, warnings).  Never raises, whatever the input."""
    v = _Validator()
    if not isinstance(data, dict):
        v.err("$", "the top level of the file must be a JSON object")
        return v.errors, v.warnings

    v.known(data, KEYS["file"], "$")
    meta = v.field(data, "metadata", "dict", "$")
    net = v.field(data, "network", "dict", "$")
    scenarios = v.field(data, "attacker_scenarios", "list", "$")
    goals = v.field(data, "goals", "list", "$")
    mitigations = v.field(data, "mitigations", "list", "$")
    total_cost = v.field(data, "total_mitigation_cost", "int", "$")
    if meta is not None:
        v.known(meta, KEYS["metadata"], "metadata")
        v.field(meta, "name", "str", "metadata")                 # used in the titles of the diagrams
        for key in ("version", "cvss_version", "note", "derived_from"):
            if key in meta:
                v.field(meta, key, "str", "metadata")
        if "hosts" in meta:
            v.field(meta, "hosts", "int", "metadata")
        if "changes" in meta:
            changes = v.field(meta, "changes", "list", "metadata") or []
            for j, c in enumerate(changes):
                if not (_is_str(c) and ASSUMPTION_ID.match(c)):
                    v.err(f"metadata.changes[{j}]", f"must be an assumption id such as A-09, got {c!r}")
    if net is None:
        return v.errors, v.warnings

    v.known(net, KEYS["network"], "network")
    zones_l = v.field(net, "zones", "list", "network") or []
    hosts_l = v.field(net, "hosts", "list", "network") or []
    rules_l = v.field(net, "firewall_rules", "list", "network") or []
    trusts_l = v.field(net, "trust_relations", "list", "network") or []
    flows_l = v.field(net, "data_flows", "list", "network") or []

    # ---- zones -----------------------------------------------------------
    zone_ids: set = set()
    for _, p, z in v.objects(zones_l, "network.zones"):
        v.known(z, KEYS["zone"], p)
        v.unique(v.field(z, "id", "str", p), zone_ids, p, "zone id")
        v.field(z, "trusted", "bool", p)
    if zones_l and INTERNET_ZONE not in zone_ids:
        v.err("network.zones", f"the zone '{INTERNET_ZONE}' (the outside world) must be declared")

    # ---- hosts -----------------------------------------------------------
    hosts: dict[str, dict] = {}          # id -> {"zone", "services", "vulns"}
    host_names: set = set()
    mc_ids: set = set()
    for i, _, h in v.objects(hosts_l, "network.hosts"):
        p = f"network.hosts[{i}]"
        hid = v.field(h, "id", "str", p)
        if hid is not None:
            p = f"network.hosts[{i}] ({hid})"
            if not HOST_ID.match(hid):
                v.err(p, f"host id '{hid}' must look like H01, H02, ...")
            if hid in hosts:
                v.err(p, f"duplicate host id '{hid}'")
        v.known(h, KEYS["host"], p)
        v.unique(v.field(h, "name", "str", p), host_names, p, "host name")
        zone = v.field(h, "zone", "str", p)
        if zone is not None and zone not in zone_ids:
            v.err(f"{p}.zone", f"unknown zone '{zone}' (declared zones: {sorted(zone_ids)})")
        elif zone == INTERNET_ZONE:
            v.err(f"{p}.zone", f"hosts of the zone '{INTERNET_ZONE}' are not modelled")
        v.field(h, "os", "str", p)
        v.field(h, "role", "str", p)
        crit = v.field(h, "criticality", "int", p)
        if crit is not None and not 1 <= crit <= 5:
            v.err(f"{p}.criticality", f"must be between 1 and 5, got {crit}")

        service_names: set = set()
        ports: list[int] = []
        for _, sp, s in v.objects(v.field(h, "services", "list", p), f"{p}.services"):
            v.known(s, KEYS["service"], sp)
            v.unique(v.field(s, "name", "str", sp), service_names, sp, "service name on this host")
            v.field(s, "product", "str", sp)
            v.field(s, "version", "str", sp)
            if "port" not in s:
                v.err(sp, "missing required field 'port'")
            elif v.port(s["port"], f"{sp}.port", lowest=0):
                ports.append(s["port"])
            if "assumption" in s:
                a = v.field(s, "assumption", "str", sp)
                if a is not None and not ASSUMPTION_ID.match(a):
                    v.err(f"{sp}.assumption", f"must be an assumption id such as A-09, got '{a}'")

        vulns = []
        listed: set = set()
        for _, vp, x in v.objects(v.field(h, "vulnerabilities", "list", p), f"{p}.vulnerabilities"):
            v.known(x, KEYS["vulnerability"], vp)
            cve = v.field(x, "cve", "str", vp)
            svc = v.field(x, "service", "str", vp)
            if cve is not None and not CVE_ID.match(cve):
                v.err(f"{vp}.cve", f"'{cve}' is not a valid CVE identifier (CVE-YYYY-NNNN)")
            if cve is not None and cve in listed:          # the tasks address a weakness as (host, CVE)
                v.err(f"{vp}.cve", f"'{cve}' is listed more than once on this host")
            listed.add(cve)
            if svc is not None and svc not in service_names:
                v.err(f"{vp}.service", f"'{svc}' is not a service of this host (services: {sorted(service_names)})")
            if cve and svc:
                vulns.append(cve)

        for _, ap, a in v.objects(v.field(h, "accounts", "list", p), f"{p}.accounts"):
            v.known(a, KEYS["account"], ap)
            v.field(a, "user", "str", ap)
            v.choice(a, "privilege", PRIVILEGES, ap)

        for j, asset in enumerate(v.field(h, "data_assets", "list", p) or []):
            if not _kind_ok(asset, "str"):
                v.err(f"{p}.data_assets[{j}]", "must be a non-empty string")

        if "misconfigurations" in h:                       # optional
            mcs = v.field(h, "misconfigurations", "list", p)
            for _, mp, m in v.objects(mcs, f"{p}.misconfigurations"):
                v.known(m, KEYS["misconfiguration"], mp)
                v.unique(v.field(m, "id", "str", mp), mc_ids, mp, "misconfiguration id")
                v.field(m, "description", "str", mp)
                msvc = v.field(m, "service", "str", mp)
                v.choice(m, "grants", GRANTED, mp)
                if msvc is not None and msvc not in service_names:
                    v.err(f"{mp}.service", f"'{msvc}' is not a service of this host")

        if hid is not None and hid not in hosts:
            hosts[hid] = {"zone": zone, "ports": ports, "vulns": vulns}

    # ---- firewall rules --------------------------------------------------
    def side_ok(r: dict, side: str, p: str) -> None:
        zone = v.field(r, f"{side}_zone", "str", p)
        host = v.field(r, f"{side}_host", "str", p)
        if zone is None or host is None:
            return
        if zone not in zone_ids:
            v.err(f"{p}.{side}_zone", f"unknown zone '{zone}'")
        elif zone == INTERNET_ZONE:
            if host != "*":
                v.err(f"{p}.{side}_host", f"hosts of zone '{INTERNET_ZONE}' are not modelled; use '*', got '{host}'")
        elif host != "*":
            if host not in hosts:
                v.err(f"{p}.{side}_host", f"unknown host '{host}'")
            elif hosts[host]["zone"] != zone:
                v.err(f"{p}.{side}_host", f"host '{host}' belongs to zone '{hosts[host]['zone']}', not to '{zone}'")

    seen_rules: set = set()
    for i, p, r in v.objects(rules_l, "network.firewall_rules"):
        p = f"{p} (R{i + 1})"
        v.known(r, KEYS["rule"], p)
        side_ok(r, "src", p)
        side_ok(r, "dst", p)
        if r.get("src_zone") == INTERNET_ZONE and r.get("dst_zone") == INTERNET_ZONE:
            v.err(p, "a rule from the internet to the internet is meaningless")
        ports = v.field(r, "ports", "list", p)
        if ports is not None:
            if not ports:
                v.err(f"{p}.ports", "must contain at least one port")
            for j, port in enumerate(ports):
                v.port(port, f"{p}.ports[{j}]", lowest=1)
            if len({repr(x) for x in ports}) != len(ports):
                v.err(f"{p}.ports", "contains duplicate ports")
        v.choice(r, "action", ("allow",), p)       # A-01: default-deny, so only 'allow' rules make sense
        key = repr((r.get("src_zone"), r.get("src_host"), r.get("dst_zone"), r.get("dst_host"),
                    sorted(map(repr, ports)) if isinstance(ports, list) else None))
        if key in seen_rules:
            v.warn(p, "duplicate of an earlier rule")
        seen_rules.add(key)

    # ---- trust relations -------------------------------------------------
    trust_ids: set = set()
    for _, p, t in v.objects(trusts_l, "network.trust_relations"):
        v.known(t, KEYS["trust relation"], p)
        v.unique(v.field(t, "id", "str", p), trust_ids, p, "trust relation id")
        ends = [v.field(t, key, "str", p) for key in ("from_host", "to_host")]
        for key, end in zip(("from_host", "to_host"), ends):
            if end is not None and end not in hosts:
                v.err(f"{p}.{key}", f"unknown host '{end}'")
        if ends[0] is not None and ends[0] == ends[1]:
            v.err(p, "a trust relation from a host to itself is meaningless")
        v.field(t, "type", "str", p)
        v.choice(t, "grants", GRANTED, p)
        if "requires" in t:
            v.choice(t, "requires", REQUIRES, p)

    # ---- data flows ------------------------------------------------------
    flow_ids: set = set()
    parsed_flows: list[tuple[str, str, str]] = []
    for _, p, f in v.objects(flows_l, "network.data_flows"):
        v.known(f, KEYS["data flow"], p)
        fid = v.field(f, "id", "str", p)
        v.unique(fid, flow_ids, p, "flow id")
        ends = []
        for key in ("src", "dst"):
            end = v.field(f, key, "str", p)
            if end is None:
                continue
            if HOST_ID.match(end):
                if end not in hosts:
                    v.err(f"{p}.{key}", f"unknown host '{end}'")
            elif not end.startswith("ext-"):
                v.err(f"{p}.{key}", f"'{end}' is neither a host id (H01, ...) nor an external entity (ext-...)")
            ends.append(end)
        v.field(f, "protocol", "str", p)
        v.field(f, "data", "str", p)
        if len(ends) == 2:
            if ends[0] == ends[1]:
                v.err(p, "source and destination are the same element")
            elif not any(HOST_ID.match(e) for e in ends):
                v.err(p, "a flow between two external entities is outside the model")
            else:
                parsed_flows.append((fid or p, ends[0], ends[1]))

    # ---- attacker scenarios and goals (used by Task 4) -------------------
    ids: set = set()
    for _, p, s in v.objects(scenarios, "attacker_scenarios"):
        v.known(s, KEYS["scenario"], p)
        v.unique(v.field(s, "id", "str", p), ids, p, "scenario id")
        v.field(s, "name", "str", p)
        v.choice(s, "initial_privilege", PRIVILEGES, p)
        if "entry_zone" not in s and "entry_host" not in s:
            v.err(p, "needs 'entry_zone' or 'entry_host'")
        if "entry_zone" in s:
            ez = v.field(s, "entry_zone", "str", p)
            if ez is not None and ez not in zone_ids:
                v.err(f"{p}.entry_zone", f"unknown zone '{ez}'")
        if "entry_host" in s:
            eh = v.field(s, "entry_host", "str", p)
            if eh is not None and eh not in hosts:
                v.err(f"{p}.entry_host", f"unknown host '{eh}'")

    ids = set()
    for _, p, g in v.objects(goals, "goals"):
        v.known(g, KEYS["goal"], p)
        v.unique(v.field(g, "id", "str", p), ids, p, "goal id")
        gh = v.field(g, "host", "str", p)
        if gh is not None and gh not in hosts:
            v.err(f"{p}.host", f"unknown host '{gh}'")
        v.choice(g, "privilege", GRANTED, p)
        v.choice(g, "property", CIA, p)
        v.field(g, "description", "str", p)

    # ---- mitigations (used by Task 5) ------------------------------------
    ids = set()
    cost_sum = 0
    for _, p, m in v.objects(mitigations, "mitigations"):
        v.unique(v.field(m, "id", "str", p), ids, p, "mitigation id")
        v.field(m, "name", "str", p)
        cost = v.field(m, "cost", "int", p)
        if cost is not None:
            if cost < 0:
                v.err(f"{p}.cost", "must not be negative")
            cost_sum += cost
        mtype = v.choice(m, "type", MITIGATION_TYPES, p)
        if mtype is None:
            v.known(m, KEYS["mitigation"] + tuple(k for ks in MITIGATION_KEYS.values() for k in ks), p)
        else:
            v.known(m, KEYS["mitigation"] + MITIGATION_KEYS[mtype], p, f"not used by a mitigation of type '{mtype}'")
        if mtype == "patch":
            targets = v.field(m, "targets", "list", p)
            for j, t in enumerate(targets or []):
                tp = f"{p}.targets[{j}]"
                if not (isinstance(t, list) and len(t) == 2 and all(map(_is_str, t))):
                    v.err(tp, "must be a pair [host, cve] of strings")
                elif t[0] not in hosts:
                    v.err(tp, f"unknown host '{t[0]}'")
                elif t[1] not in hosts[t[0]]["vulns"]:
                    v.err(tp, f"host {t[0]} has no vulnerability '{t[1]}'")
            v.no_repeats(targets, f"{p}.targets")
        elif mtype == "fix_misconfig":
            targets = v.field(m, "targets", "list", p)
            for j, t in enumerate(targets or []):
                if not _is_str(t) or t not in mc_ids:
                    v.err(f"{p}.targets[{j}]", f"unknown misconfiguration {t!r}")
            v.no_repeats(targets, f"{p}.targets")
        elif mtype == "block_flow":
            flows = v.field(m, "flows", "list", p)
            for j, t in enumerate(flows or []):
                fp = f"{p}.flows[{j}]"
                if not (isinstance(t, list) and len(t) == 3 and all(map(_is_str, t[:2]))):
                    v.err(fp, "must be [source, destination, port] with host or zone ids")
                    continue
                for end in t[:2]:
                    if end not in hosts and end not in zone_ids:
                        v.err(fp, f"'{end}' is neither a host nor a zone")
                v.port(t[2], f"{fp}[2]", lowest=1)
            v.no_repeats(flows, f"{p}.flows")
        elif mtype == "remove_trust":
            trusts = v.field(m, "trusts", "list", p)
            for j, t in enumerate(trusts or []):
                if not _is_str(t) or t not in trust_ids:
                    v.err(f"{p}.trusts[{j}]", f"unknown trust relation {t!r}")
            v.no_repeats(trusts, f"{p}.trusts")
        elif mtype == "scale_time":
            factor = v.field(m, "factor", "num", p)
            if factor is not None and factor <= 0:
                v.err(f"{p}.factor", "must be positive")
            if "scope" in m:
                v.field(m, "scope", "str", p)

    # ---- declared totals (warnings) --------------------------------------
    if isinstance(meta, dict) and _kind_ok(meta.get("hosts"), "int") and meta["hosts"] != len(hosts_l):
        v.warn("metadata.hosts", f"says {meta['hosts']} but the file lists {len(hosts_l)} hosts")
    if total_cost is not None and mitigations and total_cost != cost_sum:
        v.warn("total_mitigation_cost", f"is {total_cost} but the mitigation costs add up to {cost_sum}")

    if not v.errors:
        _semantic_warnings(v, hosts_l, rules_l, parsed_flows, trusts_l)
    return v.errors, v.warnings


def _semantic_warnings(v: _Validator, hosts_l: list, rules_l: list, flows: list, trusts: list) -> None:
    """Checks on a structurally valid file: well-formed, but worth a look."""
    by_id = {h["id"]: h for h in hosts_l}

    def zone(node: str) -> str:
        return by_id[node]["zone"] if node in by_id else INTERNET_ZONE

    def listens(node: str, port: int) -> bool:
        return node not in by_id or any(s["port"] == port for s in by_id[node]["services"])

    def matches(rule_zone: str, rule_host: str, node: str) -> bool:
        return rule_zone == zone(node) and rule_host in ("*", node)

    # 1. a rule opens a port on which no destination host listens
    for i, r in enumerate(rules_l):
        if r["dst_zone"] == INTERNET_ZONE:
            continue                                   # the outside world is not modelled
        dsts = [h for h in hosts_l if h["zone"] == r["dst_zone"] and r["dst_host"] in ("*", h["id"])]
        for port in r["ports"]:
            if not any(s["port"] == port for h in dsts for s in h["services"]):
                target = r["dst_host"] if r["dst_host"] != "*" else f"zone {r['dst_zone']}"
                v.warn(f"network.firewall_rules[{i}] (R{i + 1})",
                       f"allows port {port} towards {target}, but no host there declares a service on it")

    # 2. a declared flow that no rule permits, or that reaches no listening service
    for fid, src, dst in flows:
        rules = [r for r in rules_l if matches(r["src_zone"], r["src_host"], src)
                 and matches(r["dst_zone"], r["dst_host"], dst)]
        if not rules:
            v.warn(f"data flow {fid}", f"{src} -> {dst} is not permitted by any firewall rule")
        elif not any(listens(dst, port) for r in rules for port in r["ports"]):
            v.warn(f"data flow {fid}", f"{src} -> {dst} is permitted, but {dst} declares no service "
                                       "on any permitted port")

    # 3. a trust relation whose source cannot open any connection to its target.  Its credential can still be
    #    used from the hosts that reach the target (A-14, Tasks 2 and 4); Task 1 only makes the gap visible.
    for t in trusts:
        src, dst = t["from_host"], t["to_host"]
        rules = [r for r in rules_l if matches(r["src_zone"], r["src_host"], src)
                 and matches(r["dst_zone"], r["dst_host"], dst)]
        if not rules:
            v.warn(f"trust relation {t['id']}", f"{src} -> {dst} has no permitted connection "
                                                "(no firewall rule allows it)")
        elif not any(listens(dst, port) for r in rules for port in r["ports"]):
            v.warn(f"trust relation {t['id']}", f"{src} -> {dst} is permitted, but {dst} declares no service "
                                                "on any permitted port")


# ===========================================================================
# 3. building the model
# ===========================================================================
def build_network(data: dict) -> Network:
    """Build the model from a document that `validate` accepted."""
    net = data["network"]
    hosts: dict[str, Host] = {}
    for h in net["hosts"]:
        hosts[h["id"]] = Host(
            id=h["id"], name=h["name"], zone=h["zone"], os=h["os"], role=h["role"],
            criticality=h["criticality"],
            services=tuple(Service(s["name"], s["product"], s["version"], s["port"], s.get("assumption", ""))
                           for s in h["services"]),
            vulnerabilities=tuple(Vulnerability(x["cve"], x["service"]) for x in h["vulnerabilities"]),
            accounts=tuple(Account(a["user"], a["privilege"]) for a in h["accounts"]),
            data_assets=tuple(h["data_assets"]),
            misconfigurations=tuple(Misconfiguration(m["id"], m["description"], m["service"], m["grants"])
                                    for m in h.get("misconfigurations", [])),
        )
    flows = [DataFlow(f["id"], f["src"], f["dst"], f["protocol"], f["data"]) for f in net["data_flows"]]
    externals: list[str] = []
    for f in flows:
        for end in (f.src, f.dst):
            if end not in hosts and end not in externals:
                externals.append(end)
    return Network(
        metadata=data["metadata"],
        zones={z["id"]: Zone(z["id"], z["trusted"]) for z in net["zones"]},
        hosts=hosts,
        firewall_rules=[FirewallRule(i + 1, r["src_zone"], r["src_host"], r["dst_zone"], r["dst_host"],
                                     tuple(r["ports"]), r["action"]) for i, r in enumerate(net["firewall_rules"])],
        trust_relations=[TrustRelation(t["id"], t["from_host"], t["to_host"], t["type"], t["grants"],
                                       t.get("requires")) for t in net["trust_relations"]],
        data_flows=flows,
        external_entities=externals,
        attacker_scenarios=data["attacker_scenarios"],
        goals=data["goals"],
        mitigations=data["mitigations"],
        total_mitigation_cost=data["total_mitigation_cost"],
    )


class _NotANumber:
    """What Python's json module would turn into a float but JSON does not allow: NaN, Infinity, -Infinity, or a
    number too large to be represented."""

    def __init__(self, text: str) -> None:
        self.text = text


def _float(text: str) -> float | _NotANumber:
    value = float(text)
    return value if math.isfinite(value) else _NotANumber(text)


def parse_json(text: str):
    """Parse strict JSON.  Returns (data, problems): every NaN or infinite number, every key repeated within an
    object (JSON leaves its meaning undefined; Python would keep the last value silently) and nesting deeper
    than MAX_DEPTH, each with its position.  Raises ValueError (json.JSONDecodeError for a syntax error) or
    RecursionError if the text cannot be parsed at all."""
    repeated: list[tuple[dict, list[str]]] = []         # the objects stay referenced, so their ids stay unique

    def pairs(items: list[tuple[str, object]]) -> dict:
        obj: dict = {}
        again: list[str] = []
        for key, value in items:
            if key in obj and key not in again:
                again.append(key)
            obj[key] = value
        if again:
            repeated.append((obj, again))
        return obj

    data = json.loads(text, object_pairs_hook=pairs, parse_constant=_NotANumber, parse_float=_float)
    lone = re.compile("[\ud800-\udfff]")             # json.loads joins a valid pair of \u escapes into one character
    again_in = {id(obj): keys for obj, keys in repeated}
    problems: list[str] = []
    stack: list[tuple[str, object, int]] = [("$", data, 0)]
    while stack:                                       # iterative: the depth of the file is not trusted
        path, node, depth = stack.pop()
        if depth > MAX_DEPTH:
            where = path if len(path) <= 80 else path[:80] + "..."
            problems.append(f"{where}: nested more than {MAX_DEPTH} levels deep (the format needs at most 7)")
            break
        if isinstance(node, _NotANumber):
            problems.append(f"{path}: {node.text} is not valid JSON (a JSON number must be finite)")
        elif isinstance(node, str) and lone.search(node):
            problems.append(f"{path}: the text has an unpaired surrogate (a \\u escape that is no character)")
        elif isinstance(node, dict):
            problems += [f"{path}: the key {k!r} appears more than once (JSON leaves its value undefined)"
                         for k in again_in.get(id(node), [])]
            problems += [f"{path}: the key {k!r} has an unpaired surrogate (a \\u escape that is no character)"
                         for k in node if lone.search(k)]
            children = [(k if path == "$" else f"{path}.{k}", child) for k, child in node.items()]
            stack += [(p, child, depth + 1) for p, child in reversed(children)]
        elif isinstance(node, list):
            stack += [(f"{path}[{i}]", node[i], depth + 1) for i in reversed(range(len(node)))]
    # a path may hold an unpaired surrogate from a key: printed as an escape, it cannot stop the report
    return data, [p.encode("utf-8", "backslashreplace").decode("utf-8") for p in problems]


def load_network(path: Path | str = MODIFIED) -> tuple[Network, list[str]]:
    """Read, validate and build.  Returns (network, warnings), or raises NetworkValidationError."""
    p = Path(path)
    if not p.is_file():
        raise NetworkValidationError([f"file not found: {p}"], source=str(p))
    try:
        text = p.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise NetworkValidationError([f"cannot read the file as UTF-8 text: {exc}"], source=str(p)) from exc
    except OSError as exc:
        raise NetworkValidationError([f"cannot read the file: {exc.strerror or exc}"], source=str(p)) from exc
    try:
        data, problems = parse_json(text)
    except json.JSONDecodeError as exc:
        raise NetworkValidationError([f"not valid JSON (line {exc.lineno}, column {exc.colno}): {exc.msg}"],
                                     source=str(p)) from exc
    except RecursionError as exc:
        deep = f"cannot parse the file: nested more than {MAX_DEPTH} levels deep (the format needs at most 7)"
        raise NetworkValidationError([deep], source=str(p)) from exc
    except ValueError as exc:
        raise NetworkValidationError([f"cannot parse the file as JSON: {exc}"], source=str(p)) from exc
    if problems:
        raise NetworkValidationError(problems, source=str(p))
    errors, warnings = validate(data)
    if errors:
        raise NetworkValidationError(errors, warnings, source=str(p))
    return build_network(data), warnings


# ===========================================================================
# 4. reachability
# ===========================================================================
@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    port: int
    rules: tuple[str, ...]          # the rules that allow it
    services: tuple[str, ...]       # the services listening on dst:port (may be empty)
    src_zone: str
    dst_zone: str

    @property
    def service_reachable(self) -> bool:
        return bool(self.services)


def expand_rule(net: Network, rule: FirewallRule) -> tuple[list[str], list[str]]:
    """The zone/host/'*' notation of a rule as explicit node lists."""
    def side(zone: str, host: str) -> list[str]:
        if zone == INTERNET_ZONE:
            return [INTERNET]
        return [h.id for h in net.hosts_in_zone(zone) if host in ("*", h.id)]
    return side(rule.src_zone, rule.src_host), side(rule.dst_zone, rule.dst_host)


def _node_in(net: Network, node: str, spec: str) -> bool:
    """`spec` is a node, a host id or a zone id."""
    return node == spec or (spec in net.zones and net.zone_of(node) == spec)


class Reachability:
    """Who can open a connection to whom (A-01 default-deny, A-02 nothing implicit inside a zone,
    A-06 stateful rules, A-04 a host always reaches itself locally, so the diagonal is not listed).  Two layers:
      permitted          (source, destination, port) allowed by at least one rule;
      service-reachable  permitted, and the destination declares a network service on that port.
    `blocked` removes (source, destination, port) triples, where source and destination may be host or
    zone ids, so that a modified model can be evaluated without editing the rules."""

    def __init__(self, net: Network, blocked: list[tuple[str, str, int]] | tuple = ()):
        self.net = net
        permitted: dict[tuple[str, str, int], set[str]] = {}
        for rule in net.firewall_rules:
            srcs, dsts = expand_rule(net, rule)
            for s in srcs:
                for d in dsts:
                    if s == d:
                        continue                      # local access, always possible (A-04): not listed
                    for p in rule.ports:
                        if any(_node_in(net, s, bs) and _node_in(net, d, bd) and p == bp
                               for bs, bd, bp in blocked):
                            continue
                        permitted.setdefault((s, d, p), set()).add(rule.rule_id)
        self.edges: list[Edge] = []
        for (s, d, p), rules in sorted(permitted.items(), key=lambda kv: _sort_key(kv[0])):
            services = tuple(sv.name for sv in net.hosts[d].services_on_port(p)) if d in net.hosts else ()
            self.edges.append(Edge(s, d, p, tuple(sorted(rules, key=_rule_num)), services,
                                   net.zone_of(s), net.zone_of(d)))

    def host_edges(self) -> list[Edge]:
        """Permitted edges towards hosts (including those from the internet), without egress."""
        return [e for e in self.edges if e.dst != INTERNET]

    def service_edges(self) -> list[Edge]:
        return [e for e in self.edges if e.service_reachable]

    def egress_edges(self) -> list[Edge]:
        return [e for e in self.edges if e.dst == INTERNET]

    @staticmethod
    def pairs(edges: list[Edge]) -> set[tuple[str, str]]:
        return {(e.src, e.dst) for e in edges}

    def stats(self) -> dict[str, int]:
        l1, l2 = self.host_edges(), self.service_edges()
        return {"permitted_triples": len(l1), "permitted_pairs": len(self.pairs(l1)),
                "service_triples": len(l2), "service_pairs": len(self.pairs(l2)),
                "from_internet_triples": sum(1 for e in l1 if e.src == INTERNET),
                "egress_triples": len(self.egress_edges())}

    def intra_zone_alternative(self) -> dict[str, int]:
        """Sensitivity of A-02: service-reachable triples and pairs ADDED if every zone were a flat LAN."""
        existing = {(e.src, e.dst, e.port) for e in self.service_edges()}
        extra = set()
        for zone in self.net.zones:
            members = self.net.hosts_in_zone(zone)
            for s in members:
                for d in members:
                    if s.id == d.id:
                        continue
                    for svc in d.services:
                        if svc.is_network_service and (s.id, d.id, svc.port) not in existing:
                            extra.add((s.id, d.id, svc.port))
        return {"extra_triples": len(extra), "extra_pairs": len({(a, b) for a, b, _ in extra})}

    def zone_pair_counts(self) -> dict[tuple[str, str], int]:
        """Service-reachable host pairs per (source zone, destination zone)."""
        counts: dict[tuple[str, str], set] = {}
        for e in self.service_edges():
            counts.setdefault((e.src_zone, e.dst_zone), set()).add((e.src, e.dst))
        return {k: len(v) for k, v in counts.items()}

    def matrix(self, service_only: bool) -> tuple[list[str], list[str], dict[tuple[str, str], list[int]]]:
        """Rows (sources), columns (destinations), cell -> sorted ports."""
        edges = self.service_edges() if service_only else self.edges
        cells: dict[tuple[str, str], list[int]] = {}
        for e in edges:
            cells.setdefault((e.src, e.dst), []).append(e.port)
        rows = [INTERNET] + sorted(self.net.hosts)
        cols = sorted(self.net.hosts) + [INTERNET]
        return rows, cols, {k: sorted(v) for k, v in cells.items()}


def _rule_num(rule_id: str) -> int:
    return int(rule_id[1:])


def _sort_key(t: tuple[str, str, int]):
    s, d, p = t
    return (s != INTERNET, s, d == INTERNET, d, p)


# ===========================================================================
# 5. tables of the model
# ===========================================================================
def trust_change(net: Network, src_zone: str, dst_zone: str) -> str:
    if src_zone == dst_zone:
        return "same zone"
    a = "trusted" if net.is_trusted(src_zone) else "untrusted"
    b = "trusted" if net.is_trusted(dst_zone) else "untrusted"
    return f"{a} -> {b}"


def backing_rules(net: Network, src: str, dst: str) -> list[str]:
    """Rules that permit a declared flow: src may reach dst on a port where dst listens.  Flows name only
    a protocol, not a port, so any listening port of a permitting rule is accepted."""
    s = src if src in net.hosts else INTERNET
    d = dst if dst in net.hosts else INTERNET
    out = []
    for r in net.firewall_rules:
        srcs, dsts = expand_rule(net, r)
        if s in srcs and d in dsts and (d == INTERNET or any(net.hosts[d].services_on_port(p) for p in r.ports)):
            out.append(r.rule_id)
    return out


def element_catalogue(net: Network) -> list[dict]:
    rows = []
    for e in net.external_entities:
        rows.append({"id": e, "name": e, "dfd_type": "external entity", "zone": INTERNET_ZONE,
                     "boundary": boundary_id(INTERNET_ZONE), "declared_trusted": False, "criticality": "",
                     "role": "external party (named in data_flows)", "services": "", "cves": "",
                     "misconfigurations": "", "data_assets": ""})
    for h in net.hosts.values():
        rows.append({
            "id": h.id, "name": h.name, "dfd_type": dfd_type(h), "zone": h.zone, "boundary": boundary_id(h.zone),
            "declared_trusted": net.is_trusted(h.zone), "criticality": h.criticality, "role": h.role,
            "services": "; ".join(f"{s.name}/{s.port}" + (f" ({s.assumption})" if s.assumption else "")
                                  for s in h.services),
            "cves": "; ".join(f"{x.cve} ({x.service})" for x in h.vulnerabilities),
            "misconfigurations": "; ".join(m.id for m in h.misconfigurations),
            "data_assets": "; ".join(h.data_assets)})
    return rows


def zone_summary(net: Network) -> list[dict]:
    rows = []
    for z in net.zones.values():
        hs = net.hosts_in_zone(z.id)
        rows.append({"zone": z.id, "boundary": boundary_id(z.id), "declared_trusted": z.trusted,
                     "n_hosts": len(hs), "n_cve_entries": sum(len(h.vulnerabilities) for h in hs),
                     "n_misconfigurations": sum(len(h.misconfigurations) for h in hs),
                     "max_criticality": max((h.criticality for h in hs), default=""),
                     "hosts": " ".join(h.id for h in hs)})
    return rows


def flow_table(net: Network) -> list[dict]:
    rows = []
    for f in net.data_flows:
        sz, dz = net.zone_of(f.src), net.zone_of(f.dst)
        rows.append({"flow": f.id, "src": f.src, "dst": f.dst, "protocol": f.protocol, "data": f.data,
                     "src_zone": sz, "dst_zone": dz, "crosses_boundary": "yes" if sz != dz else "no",
                     "boundaries": f"{boundary_id(sz)} -> {boundary_id(dz)}" if sz != dz else boundary_id(sz),
                     "trust_change": trust_change(net, sz, dz),
                     "backing_rules": " ".join(backing_rules(net, f.src, f.dst))})
    return rows


def rule_table(net: Network) -> list[dict]:
    flows_of: dict[str, list[str]] = {}
    for f in net.data_flows:
        for rid in backing_rules(net, f.src, f.dst):
            flows_of.setdefault(rid, []).append(f.id)
    rows = []
    for r in net.firewall_rules:
        srcs, dsts = expand_rule(net, r)
        rows.append({"rule": r.rule_id, "src_zone": r.src_zone, "src_host": r.src_host, "dst_zone": r.dst_zone,
                     "dst_host": r.dst_host, "ports": " ".join(map(str, r.ports)), "n_src": len(srcs),
                     "n_dst": len(dsts), "declared_flows": " ".join(flows_of.get(r.rule_id, []))})
    return rows


def network_changes(original: Network, modified: Network) -> list[dict]:
    """Every difference between the two files that the model sees (services are compared one by one)."""
    rows = []
    for hid in sorted(set(original.hosts) | set(modified.hosts)):
        o, m = original.hosts.get(hid), modified.hosts.get(hid)
        if o is None or m is None:
            rows.append({"host": hid, "field": "host", "old": "present" if o else "(absent)",
                         "new": "present" if m else "(absent)", "assumption": ""})
            continue
        for s in m.services:
            if s not in o.services:
                rows.append({"host": hid, "field": "services", "old": "(absent)", "new": f"{s.name}/{s.port}",
                             "assumption": s.assumption})
        for s in o.services:
            if s not in m.services:
                rows.append({"host": hid, "field": "services", "old": f"{s.name}/{s.port}", "new": "(absent)",
                             "assumption": ""})
        for name in ("zone", "os", "role", "criticality", "vulnerabilities", "accounts", "data_assets",
                     "misconfigurations"):
            if getattr(o, name) != getattr(m, name):
                rows.append({"host": hid, "field": name, "old": str(getattr(o, name)),
                             "new": str(getattr(m, name)), "assumption": ""})
    for name in ("zones", "firewall_rules", "trust_relations", "data_flows", "attacker_scenarios", "goals",
                 "mitigations", "total_mitigation_cost"):
        if getattr(original, name) != getattr(modified, name):
            rows.append({"host": "", "field": name, "old": "differs", "new": "differs", "assumption": ""})
    return rows


# ===========================================================================
# 6. DFD (DOT and PNG)
# ===========================================================================
CRIT_FILL = {1: "#fff5eb", 2: "#fdd0a2", 3: "#fdae6b", 4: "#f16913", 5: "#a63603"}
CRIT_FONT = {1: "black", 2: "black", 3: "black", 4: "white", 5: "white"}
RED, BLUE = "#d7301f", "#2c7fb8"
FONT = 12                        # point size of every label in the DFDs
# layout only: the column of each zone in the Level-1 DFD, from the internet (0) to the databases (3).
# Zones not listed get the column after the last one.  Columns carry no meaning in the model.
LEVEL1_COLUMN = {"dev-lan": 0, "dmz": 1, "corp-lan": 1, "server-lan": 2, "mgmt": 3, "db-zone": 3}
LEVEL1_ROWS = {"corp-lan": 3}    # layout only: a zone split over several columns, this many hosts each
# The replies that the hand-drawn Level-0 DFD draws, implied by the use cases (A-06). Level 1 draws them again,
# since a child DFD keeps the flows of its parent ("Introduction to threat modelling", slide 40).
REPLIES = ("F1", "F2", "F3", "F4", "F8", "F9")


def _q(text: str) -> str:
    return '"' + text.replace('"', r"\"") + '"'


def _clean(text: str) -> str:
    return text.replace('"', "")


def _host_node(h: Host, size: int = 11) -> str:
    tail = f"crit {h.criticality} | CVE {len(h.vulnerabilities)}"
    if h.misconfigurations:
        tail += f" | MC {len(h.misconfigurations)}"
    fill, font = CRIT_FILL[h.criticality], CRIT_FONT[h.criticality]
    if dfd_type(h) == "data store":           # two horizontal lines: the DFD symbol of a data store
        html = (f'<<TABLE BORDER="0" CELLBORDER="0" CELLSPACING="0" CELLPADDING="0">'
                f'<TR><TD SIDES="TB" BORDER="3" BGCOLOR="{fill}" CELLPADDING="4">'
                f'<FONT COLOR="{font}" POINT-SIZE="{size}">{h.id} {h.name}<BR/>{tail}</FONT></TD></TR></TABLE>>')
        return f"{_q(h.id)} [shape=plain, label={html}];"
    # "\\n" is backslash + n in the DOT text: a line break
    return (f'{_q(h.id)} [shape=ellipse, style=filled, fillcolor="{fill}", fontcolor="{font}", '
            f'fontsize={size}, label="{h.id} {h.name}\\n{tail}"];')


def build_level1_dot(net: Network) -> str:
    """Level-1 DFD: every host in the boundary of its zone, the external entities and the declared flows.
    Laid out left to right, one column per group of zones (LEVEL1_COLUMN), so that it fits a landscape page."""
    flowing = {x for f in net.data_flows for x in (f.src, f.dst)}
    lines: list[str] = []
    add = lines.append
    add("digraph level1 {")
    add('  graph [rankdir=LR, newrank=true, fontname="Helvetica", nodesep=0.10, ranksep=0.30, pad=0.1, '
        f'splines=true, labelloc=t, fontsize={FONT + 3}, label="Level-1 DFD - {_clean(net.name)}\\nsolid arrows: '
        'declared in the file; dashed grey arrows: their replies, implied by the use cases, not declared"];')
    add(f'  node  [fontname="Helvetica", fontsize={FONT}, margin="0.02,0.01", height=0.3];')
    add(f'  edge  [fontname="Helvetica", fontsize={FONT}];')
    add("  subgraph cluster_internet {")
    add(f'    label="{boundary_id(INTERNET_ZONE)} | internet (untrusted)"; style="dashed,rounded"; '
        f'color="{RED}"; fontcolor="{RED}"; penwidth=2; fontsize={FONT + 1}; labeljust=l;')
    for e in net.external_entities:
        add(f'    {_q(e)} [shape=box, style="filled,bold", fillcolor=white, label="{e}"];')
    add("  }")
    columns: dict[int, list[str]] = {0: list(net.external_entities)}
    last = max(LEVEL1_COLUMN.values()) + 1
    for z in net.zones.values():              # one cluster per zone = one trust boundary
        if z.id == INTERNET_ZONE:
            continue
        colour = BLUE if z.trusted else RED
        add(f"  subgraph cluster_{z.id.replace('-', '_')} {{")
        add(f'    label="{boundary_id(z.id)} | {z.id} ({"trusted" if z.trusted else "untrusted"})"; '
            f'style="dashed,rounded"; color="{colour}"; fontcolor="{colour}"; penwidth=2; '
            f"fontsize={FONT + 1}; labeljust=l;")
        hosts = net.hosts_in_zone(z.id)
        for h in hosts:
            add("    " + _host_node(h, FONT))
        add("  }")
        # hosts with a flow sit on the side of the zone their flow goes to: first if the zone is
        # entered from the left, last if it is left towards the right
        with_flow = [h.id for h in hosts if h.id in flowing]
        others = [h.id for h in hosts if h.id not in flowing]
        order = others + with_flow if z.id == "server-lan" else with_flow + others
        first = LEVEL1_COLUMN.get(z.id, last)
        per = LEVEL1_ROWS.get(z.id, len(order))
        for i, hid in enumerate(order):
            columns.setdefault(first + i // per, []).append(hid)
    add("  // layout only: one column (rank) per group; invisible edges keep the columns in order")
    for col in sorted(columns):
        add("  { rank=same; " + "; ".join(_q(x) for x in columns[col]) + "; }")
    for a, b in itertools.pairwise(sorted(columns)):
        add(f"  {_q(columns[a][0])} -> {_q(columns[b][0])} [style=invis];")
    add("  // declared flows, as src -> dst of the file (the end that opens the connection); the arrow shows where")
    add("  // the data move (A-06), so dir=back turns it when they move from dst to src; decorate ties each label")
    add("  // to its arrow")
    for f in net.data_flows:
        a, b = data_direction(net, f)
        up = not net.is_trusted(net.zone_of(a)) and net.is_trusted(net.zone_of(b))
        colour = RED if up else "black"
        turned = ", dir=back" if (a, b) != (f.src, f.dst) else ""
        add(f'  {_q(f.src)} -> {_q(f.dst)} [color="{colour}", fontcolor="{colour}", penwidth=1.8, '
            f'label="{f.id}: {f.protocol}", decorate=true{turned}];')
    add("  // the replies of Level 0 (REPLIES, A-06): each goes back along its declared flow (dir=back); no label,")
    add("  // since each runs beside its flow, whose label would collide with its own")
    for f in net.data_flows:
        if f.id in REPLIES:
            add(f'  {_q(f.src)} -> {_q(f.dst)} [dir=back, style=dashed, color="#777777", penwidth=1.4];')
    add("}")
    return "\n".join(lines) + "\n"


def _rule_ranges(ids: list[str]) -> str:
    """R1, R2, R3, R5 -> 'R1-R3, R5' (ids are in file order)."""
    nums = sorted(_rule_num(r) for r in ids)
    parts: list[str] = []
    start = prev = nums[0]
    for n in [*nums[1:], None]:
        if n is not None and n == prev + 1:
            prev = n
            continue
        parts.append(f"R{start}" if start == prev else f"R{start}-R{prev}")
        if n is not None:
            start = prev = n
    return ", ".join(parts)


def build_connectivity_dot(net: Network) -> str:
    """Companion view: every firewall rule, aggregated per ordered pair of zones.  The arrows carry the rule
    numbers only; each rule, with its ports and the declared flows it backs, is in model.json and in
    the table of rules of report.tex."""
    pairs: dict[tuple[str, str], list[str]] = {}
    for r in net.firewall_rules:
        pairs.setdefault((r.src_zone, r.dst_zone), []).append(r.rule_id)
    lines: list[str] = []
    add = lines.append
    add("digraph connectivity {")
    add('  graph [rankdir=LR, newrank=true, fontname="Helvetica", nodesep=0.35, ranksep=0.5, pad=0.1, '
        f'splines=true, labelloc=t, fontsize={FONT + 3}, label="Permitted connections per pair of zones - '
        f'{_clean(net.name)} (all {len(net.firewall_rules)} rules)"];')
    add(f'  node  [fontname="Helvetica", shape=box, style="rounded,filled", penwidth=2, fontsize={FONT}];')
    add(f'  edge  [fontname="Helvetica", fontsize={FONT}];')
    for z in net.zones.values():
        colour = BLUE if z.trusted else RED
        fill = "#e8f1fa" if z.trusted else "#fdecea"
        hosts = net.hosts_in_zone(z.id)
        listing = "<BR/>".join(f"{h.id} {h.name}" for h in hosts) if hosts else "(no hosts modelled)"
        add(f'  {_q(z.id)} [color="{colour}", fillcolor="{fill}", label=<<TABLE BORDER="0" CELLBORDER="0" '
            f'CELLSPACING="0" CELLPADDING="2"><TR><TD><B>{boundary_id(z.id)}</B> '
            f'({"trusted" if z.trusted else "untrusted"})</TD></TR><TR><TD>{listing}</TD></TR></TABLE>>];')
    for (a, b), ids in pairs.items():
        colour = RED if not net.is_trusted(a) and net.is_trusted(b) else "#444444"
        add(f'  {_q(a)} -> {_q(b)} [color="{colour}", fontcolor="{colour}", penwidth=1.6, '
            f'label="{_rule_ranges(ids)}"];')
    add("}")
    return "\n".join(lines) + "\n"


def render_png(dot_path: Path, png_path: Path, dpi: int = 130) -> None:
    exe = shutil.which("dot")
    if exe is None:
        raise RuntimeError("Graphviz 'dot' is not on PATH: install Graphviz, or run with --no-render")
    subprocess.run([exe, "-Tpng", f"-Gdpi={dpi}", str(dot_path), "-o", str(png_path)], check=True)


# ===========================================================================
# 7. exports
# ===========================================================================
# columns of the tables written from lists of dicts: given explicitly, so that an empty table still gets its header
CSV_FIELDS = {
    "network_changes.csv": ["host", "field", "old", "new", "assumption"],
}


def _write_csv(path: Path, rows: list[dict] | list[list], header: list[str] | None = None) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        if header is None:                    # rows are dicts: the columns come from CSV_FIELDS
            w = csv.DictWriter(fh, fieldnames=CSV_FIELDS[path.name], lineterminator="\n")
            w.writeheader()
        else:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(header)
        w.writerows(rows)


def model_document(net: Network, reach: Reachability, source: str) -> dict:
    """model.json: the validated graph that Tasks 2, 4 and 5 read."""
    catalogue = {e["id"]: e for e in element_catalogue(net)}
    hosts = []
    for h in net.hosts.values():
        d = asdict(h)
        d.update(dfd_type=dfd_type(h), boundary=boundary_id(h.zone), declared_trusted=net.is_trusted(h.zone))
        hosts.append(d)
    return {
        "source": source,
        "zones": [{"id": z.id, "trusted": z.trusted, "boundary": boundary_id(z.id)} for z in net.zones.values()],
        "hosts": hosts,
        "external_entities": [{k: catalogue[e][k] for k in ("id", "dfd_type", "zone", "boundary")}
                              for e in net.external_entities],
        "data_flows": flow_table(net),
        "firewall_rules": [{**asdict(r), "id": r.rule_id} for r in net.firewall_rules],
        "trust_relations": [asdict(t) for t in net.trust_relations],
        "reachability": [{"src": e.src, "dst": e.dst, "port": e.port, "rules": list(e.rules),
                          "services": list(e.services), "service_reachable": e.service_reachable,
                          "src_zone": e.src_zone, "dst_zone": e.dst_zone} for e in reach.edges],
        "reachability_stats": reach.stats(),
        "attacker_scenarios": net.attacker_scenarios,
        "goals": net.goals,
        "mitigations": net.mitigations,
        "total_mitigation_cost": net.total_mitigation_cost,
    }


def _tex(value) -> str:
    esc = {"&": r"\&", "%": r"\%", "$": r"\$", "#": r"\#", "_": r"\_", "{": r"\{", "}": r"\}",
           "~": r"\textasciitilde{}", "^": r"\textasciicircum{}", "\\": r"\textbackslash{}"}
    text = "".join(esc.get(c, c) for c in str(value))
    return text.replace("->", r"$\rightarrow$").replace("*", r"$\ast$")


def _tex_table(spec: str, header: str, rows: list[list[str]]) -> str:
    body = "\n".join(" & ".join(r) + r" \\" for r in rows)
    return f"\\begin{{tabular}}{{{spec}}}\n\\toprule\n{header} \\\\\n\\midrule\n{body}\n\\bottomrule\n\\end{{tabular}}\n"


def report_numbers(net: Network, reach: Reachability, base: Network, base_reach: Reachability,
                   base_warnings: list[str]) -> dict[str, int]:
    """Every number of the Task 1 report sections (macros \\tOne<Name> in report.tex)."""
    st, bst = reach.stats(), base_reach.stats()
    svc = reach.service_edges()
    flows = flow_table(net)
    rules_with_flow = {rid for f in flows for rid in f["backing_rules"].split()}
    cves = [x.cve for h in net.hosts.values() for x in h.vulnerabilities]
    inet = {(e.dst, e.port) for e in svc if e.src == INTERNET}
    reached = {(e.dst, e.port) for e in svc}
    stores = [h for h in net.hosts.values() if dfd_type(h) == "data store"]
    flat = reach.intra_zone_alternative()
    added = {(e.src, e.dst, e.port) for e in svc} - {(e.src, e.dst, e.port) for e in base_reach.service_edges()}
    return {
        "Hosts": len(net.hosts), "Zones": len(net.zones), "InternalZones": len(net.zones) - 1,
        "Rules": len(net.firewall_rules), "Trust": len(net.trust_relations), "Flows": len(net.data_flows),
        "External": len(net.external_entities),
        "Services": sum(len(h.services) for h in base.hosts.values()),
        "LocalServices": sum(1 for h in net.hosts.values() for s in h.services if not s.is_network_service),
        "CVEentries": len(cves), "CVEunique": len(set(cves)),
        "Misconf": sum(len(h.misconfigurations) for h in net.hosts.values()),
        "Mitigations": len(net.mitigations), "MitigationCost": sum(m["cost"] for m in net.mitigations),
        "Stores": len(stores), "Processes": len(net.hosts) - len(stores),
        "PermTriples": st["permitted_triples"], "PermPairs": st["permitted_pairs"],
        "FromInternetTriples": st["from_internet_triples"], "EgressTriples": st["egress_triples"],
        "SvcTriples": st["service_triples"], "SvcPairs": st["service_pairs"],
        "OrigSvcTriples": bst["service_triples"], "OrigSvcPairs": bst["service_pairs"],
        "AddedSvcTriples": len(added), "AddedSvcPairs": st["service_pairs"] - bst["service_pairs"],
        "AddedFromBackup": sum(1 for s, _, _ in added if s == "H18"),
        "AddedFromMgmt": sum(1 for s, _, _ in added if net.zone_of(s) == "mgmt"),
        "Warnings": len(base_warnings),
        "WarningsRules": sum(1 for w in base_warnings if "firewall_rules" in w),
        "WarningsFlows": sum(1 for w in base_warnings if w.startswith("data flow")),
        "WarningsTrust": sum(1 for w in base_warnings if w.startswith("trust relation")),
        "WarningsSSH": sum(1 for w in base_warnings if "port 22" in w or "declares no service" in w),
        "TrustNoConnection": sum(1 for tr in net.trust_relations
                                 if (tr.from_host, tr.to_host) not in reach.pairs(reach.service_edges())),
        "InternetExposed": len(inet), "InternetHosts": len({d for d, _ in inet}),
        "UnreachedServices": sum(1 for h in net.hosts.values() for s in h.services
                                 if s.is_network_service and (h.id, s.port) not in reached),
        "WildRules": sum(1 for r in net.firewall_rules if r.src_host == "*" and r.dst_host == "*"
                         and INTERNET_ZONE not in (r.src_zone, r.dst_zone)),
        "RulesWithFlow": len(rules_with_flow), "RulesNoFlow": len(net.firewall_rules) - len(rules_with_flow),
        "FlowsNoTrustChange": sum(1 for f in flows if not f["trust_change"].startswith("untrusted -> trusted")),
        "CVEtrusted": sum(len(h.vulnerabilities) for h in net.hosts.values() if net.is_trusted(h.zone)),
        "HostsTrusted": sum(1 for h in net.hosts.values() if net.is_trusted(h.zone)),
        "UntrustedToTrustedPairs": len({(e.src, e.dst) for e in svc
                                        if not net.is_trusted(e.src_zone) and net.is_trusted(e.dst_zone)}),
        "FlatExtraTriples": flat["extra_triples"], "FlatExtraPairs": flat["extra_pairs"],
    }


def write_report_fragments(outdir: Path, net: Network, reach: Reachability, numbers: dict[str, int]) -> None:
    """report.tex, read by report/sections/03-task1-system-model.tex: the numbers as macros \\tOne<Name> and each
    table as a macro \\tOneTable<Name>, so that the report never retypes a number."""
    report_tex = ("% Generated by script/loader.py: do not edit.\n"
            + "".join(f"\\newcommand{{\\tOne{k}}}{{{v}}}\n" for k, v in numbers.items()))
    tables = {}

    rows = [[_tex(z["zone"]), _tex(z["boundary"]), "trusted" if z["declared_trusted"] else "untrusted",
             str(z["n_hosts"]), str(z["n_cve_entries"]), str(z["n_misconfigurations"]),
             str(z["max_criticality"]) or "--"] for z in zone_summary(net)]
    tables["Zones"] = _tex_table(
        "@{}llcrrrr@{}", "Zone & Boundary & Declared trust & Hosts & CVE entries & Misconf. & Max crit.", rows)

    rows = [[f["flow"], _tex(f"{f['src']} -> {f['dst']}"), _tex(f["protocol"]), _tex(f["data"]),
             _tex(f"{f['src_zone']} -> {f['dst_zone']}"), _tex(f["trust_change"]), _tex(f["backing_rules"])]
            for f in flow_table(net)]
    tables["Flows"] = _tex_table(
        "@{}lllllll@{}", r"Flow & Source $\rightarrow$ destination & Protocol & Data & Zones & Trust change & Rule",
        rows)

    rows = [[r["rule"], _tex(r["src_zone"]), _tex(r["src_host"]), _tex(r["dst_zone"]), _tex(r["dst_host"]),
             _tex(r["ports"].replace(" ", ", ")), _tex(r["declared_flows"].replace(" ", ", "))] for r in rule_table(net)]
    tables["Rules"] = _tex_table(
        "@{}lllllll@{}", "Rule & Source zone & Host & Destination zone & Host & Ports & Declared flows", rows)

    zones = [INTERNET_ZONE] + [z for z in net.zones if z != INTERNET_ZONE]
    counts = reach.zone_pair_counts()
    rows = [[f"\\textbf{{{_tex(a)}}}"] + [str(counts[(a, b)]) if counts.get((a, b)) else r"$\cdot$" for b in zones]
            for a in zones]
    tables["ZoneMatrix"] = _tex_table(
        "@{}l" + "r" * len(zones) + "@{}", r"src $\backslash$ dst & " + " & ".join(_tex(z) for z in zones), rows)

    rows = [[_tex(e.dst), _tex(net.hosts[e.dst].name), str(e.port), _tex(", ".join(e.services)),
             _tex(" ".join(e.rules)), str(net.hosts[e.dst].criticality)]
            for e in reach.service_edges() if e.src == INTERNET]
    tables["Internet"] = _tex_table(
        "@{}llrllc@{}", "Host & Name & Port & Service & Rule & Crit.", rows)
    report_tex += "".join(f"\\newcommand{{\\tOneTable{name}}}{{%\n{table}}}\n" for name, table in tables.items())
    (outdir / "report.tex").write_text(report_tex, encoding="utf-8", newline="\n")


def write_outputs(outdir: Path, net: Network, reach: Reachability, base: Network, base_warnings: list[str],
                  source: str) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    base_reach = Reachability(base)

    (outdir / "model.json").write_text(
        json.dumps(model_document(net, reach, source), indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8", newline="\n")

    rows, cols, cells = reach.matrix(True)
    _write_csv(outdir / "reachability.csv",
               [[r] + ["/".join(map(str, cells[(r, c)])) if (r, c) in cells else "" for c in cols] for r in rows],
               header=["src\\dst"] + cols)
    changes = network_changes(base, net)
    _write_csv(outdir / "network_changes.csv", changes)
    (outdir / "validation_original.txt").write_text(
        f"Warnings of the LOADER on {ORIGINAL.relative_to(ROOT).as_posix()}:\n"
        + "".join(f"WARNING - {w}\n" for w in base_warnings), encoding="utf-8", newline="\n")

    numbers = report_numbers(net, reach, base, base_reach, base_warnings)
    (outdir / "summary.json").write_text(
        json.dumps(numbers, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    write_report_fragments(outdir, net, reach, numbers)

    (outdir / "dfd_level1.dot").write_text(build_level1_dot(net), encoding="utf-8", newline="\n")
    (outdir / "dfd_connectivity.dot").write_text(build_connectivity_dot(net), encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="LOADER, Task 1: system model")
    ap.add_argument("--check", metavar="FILE", help="only validate FILE and print the result")
    ap.add_argument("--no-render", action="store_true", help="write the DOT files but not the PNG files")
    ap.add_argument("--outdir", default=str(OUTDIR), help=argparse.SUPPRESS)      # used by the tests
    args = ap.parse_args(argv)

    if args.check:
        try:
            net, warnings = load_network(args.check)
        except NetworkValidationError as exc:
            print("REJECTED -", exc)
            return 1
        print(f"OK - {len(net.hosts)} hosts, {len(net.zones)} zones, {len(net.firewall_rules)} rules, "
              f"{len(net.trust_relations)} trust relations, {len(net.data_flows)} data flows")
        for w in warnings:
            print("WARNING -", w)
        return 0

    try:
        base, base_warnings = load_network(ORIGINAL)
        net, warnings = load_network(MODIFIED)
    except NetworkValidationError as exc:
        print("REJECTED -", exc)
        return 1
    print(f"[1/5] LOADER  {MODIFIED.relative_to(ROOT)}: {len(net.hosts)} hosts, {len(net.zones)} zones, "
          f"{len(net.firewall_rules)} rules, {len(net.trust_relations)} trust relations, "
          f"{len(net.data_flows)} data flows; {len(base_warnings)} warning(s) on the original")
    for w in warnings:
        print("      WARNING -", w)
    reach = Reachability(net)
    s = reach.stats()
    print(f"[2/5] MODEL   {len(net.hosts)} hosts, {len(net.external_entities)} external entities")
    print(f"[3/5] REACH   permitted {s['permitted_triples']} (src, dst, port) over {s['permitted_pairs']} pairs; "
          f"service-reachable {s['service_triples']} over {s['service_pairs']} pairs; egress {s['egress_triples']}")
    out = Path(args.outdir)
    write_outputs(out, net, reach, base, base_warnings, MODIFIED.relative_to(ROOT).as_posix())
    if args.no_render:
        print("[4/5] DFD     DOT files only (--no-render)")
    else:
        try:
            for name in ("dfd_level1", "dfd_connectivity"):
                render_png(out / f"{name}.dot", out / f"{name}.png")
        except (RuntimeError, subprocess.CalledProcessError) as exc:
            print("ERROR -", exc)
            return 1
        print("[4/5] DFD     dfd_level1.png, dfd_connectivity.png (dfd_context and dfd_level0 are drawn by hand)")
    print(f"[5/5] EXPORT  {out.relative_to(ROOT) if out.is_relative_to(ROOT) else out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
