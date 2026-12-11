"""STRIDE, Task 2: threat elicitation for the ACME Retail network, per DFD element.

    uv run script/stride.py              # the threat table and its companions, written to output/task2/

Steps
  1. ELEMENTS    the DFD elements of Task 1 (output/task1/model.json): external entities, processes, data stores
                 and declared data flows
  2. CANDIDATES  the categories that STRIDE-per-Element gives each kind of element ("STRIDE, Attack Trees and
                 Attack Libraries", slide 19): external entity S R; process S T R I D E; data flow T I D; data store
                 T I D, and R, which the slide marks with "?"; a data store that runs code (a database host, A-08)
                 also S and E
  3. TRIGGERS    a candidate is listed only if the data show something that can trigger it (statement, p. 7:
                 "avoid listing threats that cannot occur in the network"): a vulnerability that a permitted
                 connection or a local account reaches, whose CVSS impacts give the category; a misconfiguration
                 or a trust relation that someone can use (A-14: from any host that reaches the target); a flow
                 that crosses a trust boundary unencrypted; a sender that the file does not authenticate (A-11); a
                 process or data store whose evidence never reaches the log server, or is no longer sent there
                 once an attacker gains rights on it; a service that any internet host reaches.
                 Every trigger considered, used or rejected, is written out with its reason
  4. SCREENING   who can trigger each threat (exposure), and an ordinal severity, likelihood x criticality, that
                 ranks the threats for the discussion in the report; risk itself is computed in Task 4
  5. EXPORT      output/task2/: threats.csv, triggers.csv, not_listed.csv, summary.json and the tables and
                 numbers of the report

Inputs: output/task1/model.json; data/cvss.csv, one CVSS vector per CVE (A-10), and the NVD
records in data/nvd.json for the CWEs. The assumptions cited as A-01 ... A-12 are in docs/assumptions.md.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODEL = ROOT / "output" / "task1" / "model.json"
CVSS_TABLE = ROOT / "data" / "cvss.csv"
NVD_FILE = ROOT / "data" / "nvd.json"
OUTDIR = ROOT / "output" / "task2"

INTERNET = "INTERNET"                 # the outside world as one node of Task 1's reachability (A-07)
STRIDE = "STRIDE"
CATEGORY = {"S": "Spoofing", "T": "Tampering", "R": "Repudiation", "I": "Information disclosure",
            "D": "Denial of service", "E": "Elevation of privilege"}
# The property each category violates, as on slides 4, 7, 10, 12, 15 and 17 of the same deck.
PROPERTY = {"S": "authentication", "T": "integrity", "R": "non-repudiation", "I": "confidentiality",
            "D": "availability", "E": "authorisation"}
# STRIDE-per-Element (slide 19). R on a data store is the slide's "?": a candidate that needs its own trigger.
PER_ELEMENT = {"external entity": "SR", "process": "STRIDE", "data flow": "TID", "data store": "TRID"}
ELEMENT_ORDER = ("external entity", "process", "data store", "data flow")

# A-11: which declared protocols protect a flow in transit. HTTP and FTP never do; HTTPS and SSH always do;
# the file declares no TLS for MySQL (F3) and PostgreSQL (F4), so they count as unencrypted.
ENCRYPTED = ("HTTPS", "SSH")
UNENCRYPTED = ("HTTP", "FTP", "MySQL", "PostgreSQL")
# Protocols with a login of their own. Over the others (HTTP, HTTPS) the receiver knows who sends only if the file
# says so: by A-11, an authentication that the file does not state is not assumed.
LOGIN_PROTOCOLS = ("FTP", "MySQL", "PostgreSQL", "SSH")
# Weaknesses of authentication: CWE-287 "Improper Authentication" and weaknesses under it in the CWE List 5.0
# (cwe.mitre.org; each page opened on 3 December 2026). A vulnerability with one of them lets an attacker pass as
# someone else.
AUTH_CWES = ("CWE-287", "CWE-288", "CWE-290", "CWE-294", "CWE-302", "CWE-306", "CWE-307", "CWE-798",
             "CWE-1390", "CWE-1391", "CWE-1392", "CWE-1393")
# Data assets that authenticate someone (credentials, keys, password hashes, tokens; payment tokens do not).
CREDENTIAL_ASSET = re.compile(r"credential|password|hash|-keys?$|(?<!payment-)tokens?$")
LOG_ASSET = re.compile(r"(^|-)logs?(-|$)")                               # data assets that are central logs
EXPOSURE_ORDER = {"S1": 0, "S2": 1, "internal": 2, "local": 3}
# The metrics that a vector must have, with their values, for CVSS 3.x and 2.0 (data/cvss.csv, A-10).
CVSS_VALUES = {"3": {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": "NLH", "I": "NLH", "A": "NLH"},
               "2": {"AV": "LAN", "AC": "HML", "Au": "MSN", "C": "NPC", "I": "NPC", "A": "NPC"}}


class StrideError(Exception):
    """Missing or inconsistent input: reported, never skipped."""


# ===========================================================================
# 1. inputs
# ===========================================================================
@dataclass(frozen=True)
class Cvss:
    """One CVSS vector of data/cvss.csv, version 3.1 or 2.0, with its metrics."""

    cve: str
    version: str
    vector: str
    score: float
    metrics: dict = field(hash=False, compare=False)

    @classmethod
    def parse(cls, cve: str, version: str, vector: str, score: str) -> Cvss:
        major = version.split(".")[0]
        if major not in CVSS_VALUES:
            raise StrideError(f"{cve}: unknown CVSS version {version!r}")
        parts = vector.split("/")
        if major == "3":
            if not parts[0].startswith("CVSS:3"):
                raise StrideError(f"{cve}: version {version} but vector {vector!r}")
            parts = parts[1:]
        metrics = {}
        for p in parts:
            if ":" not in p:
                raise StrideError(f"{cve}: malformed metric {p!r} in {vector!r}")
            key, value = p.split(":", 1)
            metrics[key] = value
        allowed = CVSS_VALUES[major]
        if missing := [m for m in allowed if m not in metrics]:
            raise StrideError(f"{cve}: vector {vector!r} lacks {', '.join(missing)}")
        if bad := [f"{m}:{metrics[m]}" for m in allowed if metrics[m] not in allowed[m]]:
            raise StrideError(f"{cve}: unknown value {', '.join(bad)} in {vector!r}")
        try:
            value = float(score)
        except ValueError:
            raise StrideError(f"{cve}: base score {score!r} is not a number") from None
        return cls(cve, version, vector, value, metrics)

    @property
    def v2(self) -> bool:
        return self.version.startswith("2")

    def impact(self, m: str) -> str:
        """N, L or H for C, I and A; version 2's N, P and C read as N, L and H."""
        v = self.metrics[m]
        return {"N": "N", "P": "L", "C": "H"}[v] if self.v2 else v

    def code(self, m: str) -> str:
        return f"{m}:{self.metrics[m]}"

    @property
    def local(self) -> bool:
        return self.metrics["AV"] in ("L", "P")

    @property
    def privileges(self) -> str:
        """Privileges required, N, L or H (version 2's authentication N, S, M read as N, L, H)."""
        return {"N": "N", "S": "L", "M": "H"}[self.metrics["Au"]] if self.v2 else self.metrics["PR"]

    @property
    def scope_changed(self) -> bool:
        return not self.v2 and self.metrics["S"] == "C"


def load_cvss(path: Path = CVSS_TABLE) -> dict[str, Cvss]:
    if not path.exists():
        raise StrideError(f"{path.relative_to(ROOT)} is missing (the shared CVSS snapshot, A-10)")
    with path.open(encoding="utf-8", newline="") as fh:
        return {r["cve"]: Cvss.parse(r["cve"], r["version"], r["vector"], r["base_score"])
                for r in csv.DictReader(fh)}


def load_cwes(cves: set[str], path: Path = NVD_FILE) -> dict[str, tuple[str, ...]]:
    """The CWEs that the NVD record of each CVE lists, whatever their source and type."""
    if not path.exists():
        raise StrideError(f"{path.relative_to(ROOT)} is missing (the NVD records)")
    saved = json.loads(path.read_text(encoding="utf-8"))
    out = {}
    for cve in sorted(cves):
        if cve not in saved:
            raise StrideError(f"{path.relative_to(ROOT)} has no record of {cve}")
        record = saved[cve]["response"]["vulnerabilities"]
        if len(record) != 1 or record[0]["cve"]["id"] != cve:
            raise StrideError(f"{path.relative_to(ROOT)} does not hold exactly the record of {cve}")
        out[cve] = tuple(sorted({d["value"] for w in record[0]["cve"].get("weaknesses", [])
                                 for d in w["description"]}))
    return out


@dataclass
class Model:
    """The parts of Task 1's model.json that STRIDE uses."""

    doc: dict

    def __post_init__(self) -> None:
        d = self.doc
        self.hosts = {h["id"]: h for h in d["hosts"]}
        self.externals = {e["id"]: e for e in d["external_entities"]}
        self.zone_boundary = {z["id"]: z["boundary"] for z in d["zones"]}
        self.flows = {f["flow"]: f for f in d["data_flows"]}
        self.trusts = {t["id"]: t for t in d["trust_relations"]}
        self.reach: dict[tuple[str, int], list[dict]] = defaultdict(list)
        for r in d["reachability"]:
            if r["service_reachable"]:
                self.reach[(r["dst"], r["port"])].append(r)
        scen = {s["id"]: s for s in d["attacker_scenarios"]}
        # The two attacker scenarios of the file: S1 starts from the internet, S2 from a phished host.
        self.insider = next((s["entry_host"] for s in scen.values() if "entry_host" in s), None)
        self.goals = d["goals"]
        self.log_servers = sorted(h for h, x in self.hosts.items()
                                  if any(LOG_ASSET.search(a) for a in x["data_assets"]))
        if not self.log_servers:
            raise StrideError("no host keeps central logs (a data asset such as audit-logs): A-12 needs one")
        for f in d["data_flows"]:
            if f["crosses_boundary"] not in ("yes", "no"):
                raise StrideError(f"{f['flow']}: crosses_boundary is {f['crosses_boundary']!r}, not 'yes' or 'no'")

    def boundary(self, node: str) -> str:
        if node == INTERNET:
            return self.zone_boundary["internet"]
        if node in self.externals:
            return self.externals[node]["boundary"]
        return self.hosts[node]["boundary"]

    def crossing(self, src: str, dst: str) -> str:
        a, b = self.boundary(src), self.boundary(dst)
        return f"{a} -> {b}" if a != b else f"inside {a}"

    def service(self, host: str, name: str) -> dict:
        found = [s for s in self.hosts[host]["services"] if s["name"] == name]
        if len(found) != 1:
            raise StrideError(f"{host}: expected one service named {name!r}, found {len(found)}")
        return found[0]

    def entries(self, host: str, port: int) -> list[dict]:
        return sorted(self.reach.get((host, port), []), key=lambda r: (r["src"] != INTERNET, r["src"]))

    def connections(self, src: str, dst: str) -> list[dict]:
        return sorted((r for (d, _), rs in self.reach.items() if d == dst for r in rs if r["src"] == src),
                      key=lambda r: r["port"])

    def centrally_logged(self, host: str) -> list[dict]:
        """The connections that carry this host's logs to a log server (A-12)."""
        out = []
        for ls in self.log_servers:
            for s in self.hosts[ls]["services"]:
                if s["port"] and host != ls:
                    out += [r for r in self.reach.get((ls, s["port"]), []) if r["src"] == host]
        return out

    def element_type(self, element: str) -> str:
        if element in self.externals:
            return "external entity"
        if element in self.flows:
            return "data flow"
        return self.hosts[element]["dfd_type"]

    def candidates(self, element: str) -> str:
        """STRIDE-per-Element (slide 19). A data store that runs code, i.e. a database host with its DBMS, kernel
        and SSH (A-08), is also a candidate for spoofing and elevation of privilege, which that code allows: the
        code is a process in front of the passive store (A-08)."""
        etype = self.element_type(element)
        cats = PER_ELEMENT[etype]
        if etype == "data store" and self.hosts[element]["services"]:
            cats += "SE"
        return "".join(c for c in STRIDE if c in cats)

    def element_name(self, element: str) -> str:
        if element in self.hosts:
            return self.hosts[element]["name"]
        if element in self.flows:
            f = self.flows[element]
            return f"{f['src']} -> {f['dst']} ({f['data']})"
        return element

    def elements(self) -> list[str]:
        order = {t: i for i, t in enumerate(ELEMENT_ORDER)}
        found = list(self.externals) + list(self.hosts) + list(self.flows)
        return sorted(found, key=lambda e: (order[self.element_type(e)], _natural(e)))


def _natural(text: str) -> list:
    return [int(p) if p.isdigit() else p for p in re.split(r"(\d+)", text)]


def load_model(path: Path = MODEL) -> Model:
    if not path.exists():
        raise StrideError(f"{path.relative_to(ROOT)} is missing: run `uv run script/loader.py` first")
    return Model(json.loads(path.read_text(encoding="utf-8")))


# ===========================================================================
# 2. triggers
# ===========================================================================
@dataclass
class Trigger:
    """Something in the data that can trigger one or more STRIDE categories on one element."""

    element: str
    kind: str                       # vulnerability, misconfiguration, trust, flow, internet, credentials, logging
    ref: str                        # the identifier in the data: CVE, MC, T, F, rule, or a host
    texts: dict[str, str]           # category -> the threat in words: who, through what, and with what effect
    sources: list[str]              # who can use it: INTERNET, hosts, "local", or "path" for a flow
    crossings: list[str]            # the trust boundaries crossed on the way in
    rules: list[str]                # the firewall rules behind the connections
    used: bool = True
    reason: str = ""                # why a trigger is not used
    cvss: float | None = None
    level: int = 0                  # likelihood level, set by the screening
    requires: str = ""              # what the attacker must already hold
    basis: list[Trigger] = field(default_factory=list)   # the triggers it rests on (credentials, logging)

    @property
    def categories(self) -> list[str]:
        return [c for c in STRIDE if c in self.texts]


def _rules(rows: list[dict]) -> list[str]:
    return sorted({r for row in rows for r in row["rules"]}, key=_natural)


def _join(items, word: str = "and") -> str:
    items = list(items)
    if len(items) <= 2:
        return f" {word} ".join(items)
    return ", ".join(items[:-1]) + f" {word} " + items[-1]


def _places(model: Model, sources: list[str], insider_apart: bool = True) -> list[str]:
    """Where the sources are, in words: the internet, hosts grouped by zone (the phished insider apart, if asked)."""
    apart = model.insider if insider_apart else None
    places = ["the internet"] if INTERNET in sources else []
    others = [s for s in sources if s not in (INTERNET, apart, "local", "path")]
    by_zone = defaultdict(list)
    for h in others:
        by_zone[model.hosts[h]["zone"]].append(h)
    for zone in sorted(by_zone, key=lambda z: min(_natural(h) for h in by_zone[z])):
        hosts = sorted(by_zone[zone], key=_natural)
        everyone = sorted((h for h, x in model.hosts.items() if x["zone"] == zone and h != apart), key=_natural)
        if len(hosts) > 1 and hosts == everyone:
            but = f" other than {apart}" if apart and model.hosts[apart]["zone"] == zone else ""
            places.append(f"any host of {zone}{but}")
        else:
            places += hosts
    return places


def _who(model: Model, sources: list[str], host: str = "") -> str:
    """Who can use a trigger, in words: the internet, hosts grouped by zone, the phished insider of S2."""
    if sources == ["local"]:
        alone = not any(r["dst"] == host for rs in model.reach.values() for r in rs)
        return f"a user logged in on {host}" + (" (no connection reaches any of its services)" if alone else "")
    places = _places(model, sources)
    parts = [f"an attacker on {_join(places, 'or')}"] if places else []
    if model.insider in sources:
        parts.append(f"the phished insider on {model.insider} (S2)")
    return ", or ".join(parts) if len(parts) > 1 and len(places) > 1 else _join(parts, "or")


def _lower_first(text: str) -> str:
    return text if text[:2].isupper() else text[:1].lower() + text[1:]


def _assets(host: dict) -> str:
    return _join(host["data_assets"]) if host["data_assets"] else "its data"


def cve_categories(c: Cvss, cwes: tuple[str, ...]) -> dict[str, str]:
    """The STRIDE categories that a vulnerability can trigger, from its CVSS vector and its CWEs, each with
    the metric that gives it.

    I, T and D follow the impacts on confidentiality, integrity and availability. E needs a high impact on
    integrity reached with at most low privileges (the attacker then changes what the component protects, which
    their privileges did not allow), or an impact beyond the component (scope changed). S needs a weakness of
    authentication among the CWEs.
    """
    out = {}
    if auth := [w for w in cwes if w in AUTH_CWES]:
        out["S"] = _join(auth)
    if c.impact("I") != "N":
        out["T"] = c.code("I")
    if c.impact("C") != "N":
        out["I"] = c.code("C")
    if c.impact("A") != "N":
        out["D"] = c.code("A")
    if c.impact("I") == "H" and c.privileges in ("N", "L"):
        out["E"] = f"{c.code('I')} with {c.code('Au' if c.v2 else 'PR')}"
    elif c.scope_changed and "H" in (c.impact("C"), c.impact("I"), c.impact("A")):
        out["E"] = "S:C with a high impact"
    return out


def vulnerability_triggers(model: Model, cvss: dict[str, Cvss], cwes: dict[str, tuple]) -> list[Trigger]:
    out = []
    for hid, h in model.hosts.items():
        for v in h["vulnerabilities"]:
            if v["cve"] not in cvss:
                raise StrideError(f"{hid}: {v['cve']} has no vector in data/cvss.csv")
            c, svc = cvss[v["cve"]], model.service(hid, v["service"])
            why = cve_categories(c, cwes[v["cve"]])
            local = c.local or svc["port"] == 0
            if local:
                sources, rows = ([hid] if hid == model.insider else ["local"]), []
            else:
                rows = model.entries(hid, svc["port"])
                sources = sorted({r["src"] for r in rows} | ({hid} if hid == model.insider else set()),
                                 key=lambda s: (s != INTERNET, _natural(s)))
            where = f"{svc['name']}, local" if local else f"{svc['name']}, port {svc['port']}"
            head = f"{_who(model, sources, hid)} exploits {v['cve']} in {svc['product']} {svc['version']} ({where})"
            effect = {"S": f"passes as another user of {svc['name']} ({why.get('S')})",
                      "T": f"changes what {hid} stores or runs ({why.get('T')})",
                      "I": (f"reads {_assets(h)}" if c.impact("C") == "H" else
                            f"learns part of what {hid} protects") + f" ({why.get('I')})",
                      "D": (f"stops what runs on {hid}" if local else f"stops {svc['name']} on {hid}")
                      + f" ({why.get('D')})",
                      "E": f"acts on {hid} beyond any right granted to them ({why.get('E')})"}
            # The phished insider exploiting its own host crosses no boundary, but stays inside its own.
            t = Trigger(hid, "vulnerability", v["cve"], {k: f"{head} and {effect[k]}" for k in why}, sources,
                        ["none (local)"] if local else sorted({model.crossing(r["src"], hid) for r in rows}
                                                              | ({f"inside {model.boundary(hid)}"}
                                                                 if hid == model.insider else set())),
                        _rules(rows), cvss=c.score,
                        requires="an account on the host" if local else "" if c.privileges == "N" else
                        f"an account on the service ({c.code('Au' if c.v2 else 'PR')})")
            if not sources:
                t.used, t.reason = False, (f"no permitted connection reaches {svc['name']}/{svc['port']} on "
                                           f"{hid} (A-01, A-02)")
            out.append(t)
    return out


def misconfiguration_triggers(model: Model) -> list[Trigger]:
    out = []
    for hid, h in model.hosts.items():
        for mc in h["misconfigurations"]:
            svc = model.service(hid, mc["service"])
            rows = model.entries(hid, svc["port"])
            sources = sorted({r["src"] for r in rows}, key=lambda s: (s != INTERNET, _natural(s)))
            head = (f"{_who(model, sources, hid)} logs in to {svc['name']} on {hid} as a legitimate user "
                    f"({mc['id']}: {_lower_first(mc['description'])})")
            texts = {"S": head, "T": f"{head} and, as {mc['grants']}, changes {_assets(h)}",
                     "I": f"{head} and, as {mc['grants']}, reads {_assets(h)}"}
            t = Trigger(hid, "misconfiguration", mc["id"], texts, sources,
                        sorted({model.crossing(r["src"], hid) for r in rows}), _rules(rows))
            if not rows:
                t.used, t.reason = False, (f"no permitted connection reaches {svc['name']}/{svc['port']} on "
                                           f"{hid} (A-01, A-02)")
            out.append(t)
    return out


def trust_triggers(model: Model) -> list[Trigger]:
    """A trust relation lets whoever controls its holder log in to the target. A credential is not bound to the
    host that keeps it (A-14): where the holder has no permitted connection to the target, it is used from the
    hosts that reach a service of the target, as Task 4 does."""
    out = []
    for tid, tr in model.trusts.items():
        src, dst = tr["from_host"], tr["to_host"]
        target = model.hosts[dst]
        rows = model.connections(src, dst)
        if "ssh" in tr["type"]:
            rows = [r for r in rows if r["port"] == 22] or rows        # an SSH key opens the SSH service
        via = []
        if not rows:
            rows = [r for s in target["services"] if s["port"] for r in model.entries(dst, s["port"])
                    if r["src"] not in (src, dst)]
            via = sorted({r["src"] for r in rows}, key=lambda s: (s != INTERNET, _natural(s)))
        ports = _join([str(p) for p in sorted({r["port"] for r in rows})])
        plural = "s" if len({r["port"] for r in rows}) > 1 else ""
        held = f"an attacker in control of {src}" + (f" (with {tr['requires'].split(' on ')[0]} on it)"
                                                    if tr["requires"] else "")
        head = f"{held} uses its {tr['type']} ({tid}) to log in to {dst} as {tr['grants']} "
        head += (f"from {_join(_places(model, via, insider_apart=False), 'or')}, on port{plural} {ports} "
                 f"({src} itself has no permitted connection to {dst}; A-14)" if via else
                 f"({src} reaches it on port{plural} {ports})")
        texts = {"T": f"{head} and changes {_assets(target)}", "I": f"{head} and reads {_assets(target)}"}
        if "S" in model.candidates(dst):
            texts["S"] = head
        t = Trigger(dst, "trust", tid, texts, [src], sorted({model.crossing(r["src"], dst) for r in rows}),
                    _rules(rows), requires=f"control of {src}" + (f" ({tr['requires']})" if tr["requires"] else ""))
        if not rows:
            t.used, t.reason = False, f"no permitted connection reaches any service of {dst} (A-01, A-02)"
            t.crossings = ["none (no connection)"]
        out.append(t)
    return out


def internet_triggers(model: Model) -> list[Trigger]:
    """Services that any internet host reaches can be flooded, with or without a vulnerability."""
    out = []
    for hid, h in model.hosts.items():
        rows = [r for s in h["services"] if s["port"] for r in model.entries(hid, s["port"]) if r["src"] == INTERNET]
        if rows:
            ports = sorted({r["port"] for r in rows})
            names = _join(sorted({n for r in rows for n in r["services"]}))
            out.append(Trigger(hid, "internet", " ".join(_rules(rows)),
                               {"D": f"any internet host floods {names} on {hid} (port"
                                     f"{'s' if len(ports) > 1 else ''} {_join([str(p) for p in ports])}, "
                                     f"{_join(_rules(rows))})"},
                               [INTERNET], sorted({model.crossing(INTERNET, hid)}), _rules(rows)))
    return out


def flow_triggers(model: Model) -> list[Trigger]:
    out = []
    for fid, f in model.flows.items():
        if f["protocol"] not in ENCRYPTED + UNENCRYPTED:
            raise StrideError(f"{fid}: protocol {f['protocol']!r} is neither encrypted nor unencrypted (A-11)")
        crossing = [f["boundaries"]] if f["crosses_boundary"] == "yes" else [f"inside {model.boundary(f['dst'])}"]
        outside = "internet" in (f["src_zone"], f["dst_zone"])
        who = "an attacker on its way across the internet" if outside else \
            f"an attacker on the path between {f['src']} and {f['dst']}"
        head = f"{f['data']} travel in {f['protocol']}, unencrypted (A-11), across {f['boundaries']}: {who}"
        t = Trigger(fid, "flow", fid, {"T": f"{head} changes them", "I": f"{head} reads them"},
                    [INTERNET] if outside else ["path"], crossing, f["backing_rules"].split())
        if f["protocol"] in ENCRYPTED:
            t.used, t.reason = False, f"{f['protocol']} encrypts and authenticates the flow in transit (A-11)"
        elif f["crosses_boundary"] != "yes":
            t.used, t.reason = False, "the flow crosses no trust boundary"
        out.append(t)
        if outside:
            out.append(Trigger(fid, "internet", fid, {"D": f"any internet host saturates the channel that "
                                                           f"carries {f['data']} to {f['dst']}"},
                               [INTERNET], crossing, f["backing_rules"].split()))
        else:
            out.append(Trigger(fid, "internet", fid, {"D": ""}, [], crossing, [], used=False,
                               reason="no internet host reaches it; cutting it from inside needs no weakness of "
                                      "the flow, only a position that other threats already list, and would hold "
                                      "for every internal flow alike (as for a service that no vulnerability "
                                      "stops)"))
    return out


def authentication_triggers(model: Model) -> list[Trigger]:
    """Spoofing of a sender that the file does not authenticate (A-11: a control that the file does not state is
    not assumed). Over a protocol without a login of its own (HTTP, HTTPS), whoever reaches the receiving service
    can send in the sender's name, unless the receiver keeps credentials of an external sender, whose theft
    external_triggers handles."""
    out = []
    for fid, f in model.flows.items():
        if f["protocol"] in LOGIN_PROTOCOLS:
            continue
        sender, dst = f["src"], f["dst"]
        receiver = model.hosts[dst]
        if sender in model.externals and any(CREDENTIAL_ASSET.search(a) for a in receiver["data_assets"]):
            continue
        svc = model.service(dst, f["protocol"].lower())
        rows = [r for r in model.entries(dst, svc["port"]) if r["src"] not in (sender, dst)]
        sources = sorted({r["src"] for r in rows}, key=lambda s: (s != INTERNET, _natural(s)))
        text = (f"{_who(model, sources, dst)} sends {f['data']} to {dst} ({svc['name']}, port {svc['port']}) in "
                f"the name of {sender}: {f['protocol']} has no login of its own, and the file states no "
                f"authentication of {sender} (A-11)")
        t = Trigger(sender, "unauthenticated", fid, {"S": text}, sources,
                    sorted({model.crossing(r["src"], dst) for r in rows}), _rules(rows))
        if not rows:
            t.used, t.reason = False, f"no host other than {sender} reaches {svc['name']}/{svc['port']} on {dst}"
        out.append(t)
    return out


def external_triggers(model: Model, vulns: list[Trigger]) -> list[Trigger]:
    """Spoofing of an external entity: its credentials cross the internet unencrypted, or the process that it
    talks to keeps them where a vulnerability discloses them. Repudiation: its actions are recorded only on a
    process that sends nothing to the log server and whose integrity a vulnerability breaks."""
    out = []
    for eid in model.externals:
        for fid, f in model.flows.items():
            if f["src"] != eid:
                continue
            dst = model.hosts[f["dst"]]
            if f["protocol"] in UNENCRYPTED:
                out.append(Trigger(eid, "flow", fid, {"S": f"the credentials of {eid} travel in {f['protocol']}, "
                                                           f"unencrypted (A-11), across the internet ({fid}): "
                                                           f"whoever reads them logs in to {f['dst']} as {eid}"},
                                   [INTERNET], [f["boundaries"]], f["backing_rules"].split()))
            secrets = [a for a in dst["data_assets"] if CREDENTIAL_ASSET.search(a)]
            leaks = [v for v in vulns if v.element == f["dst"] and v.used and "I" in v.texts]
            for v in leaks if secrets else []:
                out.append(Trigger(eid, "credentials", v.ref,
                                   {"S": f"{_who(model, v.sources, v.element)} exploits {v.ref} on {f['dst']}, "
                                         f"reads {_join(secrets)} and logs in as {eid}"},
                                   v.sources, v.crossings, v.rules, cvss=v.cvss, basis=[v]))
            if not (secrets and leaks) and f["protocol"] not in UNENCRYPTED:
                out.append(Trigger(eid, "credentials", fid, {"S": ""}, [], [], [], used=False,
                                   reason=(f"{fid} is {f['protocol']}, and {f['dst']} keeps no credential of "
                                           f"{eid} among its data assets")))
            breaks = [v for v in vulns if v.element == f["dst"] and v.used and "T" in v.texts]
            logged = model.centrally_logged(f["dst"])
            if not logged and breaks:
                onward = [g for g, x in model.flows.items() if x["src"] == f["dst"]]
                out.append(Trigger(eid, "logging", f["dst"],
                                   {"R": f"what {eid} sends in {fid} ({f['data']}) is recorded only on {f['dst']}, "
                                         f"which sends nothing to the log server (A-12) and whose integrity "
                                         f"{_join([b.ref for b in breaks])} breaks"
                                         + (f"; what {f['dst']} passes on ({_join(onward)}) is only its own "
                                            f"account of it" if onward else "")
                                         + f": {eid} can deny it, and nothing outside {f['dst']} disproves it"},
                                   breaks[0].sources, [f["boundaries"]], f["backing_rules"].split(),
                                   cvss=max(b.cvss for b in breaks), basis=breaks))
            else:
                out.append(Trigger(eid, "logging", f["dst"], {"R": ""}, [], [], [], used=False,
                                   reason=f"{f['dst']} sends its logs to the log server (A-12)" if logged else
                                   f"no vulnerability breaks the integrity of {f['dst']}, where {fid} is recorded"))
    return out


def logging_triggers(model: Model, listed: dict[tuple[str, str], list[Trigger]]) -> list[Trigger]:
    """Repudiation on processes and data stores (A-12)."""
    out = []
    for hid, h in model.hosts.items():
        logged = model.centrally_logged(hid)
        if hid in model.log_servers:
            breaks = [t for t in listed.get((hid, "T"), []) if t.kind == "vulnerability"]
            if breaks:
                senders = sorted({r["src"] for s in h["services"] if s["port"]
                                  for r in model.entries(hid, s["port"])}, key=_natural)
                t = breaks[0]
                out.append(Trigger(hid, "logging", hid,
                                   {"R": f"{_who(model, t.sources, hid)} exploits {t.ref} on {hid} and alters "
                                         f"{_assets(h)}, the only record outside them of what happens on "
                                         f"{_join(senders)}: actions there can then be denied"},
                                   t.sources, t.crossings, t.rules, cvss=t.cvss, basis=breaks))
            continue
        # Whoever sends in a host's name (unauthenticated) acts on the receiver, not on the host itself.
        acting = [t for c in ("S", "E", "T") for t in listed.get((hid, c), []) if t.kind != "unauthenticated"]
        rights = [t for t in listed.get((hid, "E"), []) if t.kind == "vulnerability"]
        if logged and rights:
            # The past record is safe on the log server; what the host sends from then on is in the attacker's hands.
            best = min(rights, key=lambda t: (EXPOSURE_ORDER[exposure(t, model)], -(t.cvss or 0)))
            out.append(Trigger(hid, "logging", hid,
                               {"R": f"{hid} sends its logs to {_join(model.log_servers)} "
                                     f"({_join(_rules(logged))}, A-12), but whoever gains rights on it through "
                                     f"{_join(sorted({t.ref for t in rights}, key=_natural), 'or')} controls "
                                     f"what it sends from then on, and can stop or forge it; what it sent before "
                                     f"stays on {_join(model.log_servers)}"},
                               best.sources, best.crossings, best.rules, cvss=best.cvss, basis=rights))
        elif logged:
            out.append(Trigger(hid, "logging", hid, {"R": ""}, [], [], [], used=False,
                               reason=f"its logs reach {_join(model.log_servers)} ({_join(_rules(logged))}, "
                                      f"A-12), where their alteration is listed, and no listed threat gives "
                                      f"anyone rights on it"))
        elif acting:
            best = min(acting, key=lambda t: (EXPOSURE_ORDER[exposure(t, model)], -(t.cvss or 0)))
            # Only an elevation lets the actor erase the local record; a login with someone else's credentials,
            # or past the authentication, acts in a legitimate account's name ("Uses someone else's account",
            # slide 11).
            erase = sorted({t.ref for t in acting if t.kind == "vulnerability" and "E" in t.texts}, key=_natural)
            names = sorted({t.ref for t in acting if t.ref not in erase}, key=_natural)
            how = ([f"whoever gains rights through {_join(erase, 'or')} can also erase it"] if erase else []) + \
                ([f"whoever acts through {_join(names, 'or')} does so in a legitimate account's name"] if names else [])
            out.append(Trigger(hid, "logging", hid,
                               {"R": f"{hid} sends nothing to the log server (A-12): what is done on it is "
                                     f"recorded only there; " + "; ".join(how)},
                               best.sources, best.crossings, best.rules, cvss=best.cvss, basis=acting))
        else:
            out.append(Trigger(hid, "logging", hid, {"R": ""}, [], [], [], used=False,
                               reason="no listed threat lets anyone act on it, so there is no action to deny"))
    return out


# ===========================================================================
# 3. threats and screening
# ===========================================================================
def exposure(t: Trigger, model: Model) -> str:
    if INTERNET in t.sources:
        return "S1"
    if model.insider in t.sources:
        return "S2"
    if t.sources == ["local"]:
        return "local"
    return "internal"


@dataclass
class Threat:
    id: str
    element: str
    stride: str
    triggers: list[Trigger]
    model: Model

    @property
    def element_type(self) -> str:
        return self.model.element_type(self.element)

    @property
    def exposure(self) -> str:
        return min((exposure(t, self.model) for t in self.triggers), key=EXPOSURE_ORDER.get)

    @property
    def trust_boundary(self) -> str:
        found = sorted({c for t in self.triggers for c in t.crossings})
        return "; ".join(found)

    @property
    def likelihood(self) -> int:
        return max(t.level for t in self.triggers)

    @property
    def impact(self) -> int:
        m = self.model
        if self.element in m.hosts:
            return m.hosts[self.element]["criticality"]
        if self.element in m.flows:
            f = m.flows[self.element]
            return max(m.hosts[n]["criticality"] for n in (f["src"], f["dst"]) if n in m.hosts)
        return max(m.hosts[f["dst"]]["criticality"] for f in m.flows.values() if f["src"] == self.element)

    @property
    def severity(self) -> int:
        return self.likelihood * self.impact

    @property
    def max_cvss(self) -> float:
        return max((t.cvss or 0.0) for t in self.triggers)

    @property
    def goals(self) -> list[str]:
        out = []
        for g in self.model.goals:
            # Spoofing gives the access a goal needs; elevation serves only a goal that asks for root.
            wanted = {"confidentiality": "I", "integrity": "T", "availability": "D"}[g["property"]] + "S"
            wanted += "E" if g["privilege"] == "root" else ""
            if g["host"] == self.element and self.stride in wanted:
                out.append(g["id"])
        return out

    @property
    def description(self) -> str:
        name = self.model.element_name(self.element)
        head = f"{CATEGORY[self.stride]}, {self.element}" + (f" ({name})" if name != self.element else "")
        texts = list(dict.fromkeys(t.texts[self.stride] for t in self.triggers))
        return head + ": " + "; ".join(texts) + "."


def screen(model: Model, triggers: list[Trigger]) -> None:
    """Likelihood levels of the screening, an ordinal scale that ranks threats and is not a probability:
    3, from the internet (S1); 2, from the phished host of S2, or one step after the control of a host that is
    itself at level 3; 1, when more steps are needed or only a local user can trigger it.

    A host is controlled at the level of its best listed spoofing or elevation threat (the phished host of S2
    at level 2 from the start). Exploiting a vulnerability or a misconfiguration from a controlled host costs one
    level; using a trust relation of a controlled host costs none. Tampering with or reading an unencrypted flow
    needs a position on its path, which the file does not describe (it gives no links): the endpoint controlled
    at the higher level stands in for it.
    Repeated until no level changes; levels only grow and stop at 3, so this ends.
    """
    used = [t for t in triggers if t.used]
    for t in used:
        t.level = 3 if INTERNET in t.sources else 2 if model.insider in t.sources else 1
    changed = True
    while changed:
        changed = False
        held = {model.insider: 2} if model.insider else {}
        for t in used:
            if t.element in model.hosts and set(t.categories) & set(model.candidates(t.element)) & {"S", "E"}:
                held[t.element] = max(held.get(t.element, 0), t.level)
        for t in used:
            new = t.level
            if t.kind in ("vulnerability", "misconfiguration", "unauthenticated"):
                for s in t.sources:
                    host = t.element if s == "local" else s
                    if host in held and s != model.insider:
                        new = max(new, held[host] - 1)
            elif t.kind == "trust":
                new = max(new, held.get(t.sources[0], 1))
            elif t.kind == "flow" and t.sources == ["path"]:
                f = model.flows[t.element]
                new = max([new] + [held.get(n, 1) for n in (f["src"], f["dst"])])
            if t.basis:
                new = max(new, max(b.level for b in t.basis))
            new = max(1, min(3, new))
            if new != t.level:
                t.level, changed = new, True


def elicit(model: Model, cvss: dict[str, Cvss], cwes: dict[str, tuple]) -> tuple[list[Threat], list[Trigger],
                                                                                    list[dict]]:
    """Every trigger considered, the threats they make, and the candidates left out with their reason."""
    vulns = vulnerability_triggers(model, cvss, cwes)
    triggers = vulns + misconfiguration_triggers(model) + trust_triggers(model) + internet_triggers(model) \
        + flow_triggers(model) + authentication_triggers(model) + external_triggers(model, vulns)
    listed: dict[tuple[str, str], list[Trigger]] = defaultdict(list)
    for t in triggers:
        if t.used:
            for c in t.categories:
                if c in model.candidates(t.element):
                    listed[(t.element, c)].append(t)
    for t in logging_triggers(model, listed):
        triggers.append(t)
        if t.used:
            listed[(t.element, "R")].append(t)
    screen(model, triggers)

    threats, not_listed = [], []
    for element in model.elements():
        etype = model.element_type(element)
        for c in STRIDE:
            if c not in model.candidates(element):
                continue
            found = listed.get((element, c), [])
            if found:
                found.sort(key=lambda t: (-t.level, -(t.cvss or 0), t.kind, _natural(t.ref)))
                threats.append(Threat(f"TH-{len(threats) + 1:03d}", element, c, found, model))
            else:
                not_listed.append({"element": element, "element_type": etype, "stride": c,
                                   "property": PROPERTY[c], "reason": _why_not(model, element, c, triggers)})
    # A data store with no disclosure of its own may still have its records disclosed where a flow takes them.
    disclosed = {t.element: t.id for t in threats if t.stride == "I"}
    for row in not_listed:
        if row["element_type"] == "data store" and row["stride"] == "I":
            for fid, f in model.flows.items():
                other = f["dst"] if f["src"] == row["element"] else f["src"] if f["dst"] == row["element"] else ""
                if other in disclosed:
                    row["reason"] += (f"; its data reach {other} through {fid} ({f['data']}, {f['protocol']}), "
                                      f"where {disclosed[other]} lists the disclosure of "
                                      f"{_assets(model.hosts[other])}")
    return threats, triggers, not_listed


def _why_not(model: Model, element: str, c: str, triggers: list[Trigger]) -> str:
    """Why a candidate of STRIDE-per-Element is not listed: the rejected triggers, or what is missing."""
    reasons = [f"{t.ref}: {t.reason}" for t in triggers
               if t.element == element and not t.used and c in t.categories]
    if reasons:
        return "; ".join(dict.fromkeys(reasons))
    if element in model.hosts:
        h = model.hosts[element]
        weak = [v["cve"] for v in h["vulnerabilities"]] + [m["id"] for m in h["misconfigurations"]]
        have = f"its weaknesses ({_join(weak)}) do not give it" if weak else "it has no vulnerability or " \
            "misconfiguration"
        if c == "S":
            return f"{have}, and no trust relation leads to it"
        if c == "D":
            return f"{have}, and no internet host reaches it (flooding from inside is not listed)"
        if c == "E":
            return f"{have} (trust relations give spoofing, tampering and disclosure, not elevation)"
        return f"{have}, and no usable trust relation leads to it"
    return "no trigger in the data"


# ===========================================================================
# 4. export
# ===========================================================================
THREAT_FIELDS = ["id", "element", "stride", "property", "description", "trust_boundary", "element_type",
                 "category", "triggers", "exposure", "likelihood", "impact", "severity", "max_cvss", "goals"]
TRIGGER_FIELDS = ["element", "kind", "ref", "basis", "categories", "sources", "trust_boundary", "rules",
                  "requires", "cvss", "likelihood", "status", "threats", "reason"]


def threat_rows(threats: list[Threat]) -> list[dict]:
    return [{"id": t.id, "element": t.element, "stride": t.stride, "property": PROPERTY[t.stride],
             "description": t.description, "trust_boundary": t.trust_boundary, "element_type": t.element_type,
             "category": CATEGORY[t.stride], "triggers": " ".join(dict.fromkeys(x.ref for x in t.triggers)),
             "exposure": t.exposure, "likelihood": t.likelihood, "impact": t.impact, "severity": t.severity,
             "max_cvss": f"{t.max_cvss:.1f}" if t.max_cvss else "", "goals": " ".join(t.goals)}
            for t in threats]


def trigger_rows(triggers: list[Trigger], threats: list[Threat], model: Model) -> list[dict]:
    by_trigger = defaultdict(list)
    for th in threats:
        for t in th.triggers:
            by_trigger[id(t)].append(th.id)
    rows = []
    for t in triggers:
        rows.append({"element": t.element, "kind": t.kind, "ref": t.ref,
                     "basis": " ".join(dict.fromkeys(b.ref for b in t.basis)),
                     "categories": " ".join(c for c in STRIDE if c in t.categories),
                     "sources": " ".join(t.sources), "trust_boundary": "; ".join(t.crossings),
                     "rules": " ".join(t.rules), "requires": t.requires,
                     "cvss": f"{t.cvss:.1f}" if t.cvss else "", "likelihood": t.level if t.used else "",
                     "status": "used" if t.used else "rejected", "threats": " ".join(by_trigger[id(t)]),
                     "reason": t.reason})
    order = {e: i for i, e in enumerate(model.elements())}
    rows.sort(key=lambda r: (order[r["element"]], r["kind"], _natural(r["ref"]), r["categories"]))
    return rows


def matrix_rows(model: Model, threats: list[Threat], not_listed: list[dict]) -> list[dict]:
    cell = {(t.element, t.stride): t.id for t in threats}
    rows = []
    for e in model.elements():
        etype = model.element_type(e)
        row = {"element": e, "element_type": etype}
        for c in STRIDE:
            row[c] = cell.get((e, c), "-" if c in model.candidates(e) else "")
        rows.append(row)
    return rows


def summary(model: Model, threats: list[Threat], triggers: list[Trigger], not_listed: list[dict]) -> dict:
    per_cat = {c: sum(t.stride == c for t in threats) for c in STRIDE}
    per_type = {e: sum(t.element_type == e for t in threats) for e in ELEMENT_ORDER}
    elements = model.elements()
    with_threat = {t.element for t in threats}
    candidates = sum(len(model.candidates(e)) for e in elements)
    used = [t for t in triggers if t.used]
    return {
        "Elements": len(elements),
        "ElementsWithThreat": len(with_threat),
        "ElementsWithout": len(elements) - len(with_threat),
        "Candidates": candidates,
        "Threats": len(threats),
        "NotListed": len(not_listed),
        "Triggers": len(triggers),
        "TriggersUsed": len(used),
        "TriggersRejected": len(triggers) - len(used),
        **{f"Cat{c}": n for c, n in per_cat.items()},
        **{"Type" + "".join(w.title() for w in e.split()): n for e, n in per_type.items()},
        "ExposureSOne": sum(t.exposure == "S1" for t in threats),
        "ExposureSTwo": sum(t.exposure == "S2" for t in threats),
        "ExposureInternal": sum(t.exposure == "internal" for t in threats),
        "ExposureLocal": sum(t.exposure == "local" for t in threats),
        "GoalThreats": sum(bool(t.goals) for t in threats),
        "VulnInstances": sum(len(h["vulnerabilities"]) for h in model.hosts.values()),
        "VulnInstancesUsed": len({(t.element, t.ref) for t in used if t.kind == "vulnerability"}),
        "VulnInstancesRejected": len({(t.element, t.ref) for t in triggers
                                      if t.kind == "vulnerability" and not t.used}),
        "TrustUsed": len({t.ref for t in used if t.kind == "trust"}),
        "TrustRejected": len({t.ref for t in triggers if t.kind == "trust" and not t.used}),
        "TrustTotal": len(model.trusts),
        "MisconfUsed": len({t.ref for t in used if t.kind == "misconfiguration"}),
        "MisconfRejected": len({t.ref for t in triggers if t.kind == "misconfiguration" and not t.used}),
        "MisconfTotal": sum(len(h["misconfigurations"]) for h in model.hosts.values()),
        "FlowsUnencrypted": sum(f["protocol"] in UNENCRYPTED for f in model.flows.values()),
        "FlowsEncrypted": sum(f["protocol"] in ENCRYPTED for f in model.flows.values()),
        "HostsCentrallyLogged": sum(bool(model.centrally_logged(h)) for h in model.hosts),
        "SeverityMax": max(t.severity for t in threats),
        "SeverityMaxCount": sum(t.severity == max(x.severity for x in threats) for t in threats),
        "TopSeverity": TOP_SEVERITY,
        "TopElements": sum(r["severity"] >= TOP_SEVERITY for r in element_ranking(model, threats)),
        "RejectedItems": len({(t.element, t.ref) for t in triggers if not t.used and (
            t.kind in ("vulnerability", "misconfiguration", "trust") or (t.kind == "flow" and "T" in t.texts))}),
        "CheckEveryCategory": int(all(per_cat.values())),
    }


def _tex(value) -> str:
    esc = {"&": r"\&", "%": r"\%", "$": r"\$", "#": r"\#", "_": r"\_", "{": r"\{", "}": r"\}",
           "~": r"\textasciitilde{}", "^": r"\textasciicircum{}", "\\": r"\textbackslash{}"}
    text = "".join(esc.get(ch, ch) for ch in str(value))
    return text.replace("->", r"$\rightarrow$")


def _tex_ids(value) -> str:
    """Escaped text in which an identifier with hyphens (a CVE) is never broken across lines."""
    return re.sub(r"(CVE-\d{4}-\d+)", r"\\mbox{\1}", _tex(value))


def five_threats(threats: list[Threat]) -> list[Threat]:
    """The threats of FIVE; an error if one is no longer listed, so that the report never discusses a lost one."""
    by_pair = {(t.element, t.stride): t for t in threats}
    missing = [f"{e} {c}" for e, c in FIVE if (e, c) not in by_pair]
    if missing:
        raise StrideError(f"a threat that the report discusses is no longer listed: {', '.join(missing)}")
    return [by_pair[pair] for pair in FIVE]


def write_report_fragments(outdir: Path, model: Model, threats: list[Threat], numbers: dict) -> None:
    """report.tex for section 4: the numbers as macros \\tTwo<Name>, each table as a macro \\tTwoTable<Name>."""
    lines = ["% Generated by script/stride.py: do not edit."]
    lines += [f"\\newcommand{{\\tTwo{k}}}{{{v}}}" for k, v in numbers.items()]
    report_tex = "\n".join(lines) + "\n"
    tables = {}

    # The element x category matrix: the threat ids, "--" for a candidate not listed, blank if no candidate.
    rows = []
    for r in matrix_rows(model, threats, []):
        cells = [r[c].removeprefix("TH-") if r[c].startswith("TH-") else ("--" if r[c] == "-" else "")
                 for c in STRIDE]
        name = model.element_name(r["element"]) if r["element"] in model.hosts else ""
        rows.append(" & ".join([_tex(r["element"]), _tex(name)] + cells) + r" \\")
    body = "\n".join(rows)
    tables["Matrix"] = (
        "% Generated by script/stride.py: do not edit.\n"
        "\\begin{tabular}{@{}llcccccc@{}}\n\\toprule\nElement & Name & S & T & R & I & D & E \\\\\n\\midrule\n"
        + body + "\n\\bottomrule\n\\end{tabular}\n")

    counts = []
    for etype in ELEMENT_ORDER:
        n_el = sum(model.element_type(e) == etype for e in model.elements())
        cells = []
        for c in STRIDE:
            if any(c in model.candidates(e) for e in model.elements() if model.element_type(e) == etype):
                cells.append(str(sum(t.element_type == etype and t.stride == c for t in threats)))
            else:
                cells.append("")
        total = sum(t.element_type == etype for t in threats)
        counts.append(" & ".join([etype.capitalize() + f" ({n_el})"] + cells + [str(total)]) + r" \\")
    totals = [str(sum(t.stride == c for t in threats)) for c in STRIDE]
    tables["Counts"] = (
        "% Generated by script/stride.py: do not edit.\n"
        "\\begin{tabular}{@{}lrrrrrrr@{}}\n\\toprule\nElements & S & T & R & I & D & E & Threats \\\\\n"
        "\\midrule\n" + "\n".join(counts) + "\n\\midrule\nAll & " + " & ".join(totals)
        + f" & {len(threats)} \\\\\n\\bottomrule\n\\end{{tabular}}\n")

    top = []
    for row in (r for r in element_ranking(model, threats) if r["severity"] >= TOP_SEVERITY):
        top.append(" & ".join([_tex(row["element"]), _tex(row["name"]), row["categories"], _tex(row["exposure"]),
                               str(row["likelihood"]), str(row["impact"]), str(row["severity"]),
                               _tex(row["goals"] or "--"), _tex_ids(row["triggers"])]) + r" \\")
    tables["Top"] = (
        "% Generated by script/stride.py: do not edit.\n"
        "\\begin{tabular}{@{}llllccc>{\\raggedright\\arraybackslash}p{0.9cm}"
        ">{\\raggedright\\arraybackslash}p{4.2cm}@{}}\n\\toprule\n"
        "Element & Name & Categories & Exposure & L & Crit. & Severity & Goals & Triggers \\\\\n\\midrule\n"
        + "\n".join(top) + "\n\\bottomrule\n\\end{tabular}\n")

    # The five threats that section 4 discusses, as rows of the threat table with the statement's columns (p. 7);
    # a threat with several triggers shows its first, and threats.csv has them all.
    words = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six"}
    five = []
    for t in five_threats(threats):
        e, c = t.element, t.stride
        texts = list(dict.fromkeys(x.texts[c] for x in t.triggers))
        more = len(texts) - 1
        text = texts[0][:1].upper() + texts[0][1:] + (
            f" (and {words.get(more, more)} more trigger{'s' if more > 1 else ''})" if more else "")
        five.append(" & ".join([t.id, _tex(e), CATEGORY[c], PROPERTY[c], _tex_ids(text), _tex(t.trust_boundary)])
                    + r" \\")
    tables["Five"] = (
        "% Generated by script/stride.py: do not edit.\n"
        "\\begin{tabularx}{\\textwidth}{@{}ll>{\\raggedright\\arraybackslash}p{1.7cm}"
        ">{\\raggedright\\arraybackslash}p{2.1cm}>{\\raggedright\\arraybackslash}X"
        ">{\\raggedright\\arraybackslash}p{2.5cm}@{}}\n\\toprule\n"
        "Id & Element & Category & Property & Description & Trust boundary crossed \\\\\n\\midrule\n"
        + "\n\\addlinespace\n".join(five) + "\n\\bottomrule\n\\end{tabularx}\n")
    report_tex += "".join(f"\\newcommand{{\\tTwoTable{name}}}{{%\n{table}}}\n" for name, table in tables.items())
    (outdir / "report.tex").write_text(report_tex, encoding="utf-8", newline="\n")


TOP_SEVERITY = 8               # the elements whose most severe threat reaches this severity
# The five threats that report section 4 discusses as the most severe, by element and category: a judgement made
# in the report, from the screening and from what each threat opens to an attacker. Their ids follow from the run.
FIVE = (("ext-employee", "S"), ("H01", "E"), ("H13", "E"), ("H20", "I"), ("H26", "S"))


def element_ranking(model: Model, threats: list[Threat]) -> list[dict]:
    """The elements by their most severe threat: its severity, the categories that reach it, their triggers."""
    out = []
    for e in model.elements():
        mine = [t for t in threats if t.element == e]
        if not mine:
            continue
        worst = max(t.severity for t in mine)
        lead = sorted((t for t in mine if t.severity == worst), key=rank_key)
        out.append({"element": e, "name": model.element_name(e) if e not in model.externals else "",
                    "categories": "".join(c for c in STRIDE if any(t.stride == c for t in lead)),
                    "exposure": lead[0].exposure, "likelihood": lead[0].likelihood, "impact": lead[0].impact,
                    "severity": worst, "goals": " ".join(sorted({g for t in mine for g in t.goals})),
                    "triggers": ", ".join(dict.fromkeys(x.ref for t in lead for x in t.triggers)),
                    "cvss": max(t.max_cvss for t in lead)})
    return sorted(out, key=lambda r: (-r["severity"], not r["goals"], -r["cvss"], _natural(r["element"])))


def rank_key(t: Threat) -> tuple:
    """Screening order: severity, then a threat to an attacker goal, then the CVSS score, then the id."""
    return (-t.severity, not t.goals, -t.max_cvss, _natural(t.id))


def _write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def write_outputs(outdir: Path, model: Model, threats: list[Threat], triggers: list[Trigger],
                  not_listed: list[dict]) -> dict:
    five_threats(threats)                     # checked before anything is written
    outdir.mkdir(parents=True, exist_ok=True)
    _write_csv(outdir / "threats.csv", threat_rows(threats), THREAT_FIELDS)
    _write_csv(outdir / "triggers.csv", trigger_rows(triggers, threats, model), TRIGGER_FIELDS)
    _write_csv(outdir / "not_listed.csv", not_listed, ["element", "element_type", "stride", "property", "reason"])
    numbers = summary(model, threats, triggers, not_listed)
    (outdir / "summary.json").write_text(
        json.dumps(numbers, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    write_report_fragments(outdir, model, threats, numbers)
    return numbers


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="STRIDE, Task 2: threat elicitation per DFD element")
    ap.add_argument("--outdir", default=str(OUTDIR), help=argparse.SUPPRESS)      # used by the tests
    args = ap.parse_args(argv)
    try:
        model = load_model()
        cvss = load_cvss()
        cwes = load_cwes({v["cve"] for h in model.hosts.values() for v in h["vulnerabilities"]})
        threats, triggers, not_listed = elicit(model, cvss, cwes)
    except StrideError as exc:
        print("ERROR -", exc)
        return 1
    n_el = len(model.elements())
    print(f"[1/5] ELEMENTS    {n_el}: {len(model.externals)} external entities, "
          f"{sum(h['dfd_type'] == 'process' for h in model.hosts.values())} processes, "
          f"{sum(h['dfd_type'] == 'data store' for h in model.hosts.values())} data stores, "
          f"{len(model.flows)} data flows")
    print(f"[2/5] CANDIDATES  {len(threats) + len(not_listed)} (element, category) pairs of STRIDE-per-Element")
    print(f"[3/5] TRIGGERS    {sum(t.used for t in triggers)} used, {sum(not t.used for t in triggers)} rejected")
    out = Path(args.outdir)
    try:
        numbers = write_outputs(out, model, threats, triggers, not_listed)
    except StrideError as exc:
        print("ERROR -", exc)
        return 1
    print(f"[4/5] THREATS     {numbers['Threats']} listed on {numbers['ElementsWithThreat']} elements; "
          f"{numbers['NotListed']} candidates not listed, each with its reason")
    print(f"[5/5] EXPORT      {out.relative_to(ROOT) if out.is_relative_to(ROOT) else out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
