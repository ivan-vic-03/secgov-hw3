"""Task 2: STRIDE lists a threat only where the data trigger it, explains every candidate it leaves out, and
writes the files of output/task2/ that the other tasks and the report read."""

import csv
import filecmp
import json
import os
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "script"))

import stride
from stride import (
    CATEGORY,
    PER_ELEMENT,
    PROPERTY,
    STRIDE,
    Cvss,
    StrideError,
    cve_categories,
    elicit,
    load_cvss,
    load_cwes,
    load_model,
)

MODEL = json.loads((ROOT / "output" / "task1" / "model.json").read_text(encoding="utf-8"))
HOSTS = {h["id"]: h for h in MODEL["hosts"]}


def rows(folder: Path, name: str) -> list[dict]:
    with (folder / name).open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


@pytest.fixture(scope="module")
def fresh(tmp_path_factory):
    out = tmp_path_factory.mktemp("task2")
    assert stride.main(["--outdir", str(out)]) == 0
    return out


@pytest.fixture(scope="module")
def result():
    model = load_model()
    cvss = load_cvss()
    cwes = load_cwes({v["cve"] for h in model.hosts.values() for v in h["vulnerabilities"]})
    threats, triggers, not_listed = elicit(model, cvss, cwes)
    return model, threats, triggers, not_listed


# ---------------------------------------------------------------------------
# output/task2/: written by the script, up to date, the same at every run
# ---------------------------------------------------------------------------
def test_committed_outputs_are_up_to_date(fresh):
    generated = sorted(str(p.relative_to(fresh)) for p in fresh.rglob("*") if p.is_file())
    assert {"threats.csv", "triggers.csv", "not_listed.csv", "summary.json"} <= set(generated)
    for name in generated:
        assert filecmp.cmp(fresh / name, ROOT / "output" / "task2" / name, shallow=False), \
            f"output/task2/{name} is stale: run `uv run script/stride.py`"


@pytest.mark.parametrize("seed", ["0", "4242"])
def test_same_input_same_output(fresh, tmp_path, seed):
    """A fresh interpreter with another hash seed writes the same files."""
    done = subprocess.run([sys.executable, str(ROOT / "script" / "stride.py"), "--outdir", str(tmp_path)],
                          env=dict(os.environ, PYTHONHASHSEED=seed), capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    for p in fresh.rglob("*"):
        if p.is_file():
            assert filecmp.cmp(p, tmp_path / p.relative_to(fresh), shallow=False), p.name


# The interface of Task 2: the columns that Task 5 and the report read.
INTERFACE_COLUMNS = {
    "threats.csv": ["id", "element", "stride", "property", "description", "trust_boundary", "element_type",
                    "category", "triggers", "exposure", "likelihood", "impact", "severity", "max_cvss", "goals"],
    "triggers.csv": ["element", "kind", "ref", "basis", "categories", "sources", "trust_boundary", "rules",
                     "requires", "cvss", "likelihood", "status", "threats", "reason"],
    "not_listed.csv": ["element", "element_type", "stride", "property", "reason"],
}


@pytest.mark.parametrize("name, fields", [
    ("threats.csv", stride.THREAT_FIELDS),
    ("triggers.csv", stride.TRIGGER_FIELDS),
    ("not_listed.csv", ["element", "element_type", "stride", "property", "reason"]),
])
def test_files_have_the_interface_columns(fresh, name, fields):
    header = (fresh / name).read_text(encoding="utf-8").splitlines()[0].split(",")
    assert header == fields == INTERFACE_COLUMNS[name]
    if name == "threats.csv":                  # the statement's columns first (p. 7)
        assert header[:6] == ["id", "element", "stride", "property", "description", "trust_boundary"]


def test_ids_are_unique_and_in_order(fresh):
    ids = [r["id"] for r in rows(fresh, "threats.csv")]
    assert ids == [f"TH-{i:03d}" for i in range(1, len(ids) + 1)]


def test_numbers_of_the_report_match_the_files(fresh):
    summary = json.loads((fresh / "summary.json").read_text(encoding="utf-8"))
    threats = rows(fresh, "threats.csv")
    assert summary["Threats"] == len(threats)
    assert summary["NotListed"] == len(rows(fresh, "not_listed.csv"))
    for c in STRIDE:
        assert summary[f"Cat{c}"] == sum(r["stride"] == c for r in threats)
    macros = (fresh / "report.tex").read_text(encoding="utf-8")
    for key, value in summary.items():
        assert f"\\newcommand{{\\tTwo{key}}}{{{value}}}" in macros
        assert re.fullmatch(r"[A-Za-z]+", key), key          # a LaTeX macro name has letters only


# ---------------------------------------------------------------------------
# STRIDE-per-Element and the checks of "Check your STRIDE-driven model" (the STRIDE deck, slide 29)
# ---------------------------------------------------------------------------
def test_categories_follow_stride_per_element(result):
    model, threats, _, _ = result
    for t in threats:
        assert t.stride in model.candidates(t.element), (t.id, t.element, t.stride)
    # A-08: the database hosts are data stores that run code, and so also candidates for spoofing and elevation.
    assert {e: model.candidates(e) for e in ("H20", "H21", "H22")} == dict.fromkeys(("H20", "H21", "H22"), "STRIDE")
    assert (model.candidates("ext-customer"), model.candidates("H01"), model.candidates("F1")) == (
        PER_ELEMENT["external entity"], PER_ELEMENT["process"], PER_ELEMENT["data flow"])


def test_property_of_each_category(fresh):
    expected = {"S": "authentication", "T": "integrity", "R": "non-repudiation", "I": "confidentiality",
                "D": "availability", "E": "authorisation"}
    for r in rows(fresh, "threats.csv"):
        assert r["property"] == expected[r["stride"]] == PROPERTY[r["stride"]]
        assert r["category"] == CATEGORY[r["stride"]]


def test_every_candidate_is_listed_or_explained_once(result):
    model, threats, _, not_listed = result
    seen = [(t.element, t.stride) for t in threats] + [(r["element"], r["stride"]) for r in not_listed]
    expected = [(e, c) for e in model.elements() for c in STRIDE if c in model.candidates(e)]
    assert sorted(seen) == sorted(expected)
    assert all(r["reason"].strip() for r in not_listed)


def test_check_1_every_category_has_a_threat(result):
    _, threats, _, _ = result
    assert {t.stride for t in threats} == set(STRIDE)


def test_every_element_without_a_threat_has_its_reasons(result):
    model, threats, _, not_listed = result
    with_threat = {t.element for t in threats}
    for e in model.elements():
        if e not in with_threat:
            mine = [r for r in not_listed if r["element"] == e]
            assert len(mine) == len(model.candidates(e)), e


def test_every_element_of_the_dfd_is_analysed(result):
    model, _, _, _ = result
    elements = set(model.elements())
    assert elements == set(HOSTS) | {e["id"] for e in MODEL["external_entities"]} | \
        {f["flow"] for f in MODEL["data_flows"]}
    assert len(elements) == 27 + 3 + 10


# ---------------------------------------------------------------------------
# every trigger exists in the data
# ---------------------------------------------------------------------------
def test_triggers_refer_to_the_data(fresh):
    trusts = {t["id"]: t for t in MODEL["trust_relations"]}
    flows = {f["flow"] for f in MODEL["data_flows"]}
    rules = {r["id"] for r in MODEL["firewall_rules"]}
    for r in rows(fresh, "triggers.csv"):
        if r["kind"] == "vulnerability":
            assert r["ref"] in {v["cve"] for v in HOSTS[r["element"]]["vulnerabilities"]}
        elif r["kind"] == "misconfiguration":
            assert r["ref"] in {m["id"] for m in HOSTS[r["element"]]["misconfigurations"]}
        elif r["kind"] == "trust":
            assert trusts[r["ref"]]["to_host"] == r["element"]
        elif r["kind"] == "flow":
            assert r["ref"] in flows
        assert set(r["rules"].split()) <= rules
        assert r["status"] in ("used", "rejected")
        assert (r["status"] == "rejected") == bool(r["reason"])


def test_a_threat_rests_only_on_used_triggers(fresh):
    listed = {r["id"] for r in rows(fresh, "threats.csv")}
    for r in rows(fresh, "triggers.csv"):
        if r["status"] == "rejected":
            assert r["threats"] == ""
        for tid in r["threats"].split():
            assert tid in listed


def test_remote_sources_are_the_permitted_connections(result):
    model, _, triggers, _ = result
    for t in triggers:
        if t.kind != "vulnerability" or not t.used or t.sources == ["local"]:
            continue
        host = HOSTS[t.element]
        port = next(s["port"] for s in host["services"]
                    if s["name"] == next(v["service"] for v in host["vulnerabilities"] if v["cve"] == t.ref))
        allowed = {r["src"] for r in MODEL["reachability"]
                   if r["dst"] == t.element and r["port"] == port and r["service_reachable"]}
        assert set(t.sources) - {model.insider} <= allowed <= set(t.sources), (t.element, t.ref)


def test_local_vulnerabilities_have_no_remote_source(result):
    model, _, triggers, _ = result
    for t in triggers:
        if t.kind == "vulnerability" and "none (local)" in t.crossings:
            assert t.sources in (["local"], [model.insider]), (t.element, t.ref)
            assert HOSTS[t.element]["accounts"], t.element            # someone can log in on the host


# ---------------------------------------------------------------------------
# what cannot occur in this network is not listed (statement, p. 7)
# ---------------------------------------------------------------------------
def by_element(fresh, name="threats.csv") -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for r in rows(fresh, name):
        out.setdefault(r["element"], set()).add(r["stride"])
    return out


def test_the_patched_hr_database_has_no_threat(fresh):
    assert "H22" not in by_element(fresh)                      # the statement's "distractor" (p. 3)
    reason = next(r["reason"] for r in rows(fresh, "not_listed.csv")
                  if r["element"] == "H22" and r["stride"] == "I")
    assert "H18" in reason and "F7" in reason                  # its backups are exposed where they are kept


@pytest.mark.parametrize("host", ["H12", "H23", "H24"])
def test_hosts_that_no_connection_reaches_have_no_threat(fresh, host):
    assert host not in by_element(fresh)
    assert all("no permitted connection" in r["reason"] or "no listed threat" in r["reason"]
               or "do not give it" in r["reason"] for r in rows(fresh, "not_listed.csv") if r["element"] == host)


def test_a_trust_relation_is_used_from_the_hosts_that_reach_its_target(fresh):
    trust = {r["ref"]: r for r in rows(fresh, "triggers.csv") if r["kind"] == "trust"}
    assert {k: r["status"] for k, r in trust.items()} == dict.fromkeys([f"T{i}" for i in range(1, 10)], "used")
    # A-14: the holders of T4, T7 and T8 have no permitted connection to the target; the credential is used from
    # the hosts that reach the target's service, as in Task 4. Whoever uses it must still control the holder.
    assert {k: (trust[k]["sources"], trust[k]["rules"]) for k in ("T4", "T7", "T8")} == {
        "T4": ("H16", "R7 R12"), "T7": ("H13", "R12"), "T8": ("H13", "R15")}
    h20 = next(r for r in rows(fresh, "threats.csv") if (r["element"], r["stride"]) == ("H20", "S"))
    assert "(T2) to log in to H20 as user (H26 reaches it on port 22)" in h20["description"]   # SSH, not MySQL


def test_tampering_and_disclosure_only_on_unencrypted_flows(fresh):
    flows = {f["flow"]: f for f in MODEL["data_flows"]}
    listed = by_element(fresh)
    for fid, f in flows.items():
        clear = f["protocol"] in ("HTTP", "FTP", "MySQL", "PostgreSQL")   # A-11
        assert ({"T", "I"} <= listed.get(fid, set())) == clear, fid
        assert ("T" in listed.get(fid, set())) == clear, fid


def test_denial_of_service_on_flows_only_from_the_internet(fresh):
    flows = {f["flow"]: f for f in MODEL["data_flows"]}
    listed = by_element(fresh)
    for fid, f in flows.items():
        assert ("D" in listed.get(fid, set())) == (f["src_zone"] == "internet"), fid


def test_servers_that_log_centrally_have_repudiation_only_from_an_elevation(fresh):
    # R19 sends their logs to H19: the record kept there stays, but whoever gains rights on the host controls
    # what it sends from then on. The repudiation rests on the elevation, and goes with it.
    logging = {r["element"]: r for r in rows(fresh, "triggers.csv") if r["kind"] == "logging" and r["status"] == "used"}
    elevations = defaultdict(set)
    for r in rows(fresh, "triggers.csv"):
        if r["kind"] == "vulnerability" and r["status"] == "used" and "E" in r["categories"].split():
            elevations[r["element"]].add(r["ref"])
    for h in ("H13", "H14", "H15", "H16", "H17", "H18"):
        assert set(logging[h]["basis"].split()) == elevations[h], h
    assert "R" in by_element(fresh)["H19"]                       # whose own integrity Log4Shell breaks


def test_exposure_and_screening_levels(fresh):
    for r in rows(fresh, "threats.csv"):
        assert r["exposure"] in ("S1", "S2", "internal", "local")
        assert int(r["likelihood"]) in (1, 2, 3)
        assert int(r["severity"]) == int(r["likelihood"]) * int(r["impact"])
        if r["exposure"] == "S1":
            assert r["likelihood"] == "3"


# ---------------------------------------------------------------------------
# the rule for vulnerabilities: CVSS impacts and CWEs
# ---------------------------------------------------------------------------
def v3(vector: str) -> Cvss:
    return Cvss.parse("CVE-0000-0000", "3.1", "CVSS:3.1/" + vector, "5.0")


@pytest.mark.parametrize("vector, cwes, expected", [
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", (), "I"),           # a file read, e.g. a path traversal
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", (), "I"),           # a user enumeration
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", (), "TIDE"),        # remote code execution
    ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", (), "TIDE"),        # local privilege escalation
    ("AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", (), "TID"),         # needs high privileges already
    ("AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:N", (), "IE"),          # an impact beyond the component
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", (), "D"),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", ("CWE-287",), "STI"),
])
def test_categories_of_a_vulnerability(vector, cwes, expected):
    assert "".join(c for c in STRIDE if c in cve_categories(v3(vector), cwes)) == expected


def test_version_2_vectors():
    partial = Cvss.parse("CVE-2012-2122", "2.0", "AV:N/AC:H/Au:N/C:P/I:P/A:P", "5.1")
    complete = Cvss.parse("CVE-0000-0001", "2.0", "AV:N/AC:L/Au:N/C:C/I:C/A:C", "10.0")
    assert "".join(c for c in STRIDE if c in cve_categories(partial, ("CWE-287",))) == "STID"
    assert "".join(c for c in STRIDE if c in cve_categories(complete, ())) == "TIDE"


def test_the_database_hosts_run_code_so_their_spoofing_and_elevation_are_listed(fresh):
    # A-08: H20-H22 are data stores in the DFD, but they run their DBMS, kernel and SSH. The MySQL bypass
    # (CWE-287) and the logins with someone else's key or credentials are spoofing; the local exploits, elevation.
    trig = next(r for r in rows(fresh, "triggers.csv") if r["ref"] == "CVE-2012-2122")
    assert trig["categories"] == "S T I D"
    listed = by_element(fresh)
    assert listed["H20"] == set("STRIDE") and {"S", "E"} <= listed["H21"]
    assert not {"S", "E"} & listed.get("H22", set())              # nothing in the data triggers them
    refs = {(r["element"], r["stride"]): r["triggers"] for r in rows(fresh, "threats.csv")}
    assert set(refs[("H20", "S")].split()) == {"CVE-2012-2122", "T2", "T9"}
    assert (refs[("H20", "E")], refs[("H21", "E")]) == ("CVE-2016-5195", "CVE-2021-4034")


# ---------------------------------------------------------------------------
# errors are explicit
# ---------------------------------------------------------------------------
def test_a_cve_without_a_vector_stops_the_script(result):
    model = load_model()
    cvss = load_cvss()
    del cvss["CVE-2021-44228"]
    with pytest.raises(StrideError, match="CVE-2021-44228"):
        elicit(model, cvss, load_cwes({v["cve"] for h in model.hosts.values() for v in h["vulnerabilities"]}))


def test_an_unknown_protocol_stops_the_script():
    model = load_model()
    model.flows["F2"] = dict(model.flows["F2"], protocol="Telnet")
    cvss = load_cvss()
    with pytest.raises(StrideError, match="Telnet"):
        elicit(model, cvss, load_cwes({v["cve"] for h in model.hosts.values() for v in h["vulnerabilities"]}))


def test_a_malformed_vector_is_reported():
    with pytest.raises(StrideError, match="lacks"):
        Cvss.parse("CVE-0000-0002", "3.1", "CVSS:3.1/AV:N/AC:L", "1.0")


# ---------------------------------------------------------------------------
# the triggers that are not vulnerabilities, the screening and the goals (pinned on this network)
# ---------------------------------------------------------------------------
def threat(fresh, element, category) -> dict:
    return next(r for r in rows(fresh, "threats.csv") if r["element"] == element and r["stride"] == category)


def test_every_reference_of_every_kind_exists(fresh):
    hosts = set(HOSTS)
    rules = {r["id"] for r in MODEL["firewall_rules"]}
    flows = {f["flow"]: f for f in MODEL["data_flows"]}
    cves = {v["cve"] for h in HOSTS.values() for v in h["vulnerabilities"]}
    triggers = rows(fresh, "triggers.csv")
    used = {r["ref"] for r in triggers if r["status"] == "used"}
    for r in triggers:
        if r["kind"] == "internet":
            assert r["ref"] in flows or set(r["ref"].split()) <= rules, r
        elif r["kind"] == "credentials":
            assert r["ref"] in cves or r["ref"] in flows, r
        elif r["kind"] == "logging":
            assert r["ref"] in hosts, r
        for b in r["basis"].split():
            assert b in used, (r, b)               # what a derived trigger rests on is itself a used trigger


def test_what_a_derived_trigger_rests_on(fresh):
    for r in rows(fresh, "triggers.csv"):
        if r["status"] == "used" and r["kind"] in ("logging", "credentials"):
            assert r["basis"], r
        if r["kind"] in ("vulnerability", "misconfiguration", "trust", "flow", "internet", "unauthenticated"):
            assert r["basis"] == "", r
    log = next(r for r in rows(fresh, "triggers.csv") if r["element"] == "H01" and r["kind"] == "logging")
    assert log["basis"] == "CVE-2021-41773"                       # removed with the patch M01


def test_external_entities(fresh):
    listed = by_element(fresh)
    assert listed["ext-customer"] == {"S", "R"}
    assert listed["ext-employee"] == {"S", "R"}
    assert listed["ext-partner"] == {"S", "R"}
    kinds = {(r["element"], r["kind"], r["ref"]) for r in rows(fresh, "triggers.csv")
             if r["status"] == "used" and "S" in r["categories"].split()}
    assert ("ext-partner", "flow", "F8") in kinds                 # FTP across the internet (A-11)
    assert ("ext-employee", "credentials", "CVE-2019-11510") in kinds    # vpn-credentials on H04
    # HTTP and HTTPS have no login of their own, and the file states none (A-11): the customer (F1) and the
    # processes that send over plain HTTP (F2, F10) can be impersonated by whoever reaches the receiving service.
    unauth = {(r["element"], r["ref"]) for r in rows(fresh, "triggers.csv") if r["kind"] == "unauthenticated"}
    assert unauth == {("ext-customer", "F1"), ("H01", "F2"), ("H19", "F10")}


def test_flooding_without_a_vulnerability_only_from_the_internet(fresh):
    listed = by_element(fresh)
    assert listed["H02"] == {"D"} and listed["H06"] == {"D"}      # public DNS and reverse proxy: no CVE
    assert "H22" not in listed                                    # reachable from inside only


def test_screening_levels(fresh):
    expected = {("F2", "T"): ("internal", "3"),                   # its path, at the level of H01 (internet)
                ("H18", "S"): ("internal", "2"),                  # T1 from H26, which the insider reaches
                ("H21", "I"): ("internal", "2"),                  # T3 from H18
                ("H19", "R"): ("internal", "1"),                  # one exploit after a server is controlled
                ("H13", "E"): ("S2", "2"),
                ("H04", "E"): ("S1", "3"),
                ("H09", "E"): ("local", "1")}
    for (element, category), (exposure, level) in expected.items():
        r = threat(fresh, element, category)
        assert (r["exposure"], r["likelihood"]) == (exposure, level), (element, category)


def test_goals(fresh):
    goals = {(r["element"], r["stride"]): r["goals"] for r in rows(fresh, "threats.csv") if r["goals"]}
    assert goals == {("H13", "S"): "G2", ("H13", "T"): "G2", ("H13", "E"): "G2", ("H20", "S"): "G1",
                     ("H20", "I"): "G1", ("H20", "E"): "G1", ("H21", "S"): "G3", ("H21", "I"): "G3"}
    # G3 asks for a user on H21: the elevation there (H21, E) does not serve it.


def test_a_misconfiguration_on_a_database_host_gives_spoofing_tampering_and_disclosure():
    model = load_model()
    host = model.hosts["H20"]
    host["misconfigurations"] = [{"id": "MC9", "description": "Default password", "service": "mysql",
                                  "grants": "user"}]
    trigger = next(t for t in stride.misconfiguration_triggers(model) if t.ref == "MC9")
    assert trigger.used and set(trigger.categories) == {"S", "T", "I"}
    cvss = load_cvss()
    threats, _, _ = elicit(model, cvss, load_cwes(set(cvss)))
    from_mc9 = {(t.element, t.stride) for t in threats if any(x.ref == "MC9" for x in t.triggers)}
    assert from_mc9 == {("H20", "S"), ("H20", "T"), ("H20", "I")}   # the host runs code (A-08)


def test_a_flow_without_a_clear_boundary_flag_stops_the_script():
    doc = json.loads((ROOT / "output" / "task1" / "model.json").read_text(encoding="utf-8"))
    doc["data_flows"][0]["crosses_boundary"] = True
    with pytest.raises(StrideError, match="crosses_boundary"):
        stride.Model(doc)


def test_a_model_without_a_log_server_stops_the_script():
    doc = json.loads((ROOT / "output" / "task1" / "model.json").read_text(encoding="utf-8"))
    for h in doc["hosts"]:
        h["data_assets"] = [a for a in h["data_assets"] if not stride.LOG_ASSET.search(a)]
    with pytest.raises(StrideError, match="central logs"):
        stride.Model(doc)


def test_credentials_are_secrets_that_authenticate_someone():
    for asset in ("vpn-credentials", "db-credentials", "ssh-keys", "deploy-keys", "password-hashes",
                  "domain-admin-credentials-cached"):
        assert stride.CREDENTIAL_ASSET.search(asset), asset
    assert not stride.CREDENTIAL_ASSET.search("payment-tokens")


@pytest.mark.parametrize("vector, score, message", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A", "9.8", "malformed"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:X/I:H/A:H", "9.8", "unknown value"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "high", "not a number"),
])
def test_bad_vectors_and_scores_are_reported(vector, score, message):
    with pytest.raises(StrideError, match=message):
        Cvss.parse("CVE-0000-0003", "3.1", vector, score)


# ---------------------------------------------------------------------------
# The threats that the report cites by number
# ---------------------------------------------------------------------------
# Every section of the report: a threat may be cited anywhere.
SECTIONS = tuple(sorted(p.name for p in (ROOT / "report" / "sections").glob("*.tex")))
CITED = {"TH-001": ("ext-customer", "S"), "TH-002": ("ext-customer", "R"), "TH-010": ("H01", "I"),
         "TH-106": ("H20", "S"), "TH-107": ("H20", "T"), "TH-110": ("H20", "D"), "TH-111": ("H20", "E"),
         "TH-007": ("H01", "S"), "TH-112": ("H21", "S"),
         "TH-114": ("H21", "R"), "TH-011": ("H01", "D"), "TH-022": ("H04", "D"),
         "TH-003": ("ext-employee", "S"), "TH-012": ("H01", "E"), "TH-018": ("H03", "E"), "TH-021": ("H04", "I"),
         "TH-055": ("H13", "S"), "TH-056": ("H13", "T"), "TH-060": ("H13", "E"), "TH-101": ("H26", "S"), "TH-104": ("H26", "I"),
         "TH-090": ("H19", "S"), "TH-108": ("H20", "R"),
         "TH-113": ("H21", "T"), "TH-118": ("F1", "D"), "TH-121": ("F3", "T"), "TH-123": ("F4", "T"), "TH-124": ("F4", "I"), "TH-109": ("H20", "I"), "TH-115": ("H21", "I"), "TH-119": ("F2", "T"),
         "TH-120": ("F2", "I"), "TH-122": ("F3", "I")}


def report_text() -> str:
    return "".join((ROOT / "report" / "sections" / name).read_text(encoding="utf-8") for name in SECTIONS)


def test_threats_cited_in_the_report_are_the_ones_meant(fresh):
    """Ids follow the order of the elements: a change upstream that renumbers them must not pass unnoticed."""
    assert set(re.findall(r"TH-\d{3}", report_text())) == set(CITED)
    table = {r["id"]: (r["element"], r["stride"]) for r in rows(fresh, "threats.csv")}
    for tid, pair in CITED.items():
        assert table[tid] == pair, tid


def test_the_five_threats_of_the_report(fresh):
    table = {(r["element"], r["stride"]): r["id"] for r in rows(fresh, "threats.csv")}
    ids = [table[pair] for pair in stride.FIVE]
    excerpt = (fresh / "report.tex").read_text(encoding="utf-8").split("\\newcommand{\\tTwoTableFive}", 1)[1]
    assert [line.split(" & ")[0] for line in excerpt.splitlines() if line.startswith("TH-")] == ids
    assert re.findall(r"\\textbf\{\d\. [^}]*?\((TH-\d{3})", report_text()) == ids    # each item leads with one


def test_a_discussed_threat_that_disappears_stops_the_script_before_writing(tmp_path):
    model = load_model()
    model.hosts["H26"]["misconfigurations"] = []                  # without MC2 and T8, H26's spoofing goes
    del model.trusts["T8"]
    cvss = load_cvss()
    threats, triggers, not_listed = elicit(model, cvss, load_cwes(set(cvss)))
    assert ("H26", "S") not in {(t.element, t.stride) for t in threats}
    with pytest.raises(StrideError, match="no longer listed"):
        stride.write_outputs(tmp_path / "out", model, threats, triggers, not_listed)
    assert not (tmp_path / "out").exists()                        # nothing half written
