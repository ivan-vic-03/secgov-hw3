"""MAPPER (Task 3): the rules on small inputs, and the committed results against network.json.

No test downloads anything. The catalogues are not committed: where they are in data/raw/ (after a first run of
the mapper), the last tests derive the mapping again from them, with code of their own, and compare it with the
committed results; without them those tests are skipped and the results are checked as committed.
"""

import csv
import hashlib
import importlib.util
import io
import json
import re
import sys
import tomllib
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("mapper", ROOT / "script" / "mapper.py")
mapper = importlib.util.module_from_spec(SPEC)
sys.modules["mapper"] = mapper  # dataclasses look the module up here
SPEC.loader.exec_module(mapper)

OUT = ROOT / "output" / "task3"
NETWORK = json.loads(mapper.network_path().read_text(encoding="utf-8"))


def read(name):
    with (OUT / name).open(encoding="utf-8") as f:
        return list(csv.DictReader(f))


# --------------------------------------------------------------------------- rules
@pytest.mark.parametrize(
    ("av", "public", "expected"),
    [("L", True, "T1068"), ("P", False, "T1068"), ("N", True, "T1190"), ("N", False, "T1210"),
     ("A", False, "T1210")],
)
def test_rule_a22(av, public, expected):
    assert mapper.rule_technique(av, public) == expected


def test_internet_reaches_exactly_the_dmz_in_the_task1_model():
    dmz = {h["id"] for h in NETWORK["network"]["hosts"] if h["zone"] == "dmz"}
    assert mapper.internet_facing_hosts() == dmz


def test_no_public_facing_technique_on_a_host_the_internet_cannot_reach():
    public = mapper.internet_facing_hosts()
    for row in read("mapping.csv"):
        if row["status"] == "mapped" and row["technique"] in mapper.PUBLIC_FACING:
            assert row["host"] in public, row


@pytest.mark.parametrize(
    ("vector", "av"),
    [("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "N"), ("AV:N/AC:H/Au:N/C:P/I:P/A:P", "N"),
     ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "L")],
)
def test_attack_vector(vector, av):
    assert mapper.attack_vector(vector) == av


def test_attack_vector_missing_is_an_error():
    with pytest.raises(mapper.MapperError):
        mapper.attack_vector("CVSS:3.1/AC:L")


def test_missing_nvd_record_or_vector_is_an_error():
    with pytest.raises(mapper.MapperError, match="CVE-1999-0001"):
        mapper.nvd_records(["CVE-1999-0001"])
    with pytest.raises(mapper.MapperError, match="CVE-1999-0001"):
        mapper.cvss_vectors(["CVE-1999-0001"])


def test_every_cve_has_a_record_and_a_vector_in_the_shared_snapshot():
    cves = sorted({w.id for w in mapper.load_weaknesses(NETWORK) if w.kind == "cve"})
    assert len(mapper.nvd_records(cves)) == len(mapper.cvss_vectors(cves)) == 22


def test_nvd_cwes_separates_placeholders():
    record = {"weaknesses": [{"description": [{"value": "CWE-787"}, {"value": "CWE-125"}]},
                             {"description": [{"value": "NVD-CWE-noinfo"}, {"value": "CWE-787"}]}]}
    assert mapper.nvd_cwes(record) == (["CWE-125", "CWE-787"], ["NVD-CWE-noinfo"])
    with pytest.raises(mapper.MapperError):
        mapper.nvd_cwes({"weaknesses": [{"description": [{"value": "something else"}]}]})


def test_stride_rule_covers_the_15_tactics_and_the_exceptions():
    assert len(mapper.TACTIC_STRIDE) == 15
    assert set(mapper.TACTIC_STRIDE.values()) <= set(mapper.PROPERTY)
    assert mapper.stride("impact", "T1486") == "Denial of service"
    assert mapper.stride("impact", "T1565.001") == "Tampering"
    assert mapper.stride("credential-access", "T1110.001") == "Spoofing"
    # Valid Accounts is the use of another identity's credentials: Spoofing whatever the tactic
    for tactic in ("initial-access", "persistence", "privilege-escalation", "stealth"):
        assert mapper.stride(tactic, "T1078") == mapper.stride(tactic, "T1078.001") == "Spoofing"
    assert mapper.stride("persistence", "T1505.003") == "Tampering"
    # outside the network: no tag
    assert [mapper.TACTIC_STRIDE[t] for t in mapper.OUTSIDE] == ["none", "none"]
    assert mapper.stride("resource-development", "T1608.001") == mapper.stride("reconnaissance", "T1595") == "none"
    with pytest.raises(mapper.MapperError):
        mapper.stride("defense-evasion", "T1027")


def attack_fixture():
    def tech(stix, tid, name, **extra):
        return {"type": "attack-pattern", "id": stix, "name": name,
                "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "stealth"}], **extra}

    return {"objects": [
        tech("a1", "T0001", "Old", revoked=True), tech("a2", "T0002", "New"),
        tech("a3", "T0003", "Gone", x_mitre_deprecated=True),
        {"type": "relationship", "id": "r1", "relationship_type": "revoked-by", "source_ref": "a1", "target_ref": "a2"},
        {"type": "x-mitre-tactic", "id": "t1", "x_mitre_shortname": "stealth", "name": "Stealth",
         "external_references": [{"source_name": "mitre-attack", "external_id": "TA0005"}]},
        {"type": "x-mitre-matrix", "id": "m1", "tactic_refs": ["t1"]},
    ]}


def test_attack_resolution_follows_revocations_and_drops_deprecated():
    attack = mapper.load_attack(attack_fixture(), "20.1")
    assert attack.tactics == [("stealth", "TA0005", "Stealth")]
    assert attack.resolve("T0002") == ("T0002", "")
    assert attack.resolve("T0001")[0] == "T0002"
    assert attack.resolve("T0003") == (None, "T0003 deprecated in ATT&CK 20.1")
    assert attack.resolve("T9999") == (None, "T9999 not in ATT&CK 20.1")


def test_ctid_kev_wins_over_the_archived_set():
    kev = {"mapping_objects": [{"capability_id": "CVE-1", "mapping_type": "exploitation_technique",
                                "attack_object_id": "T1190"}]}
    archived = "CVE ID,Primary Impact,Secondary Impact,Exploitation Technique,Uncategorized,Phase\n" \
               "CVE-1,T1059,,,,Phase 1\nCVE-2,,,T1190; T1078,,Phase 2\n"
    found = mapper.load_ctid(kev, archived)
    assert found["CVE-1"] == [("exploitation_technique", "T1190", "ctid-kev")]
    assert found["CVE-2"] == [("exploitation_technique", "T1078", "ctid-cve"),
                              ("exploitation_technique", "T1190", "ctid-cve")]


def a25_fixture():
    """Libraries with one pattern whose techniques are revoked (T0001 -> T0002) and deprecated (T0003), and one
    pattern with no technique."""
    tactics = [("initial-access", "TA0001", "Initial Access"), ("stealth", "TA0005", "Stealth")]
    techniques = {
        "T0001": mapper.Technique("T0001", "Old", ["stealth"], True, False, "a1", ["Windows"]),
        "T0002": mapper.Technique("T0002", "New", ["initial-access", "stealth"], False, False, "a2", ["Windows"]),
        "T0003": mapper.Technique("T0003", "Gone", ["stealth"], False, True, "a3", ["Linux"]),
    }
    capec = mapper.Capec("3.9", {"CAPEC-1": "One", "CAPEC-2": "Two"}, {"CAPEC-1": "Stable", "CAPEC-2": "Stable"},
                         {"CAPEC-1": ["T0001", "T0003"], "CAPEC-2": []}, {})
    return mapper.Libraries(mapper.Attack("20.1", tactics, techniques, {"T0001": "T0002"}), capec, None, {})


def test_a25_pattern_gives_capecs_techniques_with_the_flags_of_the_mapping():
    libs = a25_fixture()
    # on a host that the internet does not reach: no Initial Access (A-22), the other platform flagged and kept
    [mapped, gone] = mapper.pattern_rows("CAPEC-1", "H1", "Ubuntu 20.04", set(), libs)
    assert (mapped["technique"], mapped["tactic"], mapped["stride"], mapped["status"]) == (
        "T0002", "stealth", "Repudiation", "mapped")
    assert "T0001 revoked in ATT&CK 20.1, replaced by T0002" in mapped["note"]
    assert "T0002 is for Windows, but H1 runs Ubuntu 20.04; kept as given" in mapped["note"]
    assert "initial-access not counted: H1 not reached from the internet" in mapped["note"]
    assert (gone["technique"], gone["status"], gone["note"]) == (
        "T0003", "no technique", "T0003 deprecated in ATT&CK 20.1")
    # on a host that the internet reaches, every tactic; on no host (a flow), every tactic and no platform flag
    for host, public in (("H1", {"H1"}), ("", set())):
        rows = [r for r in mapper.pattern_rows("CAPEC-1", host, "Ubuntu 20.04" if host else "", public, libs)
                if r["status"] == "mapped"]
        assert [(r["tactic"], r["stride"]) for r in rows] == [("initial-access", "Elevation of privilege"),
                                                              ("stealth", "Repudiation")]
        assert (" is for " in rows[0]["note"]) == bool(host)
    # a pattern that CAPEC maps to no technique keeps one row with the reason
    assert mapper.pattern_rows("CAPEC-2", "", "", set(), libs) == [
        {"host": "", "status": "no technique", "note": "CAPEC-2 Two has no ATT&CK technique in CAPEC 3.9"}]
    with pytest.raises(mapper.MapperError, match="CAPEC-9"):
        mapper.pattern_rows("CAPEC-9", "", "", set(), libs)


def test_a25_a_trigger_kind_without_a_rule_or_a_threat_without_a_trigger_is_an_error():
    threat = {"id": "TH-1", "element": "H1", "category": "Spoofing"}
    trigger = {"element": "H1", "kind": "rumour", "ref": "X", "basis": "", "status": "used", "threats": "TH-1"}
    with pytest.raises(mapper.MapperError, match="rumour"):
        mapper.threat_rows([threat], [trigger], [], a25_fixture(), {"H1": "Ubuntu 20.04"}, set())
    with pytest.raises(mapper.MapperError, match="TH-1"):
        mapper.threat_rows([threat], [trigger | {"status": "rejected"}], [], a25_fixture(), {"H1": "Ubuntu"}, set())


def test_malformed_network_is_rejected_with_every_problem():
    bad = {"network": {"hosts": [{"id": "H1", "zone": "dmz", "vulnerabilities": [{"cve": "CVE-21-1"}]},
                                 {"zone": "dmz"}]}}
    with pytest.raises(mapper.MapperError) as error:
        mapper.load_weaknesses(bad)
    assert "CVE-21-1" in str(error.value) and "hosts[1]" in str(error.value)


# --------------------------------------------------------------------------- committed results
def test_every_weakness_of_the_network_is_in_the_mapping():
    expected = {(w.host, w.id) for w in mapper.load_weaknesses(NETWORK)}
    rows = read("mapping.csv")
    assert {(r["host"], r["vulnerability"]) for r in rows} == expected
    assert len(expected) == 26  # 24 CVE instances and 2 misconfigurations


def test_every_row_is_mapped_or_says_why_not():
    for row in read("mapping.csv"):
        assert row["status"] in ("mapped", mapper.OUTSIDE_STATUS) or row["status"].startswith(
            ("unmapped: ", "dropped: ")), row
        if row["status"] == "mapped":
            assert row["technique"] and row["tactic"] and row["stride"] and row["source"], row
            assert row["stride"] == mapper.stride(row["tactic"], row["technique"]) != "none", row
            assert row["property"] == mapper.PROPERTY[row["stride"]], row


def test_tactics_outside_the_network_get_no_tag_and_are_not_counted():
    rows = read("mapping.csv")
    outside = [r for r in rows if r["status"] == mapper.OUTSIDE_STATUS]
    # in our data only CTID's mapping of Log4Shell gives one: Upload Malware (section 5.3 of the report)
    assert [(r["host"], r["vulnerability"], r["technique"], r["tactic"]) for r in outside] == [
        ("H19", "CVE-2021-44228", "T1608.001", "resource-development")]
    for r in outside:
        assert r["stride"] == "none" and r["property"] == "" and "outside the network" in r["note"], r
    assert not [r for r in rows if r["status"] == "mapped" and r["tactic"] in mapper.OUTSIDE]
    for t in read("tactics.csv"):
        if t["tactic"] in mapper.OUTSIDE:
            assert t["techniques"] == t["instances"] == "0" and t["stride"] == "none", t
    summary = json.loads((OUT / "summary.json").read_text(encoding="utf-8"))
    assert summary["outside_the_network"] == ["H19 CVE-2021-44228 T1608.001: resource-development"]
    coverage = {c["cve"]: c for c in read("coverage.csv")}
    assert "T1608.001" not in coverage["CVE-2021-44228"]["techniques"].split(";")


def test_valid_accounts_are_spoofing_whatever_the_tactic():
    rows = [r for r in read("mapping.csv") if r["status"] == "mapped" and r["technique"].startswith("T1078")]
    # MC1, the printer's default password: CAPEC-70 -> T1078.001, without Initial Access (H12 is internal)
    assert sorted(r["tactic"] for r in rows) == ["persistence", "privilege-escalation", "stealth"]
    assert {r["stride"] for r in rows} == {"Spoofing"}


def test_heatmap_marks_the_counts_raised_by_flagged_rows():
    # '*': lower without the hosts that nothing reaches; dagger: lower without T1059.004, given for Windows 7 on H08
    zones = [z["id"] for z in NETWORK["network"]["zones"] if z["id"] != "internet"]
    marks = mapper.cell_marks(read("mapping.csv"), zones)
    whole = mapper.WHOLE
    assert marks == {
        ("execution", whole): "\u2020", ("persistence", whole): "*", ("privilege-escalation", whole): "*",
        ("stealth", whole): "*", ("impact", whole): "*",
        ("execution", "corp-lan"): "\u2020", ("persistence", "corp-lan"): "*",
        ("privilege-escalation", "corp-lan"): "*", ("stealth", "corp-lan"): "*",
        ("execution", "dev-lan"): "*", ("lateral-movement", "dev-lan"): "*", ("impact", "dev-lan"): "*",
    }


def test_report_numbers_agree_with_the_network_and_the_outputs():
    text = (OUT / "report.tex").read_text(encoding="utf-8")
    macros = dict(re.findall(r"\\newcommand\{\\tThree(\w+)\}\{([^}%]*)\}", text))
    hosts = NETWORK["network"]["hosts"]
    with_cve = [h["id"] for h in hosts if h.get("vulnerabilities")]
    assert macros["CVEs"] == "22"
    assert macros["Instances"] == str(sum(len(h.get("vulnerabilities", [])) for h in hosts)) == "24"
    assert macros["CVEHosts"] == str(len(with_cve)) == "23"
    assert int(macros["Ctid"]) + int(macros["Rule"]) == 22
    assert (macros["Ctid"], macros["Ctidpct"], macros["Rule"], macros["Rulepct"]) == ("13", "59.1", "9", "40.9")
    coverage = read("coverage.csv")
    assert int(macros["Rule"]) == sum(c["technique_source"] == "rule A-22" for c in coverage)
    assert int(macros["Ctid"]) == sum("ctid" in c["technique_source"] for c in coverage)


def test_chain_keeps_the_tactics_of_each_technique_it_reaches():
    for row in read("chain.csv"):
        assert bool(row["current_technique"]) == bool(row["tactics"]), row


def test_summary_agrees_with_the_tables():
    summary = json.loads((OUT / "summary.json").read_text(encoding="utf-8"))
    coverage = read("coverage.csv")
    rows = read("mapping.csv")
    cves = {w.id for w in mapper.load_weaknesses(NETWORK) if w.kind == "cve"}
    assert summary["distinct_cves"] == len(coverage) == len(cves) == 22
    assert summary["cve_instances"] == 24
    mapped = {r["vulnerability"] for r in rows if r["status"] == "mapped"} & cves
    assert summary["mapped_to_attack_per_cve"]["count"] == len(mapped)
    assert summary["strict_chain_per_cve"]["attack"]["count"] == sum(bool(c["chain_techniques"]) for c in coverage)
    assert set(summary["unmapped_strict_chain"]) == {c["cve"] for c in coverage if c["chain_status"] != "mapped"}
    assert summary["distinct_techniques"] == len({r["technique"] for r in rows if r["status"] == "mapped"})


def test_cves_without_cwe_in_nvd_are_explicit():
    # NVD gives no usable CWE (NVD-CWE-noinfo) for these three
    coverage = {c["cve"]: c for c in read("coverage.csv")}
    for cve in ("CVE-2017-0144", "CVE-2020-1472", "CVE-2021-34527"):
        assert coverage[cve]["cwe"] == "NVD-CWE-noinfo"
        assert coverage[cve]["chain_status"].startswith("unmapped at CWE")


def test_tactic_table_has_the_15_tactics_in_matrix_order():
    tactics = read("tactics.csv")
    assert [t["tactic"] for t in tactics] == list(mapper.TACTIC_STRIDE)
    rows = [r for r in read("mapping.csv") if r["status"] == "mapped"]
    for t in tactics:
        assert int(t["techniques"]) == len({r["technique"] for r in rows if r["tactic"] == t["tactic"]})


def test_misconfigurations_follow_a23():
    rows = {r["vulnerability"]: r for r in read("mapping.csv") if r["vulnerability"].startswith("MC")}
    assert rows["MC1"]["cwe"] == "CWE-1392" and rows["MC1"]["capec"] == "CAPEC-70"
    assert rows["MC2"]["cwe"] == "CWE-307" and rows["MC2"]["capec"] == "CAPEC-49"


def test_heatmap_exists():
    assert (OUT / "heatmap.png").stat().st_size > 10_000


def test_initial_access_only_on_hosts_the_internet_reaches():
    public = mapper.internet_facing_hosts()
    for row in read("mapping.csv"):
        if row["tactic"] == mapper.INITIAL_ACCESS:
            assert row["host"] in public, row


def test_hosts_that_nothing_reaches_are_flagged_and_still_counted():
    unreached = mapper.unreached_hosts(NETWORK)
    assert unreached == {"H09", "H12", "H23", "H24"}
    rows = [r for r in read("mapping.csv") if r["status"] == "mapped"]
    for row in rows:
        assert (row["host"] in unreached) == ("reached by no host" in row["note"]), row
    assert {r["host"] for r in rows} >= unreached


def test_a22_adds_t1190_where_the_internet_reaches_a_remote_service():
    public = mapper.internet_facing_hosts()
    techniques: dict[tuple[str, str], set] = {}
    for row in read("mapping.csv"):
        if row["status"] == "mapped" and row["vulnerability"].startswith("CVE"):
            techniques.setdefault((row["host"], row["vulnerability"]), set()).add(row["technique"])
    for (host, cve), found in techniques.items():
        if host in public and mapper.RULE_REMOTE in found:
            assert found & set(mapper.PUBLIC_FACING), (host, cve, found)
    assert {"T1190", "T1210"} <= techniques[("H01", "CVE-2021-41773")]


def test_a_technique_for_another_platform_is_flagged():
    [row] = [r for r in read("mapping.csv") if r["host"] == "H08" and r["technique"] == "T1059.004"]
    assert "H08 runs Windows 7" in row["note"]
    # a PRE technique happens on the attacker's infrastructure, so it is never flagged against a host
    [pre] = [r for r in read("mapping.csv") if r["host"] == "H19" and r["technique"] == "T1608.001"]
    assert " is for " not in pre["note"]
    assert mapper.os_platform("Windows Server 2016") == "Windows"
    assert mapper.os_platform("Ubuntu 20.04 (kernel 5.10.0)") == "Linux"
    assert mapper.os_platform("Embedded") is None


# --------------------------------------------------------------------------- the threats of Task 2 (A-25)
# A-25 as section 5 of the report states it: the pattern of each kind of trigger that is no weakness.
A25 = {"trust": "CAPEC-560", "flow": "CAPEC-94", "internet": "CAPEC-125", "unauthenticated": "CAPEC-194",
       "logging": "CAPEC-268"}


def task2(name):
    with (ROOT / "output" / "task2" / name).open(encoding="utf-8") as f:
        return list(csv.DictReader(f))


def macros_of_the_report():
    text = (OUT / "report.tex").read_text(encoding="utf-8")
    return dict(re.findall(r"\\newcommand\{\\tThree(\w+)\}\{([^}%]*)\}", text))


def test_every_threat_of_task2_has_a_row_and_its_own_triggers():
    rows = read("threat_mapping.csv")
    threats = task2("threats.csv")
    assert {r["threat"] for r in rows} == {t["id"] for t in threats}
    assert len(threats) == 130
    for t in threats:  # the triggers of a threat in the mapping are those that Task 2 records for it
        assert {r["trigger"] for r in rows if r["threat"] == t["id"]} == set(t["triggers"].split()), t["id"]
        own = {(r["element"], r["category"]) for r in rows if r["threat"] == t["id"]}
        assert own == {(t["element"], t["category"])}, t["id"]
    for r in rows:
        assert r["status"] in ("mapped", "no technique"), r
        if r["status"] == "mapped":
            assert r["technique"] and r["technique_name"] and r["tactic"] and r["stride"], r
            assert r["tactic"] not in mapper.OUTSIDE and r["stride"] == mapper.stride(r["tactic"], r["technique"]), r
        else:
            assert r["note"] and not r["tactic"], r


def test_the_capec_rule_covers_every_trigger_kind_of_task2():
    kinds = {t["kind"] for t in task2("triggers.csv")}
    assert kinds == {"vulnerability", "misconfiguration", "credentials", "trust", "flow", "internet",
                     "unauthenticated", "logging"}
    # a weakness gives its techniques through the mapping; every other kind has a pattern
    assert kinds - {"vulnerability", "misconfiguration", "credentials"} <= set(A25) == set(mapper.TRIGGER_PATTERNS)
    assert A25 == mapper.TRIGGER_PATTERNS


def test_threat_rows_follow_a25_trigger_by_trigger():
    # derived again from triggers.csv: for each threat and trigger, the weaknesses and patterns, and the host
    hosts = {h["id"] for h in NETWORK["network"]["hosts"]}
    mapping = read("mapping.csv")
    expected = set()
    for t in task2("triggers.csv"):
        if t["status"] != "used":
            continue
        kind, ref, element = t["kind"], t["ref"], t["element"]
        if kind in ("vulnerability", "misconfiguration"):
            via = {(ref, element)}
        elif kind == "credentials":  # the weakness that exposes them, on every host where the mapping has it
            via = {(ref, r["host"]) for r in mapping if r["vulnerability"] == ref}
        elif kind == "logging":  # its basis on the host it names, then the record on that host
            via = {(A25["trust"] if re.fullmatch(r"T\d+", b) else b, ref) for b in t["basis"].split()}
            via.add((A25["logging"], ref))
        elif kind == "trust":
            via = {(A25["trust"], element)}
        elif kind == "internet":
            via = {(A25["internet"], element if element in hosts else "")}
        else:  # a flow or an external entity: on no host
            via = {(A25[kind], "")}
        expected |= {(threat, ref, kind, *v) for threat in t["threats"].split() for v in via}
    found = {(r["threat"], r["trigger"], r["kind"], r["via"], r["host"]) for r in read("threat_mapping.csv")}
    assert found == expected


def test_weakness_rows_equal_their_rows_of_the_mapping():
    mapping = defaultdict(Counter)
    for r in read("mapping.csv"):
        if r["status"] == "mapped":
            mapping[(r["host"], r["vulnerability"])][
                (r["technique"], r["technique_name"], r["tactic"], r["stride"], r["note"])] += 1
    groups = defaultdict(Counter)
    for r in read("threat_mapping.csv"):
        if not r["via"].startswith("CAPEC-"):
            assert r["status"] == "mapped", r
            groups[(r["threat"], r["trigger"], r["via"], r["host"])][
                (r["technique"], r["technique_name"], r["tactic"], r["stride"], r["note"])] += 1
    assert groups
    for (threat, trigger, weakness, host), found in groups.items():
        assert found == mapping[(host, weakness)], (threat, trigger, weakness, host)


def test_threats_without_a_technique_are_the_senders_that_nothing_authenticates():
    rows = read("threat_mapping.csv")
    mapped = {r["threat"] for r in rows if r["status"] == "mapped"}
    none = sorted({r["threat"] for r in rows} - mapped)
    assert none == ["TH-001", "TH-007", "TH-090"]
    for r in rows:
        if r["threat"] in none:
            assert (r["kind"], r["via"], r["status"]) == ("unauthenticated", "CAPEC-194", "no technique"), r
            assert r["note"] == "CAPEC-194 Fake the Source of Data has no ATT&CK technique in CAPEC 3.9", r


def test_threat_summary_and_macros_agree_with_the_csv():
    rows = read("threat_mapping.csv")
    threats = task2("threats.csv")
    summary = json.loads((OUT / "summary.json").read_text(encoding="utf-8"))["threats"]
    macros = macros_of_the_report()
    mapped = [r for r in rows if r["status"] == "mapped"]
    with_technique = {r["threat"] for r in mapped}
    weakness = {r["threat"] for r in mapped if not r["via"].startswith("CAPEC-")}
    pattern = {r["threat"] for r in mapped if r["via"].startswith("CAPEC-")}
    none = [t["id"] for t in threats if t["id"] not in with_technique]
    assert summary["threats"] == int(macros["Threats"]) == len(threats) == 130
    assert summary["with_technique"]["count"] == int(macros["ThreatsMapped"]) == len(with_technique) == 127
    assert summary["with_technique"]["percent"] == float(macros["ThreatsMappedpct"]) == round(100 * 127 / 130, 1)
    assert summary["only_through_weakness"] == int(macros["ThreatsWeakness"]) == len(weakness - pattern)
    assert summary["only_through_pattern"] == int(macros["ThreatsPattern"]) == len(pattern - weakness)
    assert summary["through_both"] == int(macros["ThreatsBoth"]) == len(weakness & pattern)
    assert len(weakness | pattern) + len(none) == 130
    assert list(summary["no_technique"]) == none and int(macros["ThreatsNone"]) == len(none)
    assert macros["ThreatsNoneIds"] == ", ".join(none)
    assert int(macros["ThreatTechniques"]) == summary["distinct_techniques"] == len({r["technique"] for r in mapped})
    assert int(macros["ThreatsOwnTag"]) == len({r["threat"] for r in mapped if r["stride"] == r["category"]})
    for cid, name in (("CAPEC-560", "Trust"), ("CAPEC-268", "Logging"), ("CAPEC-94", "Flow"),
                      ("CAPEC-125", "Internet")):
        assert int(macros[f"Threats{name}"]) == len({r["threat"] for r in mapped if r["via"] == cid}), cid
    for tactic, cells in summary["per_tactic"].items():
        in_tactic = [r for r in mapped if r["tactic"] == tactic]
        assert cells["all threats"] == len({r["threat"] for r in in_tactic}), tactic
        for category in ("Spoofing", "Tampering", "Repudiation", "Information disclosure", "Denial of service",
                         "Elevation of privilege"):
            assert cells[category] == len({r["threat"] for r in in_tactic if r["category"] == category}), tactic
    assert set(summary["per_tactic"]) == set(mapper.TACTIC_STRIDE)  # the 15 tactics (summary.json sorts its keys)
    assert int(macros["ThreatsInitial"]) == summary["per_tactic"]["initial-access"]["all threats"]
    assert int(macros["ThreatTacticsReached"]) == sum(c["all threats"] > 0 for c in summary["per_tactic"].values())


def test_threat_heatmap_shows_what_the_report_says():
    rows = [r for r in read("threat_mapping.csv") if r["status"] == "mapped"]
    # Initial Access only where the internet reaches a host (A-22): the four hosts of the DMZ with a CVE
    assert {r["host"] for r in rows if r["tactic"] == mapper.INITIAL_ACCESS} == {"H01", "H03", "H04", "H05"}
    assert {r["host"] for r in rows if r["tactic"] == mapper.INITIAL_ACCESS} <= mapper.internet_facing_hosts()
    # every Repudiation threat reaches Stealth and Defense Impairment through Audit Log Manipulation, and no other
    # threat reaches Defense Impairment
    repudiation = {t["id"] for t in task2("threats.csv") if t["category"] == "Repudiation"}
    for tactic in ("stealth", "defense-impairment"):
        assert {r["threat"] for r in rows if r["tactic"] == tactic and r["via"] == "CAPEC-268"} == repudiation
    assert {r["threat"] for r in rows if r["tactic"] == "defense-impairment"} == repudiation
    # the nine trust relations reach Valid Accounts, counted under Persistence, Privilege Escalation and Stealth
    assert {r["trigger"] for r in rows if r["kind"] == "trust"} == {f"T{i}" for i in range(1, 10)}
    assert {(r["technique"], r["tactic"]) for r in rows if r["via"] == "CAPEC-560"} == {
        ("T1078", "persistence"), ("T1078", "privilege-escalation"), ("T1078", "stealth")}
    # the counts raised by a technique for another system: only Unix Shell on H08, in Execution
    marks = mapper.threat_marks(read("threat_mapping.csv"))
    assert {tactic for tactic, _ in marks} == {"execution"} and set(marks.values()) == {"\u2020"}
    # the threats with no technique of their own category are of Tampering, Information disclosure or Denial of
    # service, each with a technique tagged Elevation of privilege or Spoofing
    tags = defaultdict(set)
    for r in rows:
        tags[(r["threat"], r["category"])].add(r["stride"])
    others = {key: found for key, found in tags.items() if key[1] not in found}
    assert {category for _, category in others} == {"Tampering", "Information disclosure", "Denial of service"}
    assert all(found & {"Elevation of privilege", "Spoofing"} for found in others.values())


def test_identifiers_written_by_hand_in_section_5():
    # the MySQL authentication bypass on H20: Spoofing, Tampering, disclosure and denial of service, never Elevation
    [trigger] = [t for t in task2("triggers.csv") if t["kind"] == "vulnerability" and t["ref"] == "CVE-2012-2122"]
    category = {t["id"]: t["category"] for t in task2("threats.csv")}
    assert (trigger["element"], trigger["threats"]) == ("H20", "TH-106 TH-107 TH-109 TH-110")
    assert [category[t] for t in trigger["threats"].split()] == [
        "Spoofing", "Tampering", "Information disclosure", "Denial of service"]
    # the hosts whose system has no ATT&CK platform, so that no technique can be flagged on them
    assert {h["id"] for h in NETWORK["network"]["hosts"] if mapper.os_platform(h.get("os", "")) is None} == {
        "H04", "H12"}
    # where A-22 replaces CTID's public-facing technique: Struts, GitLab, Confluence, Drupal, Log4Shell,
    # Spring4Shell, BlueKeep and Zerologon
    adapted = {r["host"]: r["vulnerability"] for r in read("mapping.csv") if r["note"].startswith("CTID gives T")}
    assert adapted == {"H17": "CVE-2017-5638", "H16": "CVE-2021-22205", "H15": "CVE-2022-26134",
                       "H24": "CVE-2018-7600", "H19": "CVE-2021-44228", "H23": "CVE-2022-22965",
                       "H08": "CVE-2019-0708", "H13": "CVE-2020-1472"}


def test_execution_comes_with_the_exploitation_technique():
    # section 5.3: the step that lets code run is the exploitation technique, tagged Elevation of privilege
    techniques = defaultdict(dict)
    for r in read("mapping.csv"):
        if r["status"] == "mapped":
            techniques[(r["host"], r["vulnerability"])].setdefault(r["technique"], set()).add(r["stride"])
    with_execution = [k for k in techniques if any(
        r["tactic"] == "execution" for r in read("mapping.csv") if (r["host"], r["vulnerability"]) == k)]
    assert len(with_execution) == 7
    for key in with_execution:
        exploits = {t for t in techniques[key] if t in ("T1190", "T1133", "T1210")}
        assert exploits and all("Elevation of privilege" in techniques[key][t] for t in exploits), key


def test_threat_heatmap_exists_at_the_size_of_the_heatmap():
    def size(name):
        header = (OUT / name).read_bytes()[:24]
        assert header[:8] == b"\x89PNG\r\n\x1a\n", name
        return int.from_bytes(header[16:20]), int.from_bytes(header[20:24])

    assert (OUT / "threat_heatmap.png").stat().st_size > 10_000
    assert size("threat_heatmap.png") == size("heatmap.png") == (1890, 1410)


def test_the_table_of_techniques_names_every_technique_of_both_mappings():
    text = (OUT / "report.tex").read_text(encoding="utf-8")
    table = text.split(r"\newcommand{\tThreeTableTechniques}")[1].split(r"\midrule")[1].split(r"\bottomrule")[0]
    listed = set()
    for line in table.strip().splitlines():
        cells = [c.strip() for c in line.removesuffix(r"\\").split("&")]
        listed |= {(cells[i], cells[i + 1]) for i in (0, 2) if cells[i]}
    used = {(r["technique"], r["technique_name"]) for r in read("mapping.csv") + read("threat_mapping.csv")
            if r["status"] == "mapped"}
    assert listed == used
    assert int(macros_of_the_report()["TechniquesListed"]) == len(used) == 28


# --------------------------------------------------------------------------- the mapping derived again
# The pinned catalogues read again with code of this file, not the mapper's: the chain of the statement
# (CVE -> CWE -> CAPEC -> ATT&CK technique -> tactic) and the techniques of the chain used (CTID, rule A-22, the
# CAPEC of the misconfigurations) are derived again and compared with the committed outputs. The catalogues are
# downloaded into data/raw/ by the mapper's first run; without them these tests are skipped.
PINS = {c["id"]: c for c in tomllib.loads((ROOT / "data" / "catalogues.toml").read_text(encoding="utf-8"))["catalogue"]}
RAW = ROOT / "data" / "raw"
needs_catalogues = pytest.mark.skipif(not all((RAW / c["file"]).exists() for c in PINS.values()),
                                      reason="the pinned catalogues are not in data/raw/ (run script/mapper.py)")
CVES = sorted({v["cve"] for h in NETWORK["network"]["hosts"] for v in h.get("vulnerabilities", [])})
PRE_TACTICS = {"reconnaissance", "resource-development"}


def pinned(cid):
    entry = PINS[cid]
    data = (RAW / entry["file"]).read_bytes()
    assert hashlib.sha256(data).hexdigest() == entry["sha256"], f"{entry['file']} differs from its pin"
    return data


def elements(root, name):
    """Every element below root with this local name, whatever its namespace."""
    return [e for e in root.iter() if e.tag.rsplit("}", 1)[-1] == name]


@pytest.fixture(scope="module")
def catalogues():
    objects = json.loads(pinned("attack"))["objects"]
    ids = {o["id"]: r["external_id"] for o in objects for r in o.get("external_references", [])
           if r.get("source_name") == "mitre-attack"}
    techniques = {ids[o["id"]]: o for o in objects if o["type"] == "attack-pattern" and o["id"] in ids}
    revoked_by = {ids[o["source_ref"]]: ids[o["target_ref"]] for o in objects
                  if o["type"] == "relationship" and o["relationship_type"] == "revoked-by"
                  and o["source_ref"] in ids and o["target_ref"] in ids}

    def current(tid):
        while tid in revoked_by:
            tid = revoked_by[tid]
        assert not techniques[tid].get("revoked") and not techniques[tid].get("x_mitre_deprecated"), tid
        return tid

    def tactics(tid):
        return [p["phase_name"] for p in techniques[tid]["kill_chain_phases"] if p["kill_chain_name"] == "mitre-attack"]

    patterns = {}
    for ap in elements(ET.fromstring(pinned("capec")), "Attack_Pattern"):
        patterns["CAPEC-" + ap.get("ID")] = {
            "name": ap.get("Name"), "status": ap.get("Status"),
            "cwes": {"CWE-" + w.get("CWE_ID") for w in elements(ap, "Related_Weakness")},
            "attack": ["T" + elements(m, "Entry_ID")[0].text.strip() for m in elements(ap, "Taxonomy_Mapping")
                       if m.get("Taxonomy_Name") == "ATTACK"],
        }
    with zipfile.ZipFile(io.BytesIO(pinned("cwe"))) as z:
        [member] = [n for n in z.namelist() if n.endswith(".xml")]
        root = ET.fromstring(z.read(member))
    cwe = {}
    for w in elements(root, "Weakness"):
        usage = [u for n in elements(w, "Mapping_Notes") for u in elements(n, "Usage")]
        cwe["CWE-" + w.get("ID")] = {
            "name": w.get("Name"), "usage": (usage[0].text or "").strip() if usage else "",
            "capecs": {"CAPEC-" + r.get("CAPEC_ID") for r in elements(w, "Related_Attack_Pattern")},
        }
    return {"techniques": techniques, "current": current, "tactics": tactics, "patterns": patterns, "cwe": cwe}


@needs_catalogues
def test_chain_of_the_statement_derived_again_from_the_pinned_catalogues(catalogues):
    nvd = json.loads((ROOT / "data" / "nvd.json").read_text(encoding="utf-8"))
    patterns, cwe, current, tactics = (catalogues[k] for k in ("patterns", "cwe", "current", "tactics"))
    expected, per_cve = [], {}
    for cve in CVES:
        record = nvd[cve]["response"]["vulnerabilities"][0]["cve"]
        values = {d["value"] for w in record.get("weaknesses", []) for d in w.get("description", [])}
        cwes = sorted((v for v in values if v.startswith("CWE-")), key=lambda c: int(c[4:]))
        if not cwes:
            expected.append((cve, "/".join(sorted(values)), *[""] * 8, "no CWE in NVD"))
            per_cve[cve] = (0, "", "unmapped at CWE")
            continue
        capecs, reached = set(), set()
        for c in cwes:
            listing = sorted(p for p, v in patterns.items() if c in v["cwes"] and v["status"] != "Deprecated")
            assert set(listing) == cwe[c]["capecs"], c  # CWE's own cross-references give the same patterns
            head = (cve, c, cwe[c]["name"], cwe[c]["usage"])
            if not listing:
                expected.append((*head, *[""] * 6, "no CAPEC lists this CWE"))
            for p in listing:
                capecs.add(p)
                row = (*head, p, patterns[p]["name"], patterns[p]["status"])
                if not patterns[p]["attack"]:
                    expected.append((*row, "", "", "", "no ATT&CK mapping in CAPEC"))
                for t in patterns[p]["attack"]:
                    now = current(t)
                    reached.add(now)
                    expected.append((*row, t, now, ";".join(tactics(now)), "mapped"))
        status = "mapped" if reached else "unmapped at ATT&CK" if capecs else "unmapped at CAPEC"
        per_cve[cve] = (len(capecs), ";".join(sorted(reached)), status)
    columns = ["cve", "cwe", "cwe_name", "cwe_usage", "capec", "capec_name", "capec_status", "technique",
               "current_technique", "tactics", "status"]
    chain = read("chain.csv")
    assert Counter(tuple(r[k] for k in columns) for r in chain) == Counter(expected)
    for r in chain:
        if r["current_technique"] and r["technique"] != r["current_technique"]:
            assert r["technique"] in r["note"] and r["current_technique"] in r["note"], r
    for c in read("coverage.csv"):
        count, reached, status = per_cve[c["cve"]]
        assert (int(c["capec_count"]), c["chain_techniques"]) == (count, reached), c["cve"]
        assert c["chain_status"].startswith(status), c["cve"]
    summary = json.loads((OUT / "summary.json").read_text(encoding="utf-8"))["strict_chain_per_cve"]
    assert summary["cwe"]["count"] == sum(s != "unmapped at CWE" for _, _, s in per_cve.values()) == 19
    assert summary["capec"]["count"] == sum(n > 0 for n, _, _ in per_cve.values()) == 15
    assert summary["attack"]["count"] == sum(s == "mapped" for _, _, s in per_cve.values()) == 6


@needs_catalogues
def test_techniques_of_the_chain_used_derived_again_from_the_pinned_catalogues(catalogues):
    techniques, current, tactics, patterns = (catalogues[k] for k in ("techniques", "current", "tactics", "patterns"))
    kev, archived = defaultdict(set), defaultdict(set)
    for o in json.loads(pinned("ctid-kev"))["mapping_objects"]:
        if o.get("attack_object_id"):
            kev[o["capability_id"]].add(o["attack_object_id"])
    for row in csv.DictReader(io.StringIO(pinned("ctid-cve").decode("utf-8-sig"))):
        for column in ("Primary Impact", "Secondary Impact", "Exploitation Technique", "Uncategorized"):
            archived[row["CVE ID"].strip()] |= {t.strip() for t in (row.get(column) or "").split(";") if t.strip()}
    with (ROOT / "output" / "task1" / "reachability.csv").open(encoding="utf-8") as f:
        matrix = list(csv.reader(f))
    internet = next(r for r in matrix if r[0] == "INTERNET")
    public = {matrix[0][i] for i in range(1, len(matrix[0])) if internet[i].strip()}
    with (ROOT / "data" / "cvss.csv").open(encoding="utf-8") as f:
        vectors = {r["cve"]: r["vector"] for r in csv.DictReader(f)}

    expected, outside, sources = {}, set(), defaultdict(set)
    for h in NETWORK["network"]["hosts"]:
        for v in h.get("vulnerabilities", []):
            cve = v["cve"]
            given = {current(t) for t in kev.get(cve) or archived.get(cve) or ()}
            if given:  # CTID, corrected by rule A-22 where it cannot know the network
                sources[cve].add("ctid-kev" if cve in kev else "ctid-cve")
                if h["id"] not in public:
                    given = {"T1210" if t in ("T1190", "T1133") else t for t in given}
                elif "T1210" in given and not given & {"T1190", "T1133"}:
                    given.add("T1190")
                    sources[cve].add("rule A-22")
            else:  # rule A-22 alone
                sources[cve].add("rule A-22")
                local = re.search(r"AV:([NALP])", vectors[cve]).group(1) in "LP"
                given = {"T1068" if local else "T1190" if h["id"] in public else "T1210"}
            pre = {t for t in given if set(tactics(t)) <= PRE_TACTICS}
            outside |= {(h["id"], cve, t) for t in pre}
            expected[(h["id"], cve)] = given - pre
        for m in h.get("misconfigurations", []):  # A-23: the CAPEC chosen by hand, the technique from CAPEC
            capec = {"MC1": "CAPEC-70", "MC2": "CAPEC-49"}[m["id"]]
            expected[(h["id"], m["id"])] = {current(t) for t in patterns[capec]["attack"]}

    rows = read("mapping.csv")
    found = defaultdict(set)
    for r in rows:
        if r["status"] == "mapped":
            found[(r["host"], r["vulnerability"])].add(r["technique"])
    assert found == expected
    assert {(r["host"], r["vulnerability"], r["technique"]) for r in rows
            if r["status"] == mapper.OUTSIDE_STATUS} == outside == {("H19", "CVE-2021-44228", "T1608.001")}
    for c in read("coverage.csv"):
        assert set(c["technique_source"].split(";")) == sources[c["cve"]], c["cve"]
    # each technique keeps its tactics of ATT&CK 20.1, but Initial Access on a host the internet does not reach
    kept = defaultdict(set)
    for r in rows:
        if r["status"] in ("mapped", mapper.OUTSIDE_STATUS):
            assert r["technique_name"] == techniques[r["technique"]]["name"], r
            kept[(r["host"], r["vulnerability"], r["technique"])].add(r["tactic"])
    for (host, _, tid), found_tactics in kept.items():
        assert found_tactics == set(tactics(tid)) - (set() if host in public else {"initial-access"}), (host, tid)


@needs_catalogues
def test_the_tactics_outside_the_network_are_those_of_the_pre_platform(catalogues):
    # section 5.3: in ATT&CK, every technique of Reconnaissance and Resource Development has the platform PRE only
    techniques, tactics = catalogues["techniques"], catalogues["tactics"]
    for tid, o in techniques.items():
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        outside = set(tactics(tid)) & set(mapper.OUTSIDE)
        assert bool(outside) == (o.get("x_mitre_platforms") == ["PRE"]), tid
        assert not outside or set(tactics(tid)) == outside, tid


@needs_catalogues
def test_capec_rows_of_the_threats_derived_again_from_the_pinned_catalogues(catalogues):
    techniques, current, tactics, patterns = (catalogues[k] for k in ("techniques", "current", "tactics", "patterns"))
    # A-25's patterns exist in CAPEC 3.9 under the names that the report gives, and none is deprecated
    names = {"CAPEC-560": "Use of Known Domain Credentials", "CAPEC-94": "Adversary in the Middle (AiTM)",
             "CAPEC-125": "Flooding", "CAPEC-194": "Fake the Source of Data", "CAPEC-268": "Audit Log Manipulation"}
    assert set(names) == set(A25.values())
    for cid, name in names.items():
        assert patterns[cid]["name"] == name and patterns[cid]["status"] in ("Stable", "Draft"), cid
    assert patterns["CAPEC-194"]["attack"] == []
    with (ROOT / "output" / "task1" / "reachability.csv").open(encoding="utf-8") as f:
        matrix = list(csv.reader(f))
    internet = next(r for r in matrix if r[0] == "INTERNET")
    public = {matrix[0][i] for i in range(1, len(matrix[0])) if internet[i].strip()}
    systems = {h["id"]: h.get("os", "") for h in NETWORK["network"]["hosts"]}

    groups = defaultdict(list)
    for r in read("threat_mapping.csv"):
        if r["via"].startswith("CAPEC-"):
            groups[(r["threat"], r["trigger"], r["via"], r["host"])].append(r)
    assert {cid for _, _, cid, _ in groups} == set(names)
    for (threat, trigger, cid, host), found in groups.items():
        # CAPEC's own mappings, revocations followed, every tactic but those outside the network and Initial
        # Access on a host that the internet does not reach (A-22)
        expected = {(current(t), techniques[current(t)]["name"], tactic) for t in patterns[cid]["attack"]
                    for tactic in tactics(current(t)) if tactic not in PRE_TACTICS
                    and not (tactic == "initial-access" and host and host not in public)}
        assert {(r["technique"], r["technique_name"], r["tactic"]) for r in found if r["status"] == "mapped"} == \
            expected, (threat, trigger, cid)
        if not patterns[cid]["attack"]:
            assert [r["status"] for r in found] == ["no technique"], (threat, cid)
        system = systems.get(host, "")
        platform = "Windows" if system.startswith("Windows") else "Linux" if system.startswith(
            ("Ubuntu", "Debian")) else None
        for r in found:
            if r["status"] != "mapped":
                continue
            platforms = techniques[r["technique"]].get("x_mitre_platforms", [])
            wrong = bool(host and platform and platforms and "PRE" not in platforms and platform not in platforms)
            assert (f"{r['technique']} is for " in r["note"]) == wrong, r
            originals = [t for t in patterns[cid]["attack"] if current(t) == r["technique"] and t != r["technique"]]
            assert all(f"{t} revoked" in r["note"] for t in originals), r
    # CAPEC 3.9 still maps Audit Log Manipulation to three techniques that ATT&CK 20.1 has revoked
    assert {t: current(t) for t in patterns["CAPEC-268"]["attack"]} == {
        "T1070": "T1070", "T1562.002": "T1685.001", "T1562.003": "T1690", "T1562.008": "T1685.002"}
