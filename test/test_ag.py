"""Task 4: the privilege rules and the risk formulas reproduce the slides of "Attack graphs", the MultiGraph and
its paths follow the model of the report (section 6), and the files in output/task4/ are up to date."""

import csv
import filecmp
import itertools
import json
import math
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "script"))

import ag

MODEL = json.loads((ROOT / "output" / "task1" / "model.json").read_text(encoding="utf-8"))
CVSS = ag.read_cvss()


@pytest.fixture(scope="module")
def graph():
    return ag.build(MODEL, CVSS)


def goal(gid: str) -> dict:
    return next(g for g in MODEL["goals"] if g["id"] == gid)


def scenario(sid: str) -> dict:
    return next(s for s in MODEL["attacker_scenarios"] if s["id"] == sid)


# ---------------------------------------------------------------- privileges (slides 36, 38, 41) and A-13


def test_slide_41_example():
    # CVE-2023-37941: preCondition gives ROOT, the H/S:U rule gives USER
    assert ag.privileges("CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H") == ("remote", "root", "user")


@pytest.mark.parametrize(("vector", "expected"), [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", ("remote", "none", "user")),  # L -> USER
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", ("remote", "none", "root")),  # H, S:C -> ROOT
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:N", ("remote", "user", "none")),  # N -> NONE
    ("AV:N/AC:H/Au:N/C:P/I:P/A:P", ("remote", "none", "user")),  # v2: P -> USER
    ("AV:L/AC:L/Au:S/C:C/I:N/A:N", ("local", "user", "root")),  # v2: C -> ROOT
])
def test_slide_rules(vector, expected):
    assert ag.privileges(vector) == expected


def test_local_escalation_gives_root():
    # A-13: CVE-2016-5195 (Dirty COW), user -> root, while slide 38 alone would give USER
    assert ag.privileges(CVSS["CVE-2016-5195"]) == ("local", "user", "root")
    assert ag.privileges("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")[2] == "user"  # needs no account


# ---------------------------------------------------------------- risk (slides 66-68, 80)


def test_slide_67_example():
    # the likelihood formula gives the slide's 0.64; the slide's impact, 4.5, rests on 1.5 per High (slide 68: CVSS v3
    # impact in [0.125, 4.5]), which A-16 does not adopt: with A-16 the same C:H/I:H/A:H step has impact 1.68
    high = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert ag.likelihood(ag.EXAMPLE_MTAO) == pytest.approx(0.64, abs=0.005)
    assert ag.lecture_impact(high) == pytest.approx(4.5)
    assert ag.likelihood(ag.EXAMPLE_MTAO) * ag.lecture_impact(high) == pytest.approx(2.88, abs=0.01)
    assert ag.impact(high) == pytest.approx(1.68)
    with pytest.raises(ValueError, match="no impact weight for Low"):
        ag.lecture_impact("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")


def test_slide_80_likelihood_is_misprinted():
    # report, section 6: slide 80 prints 1.01 for MTAO 9.58; the formula of slide 67 gives 0.96
    assert ag.likelihood(9.58) == pytest.approx(0.958, abs=0.001)


def test_slide_80_lambdas_mtao_and_impact():
    # the exam exercise of 10 Oct 2024 (CVSS v2 metrics of slide 79): CVE-2014-0160, CVE-2015-0078, CVE-2013-3678;
    # slide 80: lambda 0.499, 0.197, 0.397 (truncated), MTAO 9.58, impact 1.98
    lams = [ag.exploitability(v) for v in ("AV:N/AC:L/Au:N/C:P/I:N/A:N", "AV:L/AC:L/Au:N/C:C/I:C/A:C",
                                           "AV:N/AC:L/Au:S/C:C/I:C/A:C")]
    assert [round(x, 3) for x in lams] == [0.5, 0.197, 0.398]
    assert sum(1 / x for x in lams) == pytest.approx(9.58, abs=0.01)
    assert ag.impact("AV:N/AC:L/Au:S/C:C/I:C/A:C") == pytest.approx(1.98)


def test_v3_weights():
    assert ag.exploitability("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == pytest.approx(0.85 * 0.77 * 0.85 * 0.85)
    assert ag.exploitability("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H") == pytest.approx(0.85 * 0.77 * 0.5 * 0.85)
    assert ag.impact("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N") == pytest.approx(0.78)


def test_likelihood_needs_mtao_above_the_minimum():
    with pytest.raises(ValueError):
        ag.likelihood(1.0)
    assert ag.likelihood(2.0) == pytest.approx(-20 * math.log10(0.5))


# ---------------------------------------------------------------- the MultiGraph of the network


def test_every_step_has_an_edge_or_is_listed_without_one(graph):
    # report, section 6: no other host reaches the services of MC1, CVE-2022-22965 and CVE-2018-7600, so these three
    # have no edge (a host reaching its own service, A-04, gains nothing); every other step has at least one edge
    covered = ag.coverage(MODEL, CVSS, graph)
    with_edge = {(e.step.id, e.target[1]) for e in graph.edges}
    listed = {(s["id"], s["host"]): s for s in covered["steps_without_edge"]}
    for h in MODEL["hosts"]:
        items = [(v["cve"], v["service"]) for v in h["vulnerabilities"]]
        items += [(c["id"], c["service"]) for c in h["misconfigurations"]]
        for ident, service in items:
            assert ((ident, h["id"]) in with_edge) != ((ident, h["id"]) in listed), (ident, h["id"])
            if (ident, h["id"]) in listed:
                assert not [e for e in MODEL["reachability"] if e["dst"] == h["id"] and e["service_reachable"]
                            and service in e["services"]]
                assert listed[(ident, h["id"])]["reason"] == "no other host reaches its service"
    assert all((t["id"], t["to_host"]) in with_edge for t in MODEL["trust_relations"])
    assert sorted(listed) == [("CVE-2018-7600", "H24"), ("CVE-2022-22965", "H23"), ("MC1", "H12")]
    assert graph.useless == []


def test_trust_relations_need_no_connection_and_keep_their_privileges(graph):
    # A-14: T4, T7 and T8 have no permitted connection (A-02) and are still edges
    for t in MODEL["trust_relations"]:
        found = [e for e in graph.edges if e.step.id == t["id"]]
        assert found and all(e.target == (t["grants"], t["to_host"]) for e in found)
        assert all(e.source[1] == t["from_host"] for e in found)
    assert {e.source[0] for e in graph.edges if e.step.id == "T6"} == {"root"}
    assert ag.unconnected_trusts(MODEL) == ["T4", "T7", "T8"]  # named in the report, section 6


def test_assumed_vectors_must_give_back_the_stated_privilege(monkeypatch):
    # A-15: the assumed vector of a step without a CVE must reproduce the privilege of network.json
    model = json.loads(json.dumps(MODEL))
    next(c for h in model["hosts"] for c in h["misconfigurations"] if c["id"] == "MC1")["grants"] = "root"
    with pytest.raises(AssertionError, match="assumed vector of MC1 grants user, network.json states root"):
        ag.build(model, CVSS)
    # a trust relation's vector follows its stated privilege (S:U or S:C), so only a wrong template can fail
    monkeypatch.setattr(ag, "TRUST", "CVSS:3.1/AV:N/AC:L/PR:{pr}/UI:N/S:U/C:H/I:H/A:H")
    with pytest.raises(AssertionError, match="assumed vector of T6 does not reproduce network.json"):
        ag.build(MODEL, CVSS)


def test_without_removes_every_edge_of_the_steps(graph):
    reduced = ag.without(graph, "T4", "T7", "CVE-2021-4034")  # CVE-2021-4034 is on two hosts
    assert not {e.step.id for e in reduced.edges} & {"T4", "T7", "CVE-2021-4034"}
    assert len({e.target[1] for e in graph.edges if e.step.id == "CVE-2021-4034"}) == 2
    assert len(reduced.edges) == len([e for e in graph.edges if e.step.id not in ("T4", "T7", "CVE-2021-4034")])


def test_edges_follow_the_preconditions(graph):
    reach = {(e["src"], e["dst"]) for e in MODEL["reachability"] if e["service_reachable"]}
    for e in graph.edges:
        assert ag.RANK[e.source[0]] >= ag.RANK[e.step.requires]
        if e.step.kind != "trust" and e.source[1] != e.target[1]:
            assert (e.source[1], e.target[1]) in reach, e
        if e.source[1] == e.target[1]:
            assert ag.RANK[e.target[0]] > ag.RANK[e.source[0]]  # a step on the same host must gain
    assert all(e.source[0] == "none" for e in graph.edges if e.source[1] == ag.INTERNET)
    assert all(e.source[0] in ag.held(e.source[1]) and e.target[0] in ag.held(e.target[1]) for e in graph.edges)


def test_required_privileges_remove_no_step_from_a_reached_node(graph):
    # report, section 6: every step from the internet requires none, and the only steps that require root, T6-T8,
    # leave H11, which no scenario reaches, and H13, which a scenario reaches only as root; so the privilege a step
    # requires acts on the risk only through lambda (PR)
    assert ag.coverage(MODEL, CVSS, graph)["steps_blocked_by_precondition"] == []
    assert {s.requires for s in graph.steps if s.src == ag.INTERNET} == {"none"}
    assert {(s.id, s.src) for s in graph.steps if s.requires == "root"} == {("T6", "H11"), ("T7", "H13"), ("T8", "H13")}
    reached = set().union(*(ag.reachable(graph, ag.start_node(s)) for s in MODEL["attacker_scenarios"]))
    assert {n for n in reached if n[1] in ("H11", "H13")} == {("root", "H13")}


def test_start_nodes():
    assert ag.start_node(scenario("S1")) == ("none", ag.INTERNET)
    assert ag.start_node(scenario("S2")) == ("user", "H10")


@pytest.mark.parametrize(("entry", "privilege", "message"), [
    ({"entry_host": "H10"}, "none", "only user and root nodes"),
    ({"entry_zone": "internet"}, "user", "only none nodes"),
    ({"entry_zone": "internet"}, "root", "only none nodes"),
    ({"entry_zone": "dmz"}, "none", "no entry host and no internet entry"),
    ({"entry_zone": "internet", "entry_host": "H10"}, "user", "both an entry host and an entry zone"),
])
def test_entries_the_graph_cannot_start_from_are_errors(entry, privilege, message):
    # the LOADER accepts these scenarios: without the error, the first three would give no path at all
    with pytest.raises(ValueError, match=message):
        ag.start_node({"id": "X", "initial_privilege": privilege, **entry})


def test_paths_are_simple_and_stop_at_the_goal(graph):
    for sid in ("S1", "S2"):
        for gid in ("G1", "G2", "G3"):
            for path in ag.all_paths(graph, ag.start_node(scenario(sid)), goal(gid))[:2000]:
                nodes = [path[0].source] + [e.target for e in path]
                assert len(nodes) == len(set(nodes))
                assert all(a.target == b.source for a, b in itertools.pairwise(path))
                assert ag.reached(nodes[-1], goal(gid)) and not any(ag.reached(n, goal(gid)) for n in nodes[:-1])


def test_a_return_to_a_host_is_not_an_escalation_on_it():
    # A-17: a path may come back to a host with another privilege; an escalation on the same host is not a return
    step = ag.Step("X", "vulnerability", "A", "B", "user", "user", "", 1.0, 1.0)

    def walk(*nodes):
        return [ag.Edge(a, b, step) for a, b in itertools.pairwise(nodes)]

    assert not ag.returns_to_a_host(walk(("user", "A"), ("root", "A"), ("user", "B")))
    assert ag.returns_to_a_host(walk(("user", "A"), ("user", "B"), ("root", "A")))
    assert ag.returns_to_a_host(walk(("user", "A"), ("user", "B"), ("user", "C"), ("root", "C"), ("root", "B")))


def test_pruning_keeps_only_short_paths(graph):
    full = ag.all_paths(graph, ag.start_node(scenario("S2")), goal("G3"))
    short = ag.all_paths(graph, ag.start_node(scenario("S2")), goal("G3"), limit=5)
    assert {ag.path_text(p) for p in short} == {ag.path_text(p) for p in full if len(p) <= 5}


def test_exact_best_path_equals_enumeration(graph):
    for sid in ("S1", "S2"):
        for gid in ("G1", "G2", "G3"):
            start = ag.start_node(scenario(sid))
            best_path, best_risk = ag.ranked(ag.all_paths(graph, start, goal(gid)))[0]
            path, risk = ag.best_path(graph, start, goal(gid))
            assert risk["risk"] == pytest.approx(best_risk["risk"])
            assert ag.path_text(path) == ag.path_text(best_path)


def test_tiny_network_by_hand():
    # INTERNET -> A (web, remote, user) -> A root (local escalation) ; trust A -> B needs root on A
    model = {
        "hosts": [
            {"id": "A", "services": [{"name": "web", "port": 80}], "vulnerabilities": [
                {"cve": "CVE-1", "service": "web"}, {"cve": "CVE-2", "service": "kernel"}],
             "misconfigurations": []},
            {"id": "B", "services": [], "vulnerabilities": [], "misconfigurations": []},
        ],
        "reachability": [{"src": "INTERNET", "dst": "A", "port": 80, "services": ["web"], "service_reachable": True}],
        "trust_relations": [{"id": "T", "from_host": "A", "to_host": "B", "grants": "root",
                             "requires": "root on source"}],
    }
    cvss = {"CVE-1": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVE-2": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}
    g = ag.build(model, cvss)
    paths = ag.all_paths(g, ("none", "INTERNET"), {"host": "B", "privilege": "root"})
    assert [ag.path_text(p) for p in paths] == ["none@INTERNET > CVE-1 > user@A > CVE-2 > root@A > T > root@B"]
    risk = ag.path_risk(paths[0])
    lam = [0.85 * 0.77 * 0.85 * 0.85, 0.55 * 0.77 * 0.62 * 0.85, 0.85 * 0.77 * 0.5 * 0.85]
    assert risk["mtao"] == pytest.approx(sum(1 / x for x in lam))
    assert risk["impact"] == pytest.approx(1.68)


def test_flat_zones_match_task1():
    summary = json.loads((ROOT / "output" / "task1" / "summary.json").read_text(encoding="utf-8"))
    _, triples, pairs = ag.flat_zones(MODEL)
    assert (triples, pairs) == (summary["FlatExtraTriples"], summary["FlatExtraPairs"])


# ---------------------------------------------------------------- output/task4/


@pytest.fixture(scope="module")
def fresh(tmp_path_factory):
    out = tmp_path_factory.mktemp("task4")
    assert ag.main(["--outdir", str(out), "--no-render"]) == 0
    return out


def test_committed_outputs_are_up_to_date(fresh):
    for path in sorted(p for p in fresh.rglob("*") if p.is_file()):
        if path.name in ("timing.json", "report_timing.tex"):  # seconds change from run to run
            continue
        name = path.relative_to(fresh)
        assert filecmp.cmp(path, ROOT / "output" / "task4" / name, shallow=False), \
            f"output/task4/{name} is stale: run `uv run script/ag.py`"


def test_interface_files(fresh):
    with (fresh / "paths.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert list(rows[0]) == ["goal", "scenario", "path", "mtao", "likelihood", "impact", "risk"]
    document = json.loads((fresh / "attack_graph.json").read_text(encoding="utf-8"))
    for result in document["results"]:
        mine = [r for r in rows if (r["goal"], r["scenario"]) == (result["goal"], result["scenario"])]
        assert len(mine) == result["paths"]
        risks = [float(r["risk"]) for r in mine]
        assert risks == sorted(risks, reverse=True) and risks[0] == result["risk"]
        assert [t["path"] for t in result["top3"]] == [r["path"] for r in mine[:3]]


def test_trust_relations_without_connection_change_no_highest_risk(fresh):
    # report, section 6, and A-14: without T4, T7 and T8 fewer paths remain, with the same highest risks
    document = json.loads((fresh / "attack_graph.json").read_text(encoding="utf-8"))
    reduced = json.loads((fresh / "sensitivity.json").read_text(encoding="utf-8"))["without_unconnected_trusts"]
    assert reduced["steps"] == ["T4", "T7", "T8"]
    for full, cut in zip(document["results"], reduced["results"], strict=True):
        assert (full["goal"], full["scenario"]) == (cut["goal"], cut["scenario"])
        assert cut["risk"] == full["risk"] and 0 < cut["paths"] < full["paths"]


def outputs(folder: Path) -> tuple[dict, dict]:
    document = json.loads((folder / "attack_graph.json").read_text(encoding="utf-8"))
    return document, json.loads((folder / "sensitivity.json").read_text(encoding="utf-8"))


def test_steps_that_only_disclose_information(graph, fresh):
    # report, section 6 and its sensitivity table: the rule of slide 38 grants user for these two steps; without
    # CVE-2021-43798 fewer paths remain with the same highest risks, without CVE-2018-15473 only those of G3 fall
    assert ag.disclosure_steps(graph) == ["CVE-2018-15473", "CVE-2021-43798"]
    assert all(ag.privileges(CVSS[c])[2] == "user" for c in ag.disclosure_steps(graph))
    document, sensitivity = outputs(fresh)
    full = {(r["goal"], r["scenario"]): r for r in document["results"]}
    def order(rows: list[dict]) -> dict[str, list[str]]:
        return {s: sorted((r["goal"] for r in rows if r["scenario"] == s), key=lambda g: -next(
            r["risk"] for r in rows if (r["goal"], r["scenario"]) == (g, s))) for s in ("S1", "S2")}

    for step in ag.disclosure_steps(graph):
        rows = sensitivity[f"without_{step}"]
        assert [(r["goal"], r["scenario"]) for r in rows] == list(full)
        for row in rows:
            before = full[(row["goal"], row["scenario"])]
            assert 0 < row["paths"] < before["paths"]
            if step == "CVE-2018-15473" and row["goal"] == "G3":
                assert row["risk"] < before["risk"]
            else:
                assert row["risk"] == before["risk"]
        # the ranking of the goals by risk is the same in every case of the sensitivity table
        assert order(rows) == order(document["results"]) == order(sensitivity["flat_zones"]["best"])
    # G1 needs as many steps from either scenario (report, section 6)
    assert full[("G1", "S1")]["shortest"] == full[("G1", "S2")]["shortest"]


def test_paths_that_return_to_a_host_change_no_highest_risk(fresh):
    # report, section 6, and A-17: a path may return to a host with another privilege; over the paths that visit
    # each host once the highest risk of every goal and scenario is the same, since every path that returns is
    # slower than one that visits each host once and ends with the same step
    document, sensitivity = outputs(fresh)
    once = sensitivity["paths_visiting_each_host_once"]
    for full, row in zip(document["results"], once, strict=True):
        assert (full["goal"], full["scenario"]) == (row["goal"], row["scenario"])
        assert row["paths"] + row["returning"] == full["paths"]
        assert row["returning"] == full["paths_returning_to_a_host"]
        assert row["risk"] == full["risk"]
        assert row["returning_slower"] == row["returning"]
    assert sum(row["returning"] for row in once) > 0


def test_goals_against_the_graph(graph, fresh):
    # report, section 6, "Do the goals match the graph?"
    document, sensitivity = outputs(fresh)
    last, common = {}, {}
    for r in document["results"]:
        last.setdefault(r["goal"], set()).update(r["last_steps"])
        common.setdefault(r["goal"], set(r["steps_on_every_path"])).intersection_update(r["steps_on_every_path"])
    assert last == {"G1": {"CVE-2016-5195"}, "G2": {"CVE-2020-1472"}, "G3": {"T3"}}
    assert common["G3"] == {"T1", "T3"}
    assert {e.step.id for e in graph.edges if e.target == ("root", "H20")} == {"CVE-2016-5195"}  # A-13
    assert ag.privileges(CVSS["CVE-2016-5195"])[0] == "local"
    # the slowest step of the graph is that escalation
    assert min(graph.edges, key=lambda e: e.step.lam).step.id == "CVE-2016-5195"
    # G1 is the last of the three goals for both scenarios; with user on H20 as the goal: higher risks, and second
    # of the three goals for both scenarios
    risk = {(r["goal"], r["scenario"]): r["risk"] for r in document["results"]}
    assert all(risk[("G1", s)] < min(risk[("G2", s)], risk[("G3", s)]) for s in ("S1", "S2"))
    user = [u for u in sensitivity["goals_at_user_level"] if u["goal"] == "G1"]
    assert [u["scenario"] for u in user] == ["S1", "S2"]
    for u in user:
        assert risk[("G3", u["scenario"])] < u["risk"] < risk[("G2", u["scenario"])] and u["rank"] == 2
        assert risk[("G1", u["scenario"])] < u["risk"]
        assert set(u["last_steps"]) == {"CVE-2012-2122", "T2", "T9"}
    assert next(h for h in MODEL["hosts"] if h["id"] == "H20")["accounts"] == [{"privilege": "user", "user": "mysql"}]
    # G2 at user level is G2: H13 is reached only as root
    for u in sensitivity["goals_at_user_level"]:
        if u["goal"] == "G2":
            assert u["risk"] == risk[("G2", u["scenario"])]
    # H22 (SG7) and H02 have no node: no vulnerability, no trust relation ends on them; the backup server H18 keeps
    # the backups of the three databases (F5-F7) and lies on every path to G3 (T1 enters it, T3 leaves it)
    assert document["hosts_without_node"] == ["H02", "H22"]
    hosts = {h["id"]: h for h in MODEL["hosts"]}
    assert not hosts["H22"]["vulnerabilities"] and not hosts["H02"]["vulnerabilities"]
    assert not [t for t in MODEL["trust_relations"] if t["to_host"] in ("H02", "H22")]
    assert hosts["H18"]["data_assets"] == ["db-backups"]
    assert {(f["src"], f["dst"], f["data"]) for f in MODEL["data_flows"] if f["flow"] in ("F5", "F6", "F7")} == {
        ("H18", "H20", "db-backup"), ("H18", "H21", "db-backup"), ("H18", "H22", "db-backup")}
    # no scenario reaches H11 and H25, whose SSH has no vulnerability and on which no trust relation ends, so the
    # trust relations that leave them, T5 (runner token) and T6 (cached domain-admin credentials), are on no path
    assert document["hosts_not_reached"] == ["H06", "H09", "H11", "H12", "H23", "H24", "H25"]
    for host in ("H11", "H25"):
        assert [v["service"] for v in hosts[host]["vulnerabilities"]] == ["sudo"]
        assert {s["name"] for s in hosts[host]["services"]} == {"sudo", "ssh"}
        assert not [t for t in MODEL["trust_relations"] if t["to_host"] == host]
    trusts = {t["id"]: t for t in MODEL["trust_relations"]}
    off = [s for s in document["steps_on_no_path"] if s in trusts]
    assert off == ["T5", "T6"] and [trusts[t]["from_host"] for t in off] == ["H25", "H11"]
    assert [trusts[t]["type"] for t in off] == ["runner-token", "cached-domain-admin-credentials"]
    with (fresh / "paths.csv").open(encoding="utf-8", newline="") as handle:
        texts = [row["path"] for row in csv.DictReader(handle)]
    assert not [x for x in texts if " > T5 > " in x or " > T6 > " in x]
    # section 6: a path may take H26 as a user and come back to it as root through T8
    assert any(re.search(r"user@H26 > .* > T8 > root@H26", x) for x in texts)
    # the three goal hosts have the same criticality, which the impact does not use (A-05, A-16)
    assert {h["criticality"] for h in MODEL["hosts"] if h["id"] in ("H13", "H20", "H21")} == {5}


def test_whole_graph_figure_draws_every_edge_once_and_highlights_the_top_paths(graph):
    results = ag.analyse(MODEL, CVSS)["results"]
    top = [(r["scenario"], rank, p) for r in results if r["goal"] == "G3"
           for rank, (p, _) in enumerate(r["ranking"][:3], start=1)]
    text = ag.graph_dot(graph, MODEL, top)
    arrows = [line for line in text.splitlines() if " -> " in line]
    assert len(arrows) == len(graph.edges)
    highlighted = [line for line in arrows if "penwidth=2.5" in line]
    assert len(highlighted) == len({(e.source, e.target, e.step.label) for _, _, p in top for e in p})

    def unlabelled(line: str) -> str:
        return re.sub(r', label="[^"]*"', "", line)

    alone = [line for line in ag.top_paths_dot(MODEL, top).splitlines() if " -> " in line]
    assert [unlabelled(line) for line in highlighted] == [unlabelled(line) for line in alone]
    # only the highlighted edges are labelled, so that their labels stay legible (report, section 6); two highlighted
    # edges between the same nodes (CVE-2018-15473 and MC2 from H10 to H26) share one label
    assert all("label=" not in line for line in arrows if line not in highlighted)
    pair = [line for line in highlighted if line.startswith('  "user@H10" -> "user@H26"')]
    assert len(pair) == 2 and "label=" not in pair[1]
    assert "CVE-2018-15473" in pair[0] and "MC2" in pair[0]
    assert all("label=" in line for line in highlighted if line not in pair)


def test_every_path_has_the_same_impact(graph):
    # report, section 6, and A-16: every path ends with a High C, I and A step of CVSS v3.1, so the impact is 1.68 on
    # the weights of A-16 and 4.5 on the slides' (1.5 per High): every risk is 1.5/0.56 times ours on that scale,
    # and the weights change no ranking
    with (ROOT / "output" / "task4" / "paths.csv").open(encoding="utf-8", newline="") as handle:
        assert {row["impact"] for row in csv.DictReader(handle)} == {"1.68"}
    last = {p[-1].step.vector for r in ag.analyse(MODEL, CVSS)["results"] for p, _ in r["ranking"]}
    assert {ag.parse_vector(v)[0] for v in last} == {"3.1"}
    ratios = {round(ag.lecture_impact(v) / ag.impact(v), 9) for v in last}
    assert len(ratios) == 1 and ratios.pop() == pytest.approx(1.5 / 0.56)


def test_every_png_has_its_source():
    for png in (ROOT / "output" / "task4").glob("*.png"):
        assert png.with_suffix(".dot").exists(), png.name
