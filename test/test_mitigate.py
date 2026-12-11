"""Unit and sanity tests for Task 5 (script/mitigate.py)."""

from __future__ import annotations

import copy
import csv
import json
import math
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "script"))

import ag
import loader
import mitigate
import stride


@pytest.fixture(scope="module")
def model() -> dict:
    return json.loads((ROOT / "output" / "task1" / "model.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def cvss() -> dict[str, str]:
    return ag.read_cvss(ROOT / "data" / "cvss.csv")


@pytest.fixture(scope="module")
def cvss_scores() -> dict[str, float]:
    return mitigate.read_cvss_scores(ROOT / "data" / "cvss.csv")


@pytest.fixture(scope="module")
def base_analysis(model: dict, cvss: dict[str, str]) -> dict:
    return ag.analyse(model, cvss)


# ---------------------------------------------------------------- non-mutation & validation


def test_apply_mitigations_does_not_mutate_input(model: dict) -> None:
    snapshot = copy.deepcopy(model)
    all_ids = [m["id"] for m in model["mitigations"]]
    modified, tf = mitigate.apply_mitigations(model, all_ids)
    assert model == snapshot
    assert modified != snapshot
    assert tf == 2.0


def test_unknown_mitigation_id_raises(model: dict) -> None:
    with pytest.raises(mitigate.MitigationError, match="unknown mitigation id"):
        mitigate.apply_mitigations(model, ["M99"])


def test_unknown_mitigation_type_raises(model: dict) -> None:
    bad = copy.deepcopy(model)
    bad["mitigations"].append({"id": "M99", "name": "invalid", "cost": 100, "type": "magic"})
    with pytest.raises(mitigate.MitigationError, match="unknown mitigation type"):
        mitigate.validate_mitigations(bad)


def test_malformed_patch_target_raises(model: dict) -> None:
    bad = copy.deepcopy(model)
    bad["mitigations"].append({"id": "M99", "name": "bad patch", "cost": 100, "type": "patch", "targets": [["H01", "CVE-9999-0000"]]})
    with pytest.raises(mitigate.MitigationError, match="has no vulnerability"):
        mitigate.validate_mitigations(bad)


def test_unsupported_scale_time_scope_raises(model: dict) -> None:
    bad = copy.deepcopy(model)
    for m in bad["mitigations"]:
        if m["id"] == "M14":
            m["scope"] = "servers-only"
    with pytest.raises(mitigate.MitigationError, match="unsupported scale_time scope"):
        mitigate.validate_mitigations(bad)


# ---------------------------------------------------------------- all 6 mitigation types


def test_patch_per_host_preserves_duplicate_cve_on_other_host(model: dict) -> None:
    """Patching a duplicate CVE on one host (CVE-2021-4034 on H09) must NOT remove it from H21."""
    custom = copy.deepcopy(model)
    custom["mitigations"].append(
        {"id": "M90", "name": "Patch H09 polkit only", "cost": 1000, "type": "patch", "targets": [["H09", "CVE-2021-4034"]]}
    )
    custom["mitigations"].append(
        {"id": "M91", "name": "Patch H11 sudo only", "cost": 1000, "type": "patch", "targets": [["H11", "CVE-2021-3156"]]}
    )
    modified, _ = mitigate.apply_mitigations(custom, ["M90", "M91"])
    by_host = {h["id"]: {v["cve"] for v in h["vulnerabilities"]} for h in modified["hosts"]}
    assert "CVE-2021-4034" not in by_host["H09"]
    assert "CVE-2021-4034" in by_host["H21"]
    assert "CVE-2021-3156" not in by_host["H11"]
    assert "CVE-2021-3156" in by_host["H25"]


def test_block_flow_matches_loader_reachability(model: dict) -> None:
    """Filtering model['reachability'] directly matches loader.Reachability(net, blocked=...)."""
    net, _ = loader.load_network()
    block_ids = [m["id"] for m in model["mitigations"] if m["type"] == "block_flow"]
    blocked_triples = [tuple(f) for m in model["mitigations"] if m["type"] == "block_flow" for f in m["flows"]]

    modified, _ = mitigate.apply_mitigations(model, block_ids)
    direct_edges = {(e["src"], e["dst"], e["port"], e["service_reachable"]) for e in modified["reachability"]}
    loader_edges = {(e.src, e.dst, e.port, e.service_reachable) for e in loader.Reachability(net, blocked=blocked_triples).edges}
    assert direct_edges == loader_edges


def test_remove_trust_removes_only_listed_trusts(model: dict) -> None:
    modified, _ = mitigate.apply_mitigations(model, ["M12"])
    remaining = {t["id"] for t in modified["trust_relations"]}
    assert {"T4", "T6", "T9"}.isdisjoint(remaining)
    assert {"T1", "T2", "T3", "T5", "T7", "T8"} == remaining


def test_fix_misconfig_removes_target_misconfiguration(model: dict) -> None:
    modified, _ = mitigate.apply_mitigations(model, ["M16", "M17"])
    remaining = {c["id"] for h in modified["hosts"] for c in h["misconfigurations"]}
    assert remaining == set()


def test_m14_scale_time_lowers_risk_without_changing_path_count(model: dict, cvss: dict[str, str]) -> None:
    base = mitigate.evaluate_subset(model, cvss, [], enumerate_paths=True)
    with_m14 = mitigate.evaluate_subset(model, cvss, ["M14"], enumerate_paths=True)
    assert with_m14.pair_paths == base.pair_paths
    assert with_m14.total_paths == base.total_paths
    assert with_m14.total_risk < base.total_risk
    for pair in base.pair_risks:
        assert with_m14.pair_risks[pair] < base.pair_risks[pair]


def test_m18_detect_only_has_zero_effect_and_is_never_selected(model: dict, cvss: dict[str, str], base_analysis: dict) -> None:
    base = mitigate.evaluate_subset(model, cvss, [], enumerate_paths=True)
    with_m18 = mitigate.evaluate_subset(model, cvss, ["M18"], enumerate_paths=True)
    assert with_m18.pair_paths == base.pair_paths
    assert with_m18.pair_risks == base.pair_risks
    assert with_m18.total_risk == base.total_risk

    for pct in (30, 60):
        budget = (model["total_mitigation_cost"] * pct) // 100
        g_ev, _ = mitigate.solve_greedy(model, cvss, budget)
        e_ev, _ = mitigate.solve_exact(model, cvss, budget, base_analysis=base_analysis)
        assert "M18" not in g_ev.mitigations
        assert "M18" not in e_ev.mitigations


def test_unreachable_pairs_return_zero_risk(model: dict, cvss: dict[str, str]) -> None:
    ev = mitigate.evaluate_subset(model, cvss, ["M07", "M09"], enumerate_paths=True)
    for pair in (("G1", "S1"), ("G1", "S2"), ("G2", "S1"), ("G2", "S2")):
        assert ev.pair_paths[pair] == 0
        assert ev.pair_risks[pair] == 0.0


# ---------------------------------------------------------------- solver correctness & feasibility


@pytest.mark.parametrize("pct", [30, 60])
def test_budget_feasibility_and_exact_dominates_greedy(
    model: dict, cvss: dict[str, str], base_analysis: dict, pct: int
) -> None:
    budget = (model["total_mitigation_cost"] * pct) // 100
    greedy_ev, _ = mitigate.solve_greedy(model, cvss, budget, static=False)
    static_ev, _ = mitigate.solve_greedy(model, cvss, budget, static=True)
    exact_ev, _ = mitigate.solve_exact(model, cvss, budget, base_analysis=base_analysis)

    for ev in (greedy_ev, static_ev, exact_ev):
        assert ev.cost <= budget

    exact_key = (round(exact_ev.total_risk, 12), exact_ev.cost, exact_ev.total_paths, exact_ev.mitigations)
    greedy_key = (round(greedy_ev.total_risk, 12), greedy_ev.cost, greedy_ev.total_paths, greedy_ev.mitigations)
    static_key = (round(static_ev.total_risk, 12), static_ev.cost, static_ev.total_paths, static_ev.mitigations)
    assert exact_key <= greedy_key
    assert exact_key <= static_key


@pytest.mark.parametrize("pct", [30, 60])
def test_exact_solver_matches_exhaustive_brute_force(
    model: dict, cvss: dict[str, str], base_analysis: dict, pct: int
) -> None:
    """Cross-check exact branch-and-bound against exhaustive brute force over all 2^14 active/scaling subsets."""
    budget = (model["total_mitigation_cost"] * pct) // 100
    base_graph = base_analysis["graph"]
    scenarios = sorted(model["attacker_scenarios"], key=lambda s: s["id"])
    goals = sorted(model["goals"], key=lambda g: g["id"])
    by_id = {m["id"]: m for m in model["mitigations"]}
    removals = mitigate._mitigation_edge_removals(model, cvss, base_graph)
    path_edges = {mitigate._edge_key(e) for r in base_analysis["results"] for p, _ in r["ranking"] for e in p}
    active = sorted(
        mid
        for mid, m in by_id.items()
        if m["type"] not in ("scale_time", "detect_only") and (removals[mid] & path_edges)
    )
    assert len(active) == 13

    best_bf = None
    for use_m14 in (False, True):
        sc_cost = by_id["M14"]["cost"] if use_m14 else 0
        if sc_cost > budget:
            continue
        scaled_graph = mitigate.scale_graph(base_graph, float(by_id["M14"]["factor"])) if use_m14 else base_graph
        for mask in range(1 << len(active)):
            cost = sc_cost
            chosen = ["M14"] if use_m14 else []
            rem = set()
            for i, mid in enumerate(active):
                if mask & (1 << i):
                    cost += by_id[mid]["cost"]
                    if cost > budget:
                        break
                    chosen.append(mid)
                    rem.update(removals[mid])
            else:
                sub = mitigate._subgraph_without(scaled_graph, rem)
                _, rk = mitigate.evaluate_graph_fast(sub, scenarios, goals)
                rk_r = round(rk, 12)
                if best_bf is None or (rk_r, cost) <= (best_bf[0], best_bf[1]):
                    paths = sum(len(ag.all_paths(sub, ag.start_node(s), g)) for s in scenarios for g in goals)
                    cand = (rk_r, cost, paths, tuple(sorted(chosen)))
                    if best_bf is None or cand < best_bf:
                        best_bf = cand

    exact_ev, _ = mitigate.solve_exact(model, cvss, budget, base_analysis=base_analysis)
    assert best_bf == (round(exact_ev.total_risk, 12), exact_ev.cost, exact_ev.total_paths, exact_ev.mitigations)


def test_stride_extended_60_plan_eliminates_the_most_threats_within_the_cap(
    model: dict, cvss: dict[str, str], base_analysis: dict
) -> None:
    """Within the 60% cap, at the minimum goal risk, the STRIDE-extended exact selection eliminates 67 threats at
    minimum cost, one short of the whole catalogue: TH-007 needs M11, for which the cap leaves no room."""
    threats_rows = mitigate.read_csv_rows(ROOT / "output" / "task2" / "threats.csv")
    triggers_rows = mitigate.read_csv_rows(ROOT / "output" / "task2" / "triggers.csv")
    budget_60 = (model["total_mitigation_cost"] * 60) // 100
    exact_60, _ = mitigate.solve_exact(model, cvss, budget_60, base_analysis=base_analysis)
    stride_ev, stats = mitigate.solve_exact_stride_extended(
        model, cvss, threats_rows, triggers_rows, budget_60, exact_60.total_risk, base_analysis=base_analysis
    )
    assert stride_ev.cost <= budget_60
    assert math.isclose(stride_ev.total_risk, exact_60.total_risk, rel_tol=0.0, abs_tol=1e-9)
    assert stats["eliminated_threats"] == 67
    assert stride_ev.cost == 137_000
    assert stride_ev.total_paths == 4
    assert stride_ev.mitigations == (
        "M01",
        "M02",
        "M03",
        "M04",
        "M05",
        "M06",
        "M07",
        "M08",
        "M09",
        "M12",
        "M14",
        "M15",
    )

    # Fast eliminator matches full trigger-propagation on representative subsets.
    fast_elim = mitigate._make_fast_stride_eliminator(model, threats_rows, triggers_rows)
    for sub in ([], list(exact_60.mitigations), list(stride_ev.mitigations), [f"M{i:02d}" for i in range(1, 19)]):
        cov = mitigate._threat_coverage_for_plan(model, threats_rows, triggers_rows, sub)
        assert fast_elim(sub) == sum(1 for info in cov.values() if info["status"] == "eliminated")


def test_residual_split_trigger_removal_vs_m14_slowdown(model: dict) -> None:
    """Trigger-removal partial reductions are separated cleanly from M14-only slowdowns."""
    threats_rows = mitigate.read_csv_rows(ROOT / "output" / "task2" / "threats.csv")
    triggers_rows = mitigate.read_csv_rows(ROOT / "output" / "task2" / "triggers.csv")

    cov_30 = mitigate._threat_coverage_for_plan(
        model, threats_rows, triggers_rows, ["M03", "M07", "M09", "M14", "M15"]
    )
    assert sum(v["status"] == "eliminated" for v in cov_30.values()) == 17
    assert sum(v["status"] == "partially_reduced" for v in cov_30.values()) == 6
    assert sum(v["status"] == "slowed_only" for v in cov_30.values()) == 88
    assert sum(cov_30[th["id"]]["status"] == "slowed_only" and th["stride"] == "R" for th in threats_rows) == 19
    assert sum(v["status"] == "uncovered" for v in cov_30.values()) == 19

    cov_60s = mitigate._threat_coverage_for_plan(
        model,
        threats_rows,
        triggers_rows,
        ["M01", "M02", "M03", "M04", "M05", "M06", "M07", "M08", "M09", "M12", "M14", "M15"],
    )
    assert sum(v["status"] == "eliminated" for v in cov_60s.values()) == 67
    assert sum(v["status"] == "partially_reduced" for v in cov_60s.values()) == 9
    assert sum(v["status"] == "slowed_only" for v in cov_60s.values()) == 35
    assert sum(cov_60s[th["id"]]["status"] == "slowed_only" and th["stride"] == "R" for th in threats_rows) == 8
    assert sum(v["status"] == "uncovered" for v in cov_60s.values()) == 19


def test_solver_cross_checked_against_full_ag_analyse(model: dict, cvss: dict[str, str], base_analysis: dict) -> None:
    """Cross-check both structural-only (M14=0) and full (M14=1) solver results with ag.analyse."""
    # Budget 30,000 cannot afford M14 (45,000), so ag.analyse runs directly with time_factor=1.0.
    ev_small, _ = mitigate.solve_exact(model, cvss, 30_000, base_analysis=base_analysis)
    mod_small, tf_small = mitigate.apply_mitigations(model, ev_small.mitigations)
    assert math.isclose(tf_small, 1.0)
    direct = ag.analyse(mod_small, cvss)
    for res in direct["results"]:
        key = (res["goal"], res["scenario"])
        expected_risk = res["ranking"][0][1]["risk"] if res["ranking"] else 0.0
        assert ev_small.pair_paths[key] == len(res["ranking"])
        assert math.isclose(ev_small.pair_risks[key], expected_risk, rel_tol=0.0, abs_tol=1e-9)

    # Budget 30% includes M14: verify path count matches unscaled ag.analyse and MTAO doubles.
    budget_30 = (model["total_mitigation_cost"] * 30) // 100
    ev_30, _ = mitigate.solve_exact(model, cvss, budget_30, base_analysis=base_analysis)
    assert "M14" in ev_30.mitigations
    mod_30, tf_30 = mitigate.apply_mitigations(model, ev_30.mitigations)
    assert math.isclose(tf_30, 2.0)
    unscaled = ag.analyse(mod_30, cvss)
    for res in unscaled["results"]:
        key = (res["goal"], res["scenario"])
        assert ev_30.pair_paths[key] == len(res["ranking"])
        if res["ranking"]:
            # With uniform x2 MTAO on all steps, best scaled risk equals likelihood(2*MTAO) * impact.
            best_scaled = max(
                ag.likelihood(2.0 * risk["mtao"]) * risk["impact"] for _, risk in res["ranking"]
            )
            assert math.isclose(ev_30.pair_risks[key], best_scaled, rel_tol=0.0, abs_tol=1e-9)
        else:
            assert ev_30.pair_risks[key] == 0.0


# ---------------------------------------------------------------- STRIDE trigger propagation cross-check


@pytest.mark.parametrize(
    "subset",
    [
        [],
        ["M03", "M07", "M09", "M14", "M15"],
        ["M01", "M03", "M07", "M09", "M14"],
        ["M10", "M11", "M13"],
        ["M12", "M16", "M17"],
        [f"M{i:02d}" for i in range(1, 19)],
    ],
)
def test_stride_trigger_propagation_matches_stride_elicit(model: dict, subset: list[str]) -> None:
    """Trigger-propagation over output/task2/triggers.csv matches re-running stride.elicit()."""
    threats_rows = mitigate.read_csv_rows(ROOT / "output" / "task2" / "threats.csv")
    triggers_rows = mitigate.read_csv_rows(ROOT / "output" / "task2" / "triggers.csv")
    s_cvss = stride.load_cvss()
    s_cwes = stride.load_cwes({v["cve"] for h in model["hosts"] for v in h["vulnerabilities"]})

    base_elicit, _, _ = stride.elicit(stride.Model(model), s_cvss, s_cwes)
    pair_to_id = {(t.element, t.stride): t.id for t in base_elicit}

    cov = mitigate._threat_coverage_for_plan(model, threats_rows, triggers_rows, subset)
    prop_remaining = {tid for tid, info in cov.items() if info["structural"] != "eliminated"}

    mod, _ = mitigate.apply_mitigations(model, subset)
    elicit_after, _, _ = stride.elicit(stride.Model(mod), s_cvss, s_cwes)
    elicit_remaining = {pair_to_id[(t.element, t.stride)] for t in elicit_after}
    assert prop_remaining == elicit_remaining


# ---------------------------------------------------------------- outputs & determinism


def test_committed_outputs_match_fresh_run(tmp_path: Path) -> None:
    """Running the pipeline into tmp_path reproduces every committed file in output/task5/ byte-for-byte."""
    mitigate.run_pipeline(tmp_path)
    expected_files = [
        "plans.csv",
        "before_after.csv",
        "residual.csv",
        "critical_elements.csv",
        "cvss_comparison.csv",
        "summary.json",
        "report.tex",
    ]
    for name in expected_files:
        committed = (ROOT / "output" / "task5" / name).read_text(encoding="utf-8")
        fresh = (tmp_path / name).read_text(encoding="utf-8")
        assert committed == fresh, f"output/task5/{name} differs from a fresh run"

    # Check every Task 2 threat appears once in residual.csv with valid governance treatments for both plans.
    with (tmp_path / "residual.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 130
    expected_treatments = {"mitigated", "reduce", "avoid", "transfer", "accept"}
    assert {r["treatment_30"] for r in rows} == expected_treatments
    # the 60% STRIDE plan leaves no threat of low severity that nothing else treats (M05 and M08 remove them, and F10
    # is encrypted); the plan of the report leaves those of the Windows 7 workstation H07 (M05 waits for 60%)
    assert {r["treatment_60_stride"] for r in rows} == expected_treatments - {"accept"}
    assert {r["treatment_step_30"] for r in rows} == expected_treatments
    assert {r["element"] for r in rows if r["treatment_step_30"] == "accept"} == {"H07"}
    expected_statuses = {"eliminated", "partially_reduced", "slowed_only", "uncovered"}
    assert {r["status_30"] for r in rows} == expected_statuses
    assert {r["status_60_stride"] for r in rows} == expected_statuses


def test_limiting_r15_removes_only_its_ssh_from_the_other_corporate_hosts(model: dict) -> None:
    """A-26: R15 limited to the admin workstation H11 removes the connections that only R15 permitted from the other
    corporate hosts (to H26 and H27 on port 22), and nothing else; the input is not changed."""
    before = copy.deepcopy(model["reachability"])
    step = mitigate.limit_rule(model, mitigate.STEP_RULE, mitigate.STEP_KEEP_SOURCES)
    assert model["reachability"] == before

    def key(e: dict) -> tuple[str, str, int]:
        return e["src"], e["dst"], e["port"]

    removed = {key(e) for e in model["reachability"]} - {key(e) for e in step["reachability"]}
    corp = {h["id"] for h in model["hosts"] if h["zone"] == "corp-lan"} - {"H11"}
    assert removed == {(h, d, 22) for h in corp for d in ("H26", "H27")}
    assert all("R15" not in e["rules"] or e["src"] == "H11" for e in step["reachability"])
    with pytest.raises(mitigate.MitigationError):
        mitigate.limit_rule(model, "R99", ("H11",))


def test_plan_after_the_step_closes_every_path_and_the_data_below_the_goals(model: dict, cvss: dict[str, str]) -> None:
    """A-26: after R15 is limited (priced as M13), the exact 30% STRIDE-extended selection closes every path to every
    goal and to the customer data at user level, which the exact 30% plan with M17 leaves open to both attackers; M14
    has no goal risk left to lower, and the database's own flaws are patched (M09). Brute force over every subset within the cap: none at zero goal risk eliminates more threats,
    or as many for less."""
    import itertools

    threats_rows = mitigate.read_csv_rows(ROOT / "output" / "task2" / "threats.csv")
    triggers_rows = mitigate.read_csv_rows(ROOT / "output" / "task2" / "triggers.csv")
    step = mitigate.limit_rule(model, mitigate.STEP_RULE, mitigate.STEP_KEEP_SOURCES)
    # the step costs what the catalogue's comparable change costs (M13), before the catalogue (A-26)
    budget = (model["total_mitigation_cost"] * 30) // 100 - next(
        m["cost"] for m in model["mitigations"] if m["id"] == mitigate.STEP_PRICED_AS)
    exact, _ = mitigate.solve_exact(step, cvss, budget)
    plan, _ = mitigate.solve_exact_stride_extended(step, cvss, threats_rows, triggers_rows, budget, exact.total_risk)
    assert exact.total_risk == 0.0 and plan.total_risk == 0.0 and plan.total_paths == 0 and plan.cost <= budget
    assert "M14" not in exact.mitigations and "M14" not in plan.mitigations and "M09" in plan.mitigations
    user_plan = mitigate.user_level_risks(step, cvss, plan.mitigations)
    user_old = mitigate.user_level_risks(model, cvss, ["M03", "M07", "M09", "M14", "M15", "M17"])
    assert user_plan[("G1", "S1")] == user_plan[("G1", "S2")] == 0.0
    assert user_old[("G1", "S1")] > 0.0 and user_old[("G1", "S2")] > 0.0

    fast = mitigate._make_fast_stride_eliminator(step, threats_rows, triggers_rows)
    cost = {m["id"]: m["cost"] for m in model["mitigations"]}
    best = fast(plan.mitigations)
    # M14 and M18 eliminate no threat (scale_time, detect_only): they can only add cost
    ids = sorted(m for m in cost if m not in ("M14", "M18"))
    for r in range(len(ids) + 1):
        for sub in itertools.combinations(ids, r):
            spent = sum(cost[m] for m in sub)
            if spent > budget:
                continue
            n = fast(sub)
            if n > best or (n == best and spent < plan.cost):
                ev = mitigate.evaluate_subset(step, cvss, sub, enumerate_paths=False)
                assert ev.total_risk > 0.0, f"{sub} would be better than the plan"


def test_apply_shows_the_effect_of_any_chosen_subset(capsys: pytest.CaptureFixture[str]) -> None:
    """The statement asks MITIGATE to apply any subset of mitigations and recompute risk (what-if analysis)."""
    assert mitigate.main(["--apply", "M07"]) == 0
    out = capsys.readouterr().out
    # Every path to the domain controller ends with Zerologon (Section 6): patching it alone closes G2.
    assert "G2 S1  risk 3.9364 -> 0.0000  paths 1123 -> 0" in out
    assert "G2 S2  risk 9.3437 -> 0.0000  paths 558 -> 0" in out
    assert mitigate.main(["--apply", "M99"]) == 1
