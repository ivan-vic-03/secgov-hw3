"""MITIGATE, Task 5: mitigation selection, critical-element analysis, and residual risk.

    uv run script/mitigate.py

Reads:
  - output/task1/model.json
  - output/task2/threats.csv and output/task2/triggers.csv
  - output/task4/attack_graph.json
  - data/cvss.csv (shared CVSS snapshot, A-10)

Reuses script/ag.py on deep-copied modified models and writes deterministic outputs only to
output/task5/: plans.csv, before_after.csv, residual.csv, critical_elements.csv,
cvss_comparison.csv, summary.json, and report.tex (the LaTeX macros and tables of the report).
Assumptions A-18 to A-21 and A-26 (the step outside the catalogue with which the plan of the report
starts) are recorded in docs/assumptions.md.
"""

from __future__ import annotations

import argparse
import copy
import csv
import json
import math
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import ag

# The report's table of critical elements names each kind of element in words.
KIND_WORDS = {"vulnerability": "vulnerability", "trust": "trust relation", "misconfiguration": "misconfiguration",
              "flow_block": "blocked flows", "single_edge": "single edge"}

ROOT = SCRIPT_DIR.parent
MODEL_PATH = ROOT / "output" / "task1" / "model.json"
THREATS_CSV = ROOT / "output" / "task2" / "threats.csv"
TRIGGERS_CSV = ROOT / "output" / "task2" / "triggers.csv"
AG_JSON = ROOT / "output" / "task4" / "attack_graph.json"
CVSS_CSV = ROOT / "data" / "cvss.csv"
OUTDIR = ROOT / "output" / "task5"

VALID_MITIGATION_TYPES = frozenset(
    {"patch", "block_flow", "remove_trust", "fix_misconfig", "scale_time", "detect_only"}
)
BUDGET_PERCENTS = (30, 60)
EPS = 1e-12
# A-26: the plan of the report starts with one step outside the catalogue. Rule R15 lets every corporate host reach the
# management zone on SSH; limited to the administrators' workstation, it closes the jump host H26 to the phished
# insider. Both budgets are then solved again on that network.
STEP_RULE = "R15"
STEP_KEEP_SOURCES = ("H11",)  # ws-admin, the administrators' workstation of network.json
# The file prices no change of a rule outside its catalogue: the step costs what the catalogue's comparable change
# costs, M13 (a rule narrowed to the traffic it needs), and comes out of each budget before the catalogue.
STEP_PRICED_AS = "M13"
STEP_PRICED_HIGH = "M10"  # the sensitivity: the catalogue's other change of a single connection, dearer


class MitigationError(Exception):
    """Explicit error raised on malformed, unknown, or inconsistent mitigation inputs."""


# ---------------------------------------------------------------- inputs and validation


def read_cvss_scores(path: Path = CVSS_CSV) -> dict[str, float]:
    """Read CVE -> CVSS base score from data/cvss.csv."""
    if not path.is_file():
        raise MitigationError(f"missing CVSS table: {path}")
    out: dict[str, float] = {}
    with path.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            try:
                out[row["cve"]] = float(row["base_score"])
            except (KeyError, ValueError) as exc:
                raise MitigationError(f"malformed CVSS row {row!r}") from exc
    return out


def read_csv_rows(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        raise MitigationError(f"missing required input file: {path}")
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def validate_mitigations(model: dict) -> dict[str, dict]:
    """Validate every mitigation entry against `model` and return id -> mitigation dict."""
    hosts = {h["id"]: h for h in model["hosts"]}
    zones = {z["id"] for z in model["zones"]}
    host_vulns = {hid: {v["cve"] for v in h["vulnerabilities"]} for hid, h in hosts.items()}
    mc_ids = {c["id"] for h in model["hosts"] for c in h["misconfigurations"]}
    trust_ids = {t["id"] for t in model["trust_relations"]}
    by_id: dict[str, dict] = {}

    for mit in model.get("mitigations", []):
        if not isinstance(mit, dict) or "id" not in mit or "type" not in mit or "cost" not in mit:
            raise MitigationError(f"malformed mitigation object: {mit!r}")
        mid = mit["id"]
        if mid in by_id:
            raise MitigationError(f"duplicate mitigation id '{mid}'")
        mtype = mit["type"]
        if mtype not in VALID_MITIGATION_TYPES:
            raise MitigationError(f"{mid}: unknown mitigation type '{mtype}'")
        cost = mit["cost"]
        if not isinstance(cost, int) or isinstance(cost, bool) or cost < 0:
            raise MitigationError(f"{mid}: cost must be a non-negative integer, got {cost!r}")

        if mtype == "patch":
            targets = mit.get("targets")
            if not isinstance(targets, list) or not targets:
                raise MitigationError(f"{mid}: patch requires a non-empty 'targets' list")
            for pair in targets:
                if not (isinstance(pair, list) and len(pair) == 2 and all(isinstance(x, str) for x in pair)):
                    raise MitigationError(f"{mid}: patch target must be [host, cve], got {pair!r}")
                hid, cve = pair
                if hid not in hosts:
                    raise MitigationError(f"{mid}: patch target references unknown host '{hid}'")
                if cve not in host_vulns[hid]:
                    raise MitigationError(f"{mid}: host '{hid}' has no vulnerability '{cve}'")

        elif mtype == "fix_misconfig":
            targets = mit.get("targets")
            if not isinstance(targets, list) or not targets:
                raise MitigationError(f"{mid}: fix_misconfig requires a non-empty 'targets' list")
            for mc in targets:
                if not isinstance(mc, str) or mc not in mc_ids:
                    raise MitigationError(f"{mid}: unknown misconfiguration target {mc!r}")

        elif mtype == "remove_trust":
            trusts = mit.get("trusts")
            if not isinstance(trusts, list) or not trusts:
                raise MitigationError(f"{mid}: remove_trust requires a non-empty 'trusts' list")
            for tid in trusts:
                if not isinstance(tid, str) or tid not in trust_ids:
                    raise MitigationError(f"{mid}: unknown trust target {tid!r}")

        elif mtype == "block_flow":
            flows = mit.get("flows")
            if not isinstance(flows, list) or not flows:
                raise MitigationError(f"{mid}: block_flow requires a non-empty 'flows' list")
            valid_nodes = set(hosts) | zones | {ag.INTERNET}
            for triple in flows:
                if not (
                    isinstance(triple, list)
                    and len(triple) == 3
                    and isinstance(triple[0], str)
                    and isinstance(triple[1], str)
                    and isinstance(triple[2], int)
                    and not isinstance(triple[2], bool)
                    and 1 <= triple[2] <= 65535
                ):
                    raise MitigationError(f"{mid}: block_flow entry must be [src, dst, port], got {triple!r}")
                if triple[0] not in valid_nodes or triple[1] not in valid_nodes:
                    raise MitigationError(f"{mid}: unknown host/zone in flow {triple!r}")

        elif mtype == "scale_time":
            factor = mit.get("factor")
            if not isinstance(factor, (int, float)) or isinstance(factor, bool) or factor <= 0:
                raise MitigationError(f"{mid}: scale_time factor must be a positive number, got {factor!r}")
            scope = mit.get("scope")
            if scope != "all-hosts":
                raise MitigationError(f"{mid}: unsupported scale_time scope {scope!r} (expected 'all-hosts')")

        by_id[mid] = mit

    return by_id


# ---------------------------------------------------------------- applying mitigations


def _endpoint_matches(node: str, node_zone: str, spec: str) -> bool:
    """True if `node` (in `node_zone`) matches host/zone specification `spec`."""
    return node == spec or node_zone == spec


def _receiving_service(model: dict, flow_id: str) -> tuple[str, int]:
    """(host, port) of the service that receives a flow: the one named after the flow's protocol, as in Task 2's
    unauthenticated triggers."""
    flow = next(f for f in model["data_flows"] if f["flow"] == flow_id)
    host = next(h for h in model["hosts"] if h["id"] == flow["dst"])
    ports = [s["port"] for s in host["services"] if s["name"] == flow["protocol"].lower()]
    if len(ports) != 1:
        raise MitigationError(f"{flow_id}: no single {flow['protocol']} service on {flow['dst']}")
    return flow["dst"], ports[0]


def apply_mitigations(model: dict, mitigation_ids: list[str] | tuple[str, ...] | set[str]) -> tuple[dict, float]:
    """Return (modified_model_copy, time_factor) after applying `mitigation_ids`.

    Never mutates `model`. Respects per-host CVE patching (does not remove the same CVE
    from other hosts). Updates `reachability` directly for `block_flow` mitigations (A-20).
    """
    by_id = validate_mitigations(model)
    selected: list[str] = []
    seen: set[str] = set()
    for mid in mitigation_ids:
        if mid not in by_id:
            raise MitigationError(f"unknown mitigation id '{mid}'")
        if mid not in seen:
            seen.add(mid)
            selected.append(mid)

    modified = copy.deepcopy(model)
    hosts_by_id = {h["id"]: h for h in modified["hosts"]}
    removed_trusts: set[str] = set()
    blocked_flows: list[tuple[str, str, int]] = []
    time_factor = 1.0

    for mid in selected:
        mit = by_id[mid]
        mtype = mit["type"]
        if mtype == "patch":
            for hid, cve in mit["targets"]:
                host = hosts_by_id[hid]
                host["vulnerabilities"] = [v for v in host["vulnerabilities"] if v["cve"] != cve]
        elif mtype == "fix_misconfig":
            mc_set = set(mit["targets"])
            for host in modified["hosts"]:
                host["misconfigurations"] = [c for c in host["misconfigurations"] if c["id"] not in mc_set]
        elif mtype == "remove_trust":
            removed_trusts.update(mit["trusts"])
        elif mtype == "block_flow":
            blocked_flows.extend((src, dst, port) for src, dst, port in mit["flows"])
        elif mtype == "scale_time":
            time_factor *= float(mit["factor"])
        elif mtype == "detect_only":
            pass

    if removed_trusts:
        modified["trust_relations"] = [
            tr for tr in modified["trust_relations"] if tr["id"] not in removed_trusts
        ]

    if blocked_flows:
        modified["reachability"] = [
            entry
            for entry in modified["reachability"]
            if not any(
                _endpoint_matches(entry["src"], entry["src_zone"], bs)
                and _endpoint_matches(entry["dst"], entry["dst_zone"], bd)
                and entry["port"] == bp
                for bs, bd, bp in blocked_flows
            )
        ]

    return modified, time_factor


def limit_rule(model: dict, rule_id: str, keep_sources: tuple[str, ...]) -> dict:
    """The model after rule `rule_id` is limited to the sources `keep_sources` (A-26): every other source loses the
    connections that only this rule permitted. The catalogue is unchanged. Never mutates `model`."""
    if not any(r["id"] == rule_id for r in model["firewall_rules"]):
        raise MitigationError(f"unknown rule '{rule_id}'")
    modified = copy.deepcopy(model)
    kept = []
    for entry in modified["reachability"]:
        if rule_id in entry["rules"] and entry["src"] not in keep_sources:
            entry["rules"] = [r for r in entry["rules"] if r != rule_id]
            if not entry["rules"]:
                continue
        kept.append(entry)
    modified["reachability"] = kept
    return modified


def user_level_risks(model: dict, cvss: dict[str, str], mitigation_ids: tuple[str, ...] | list[str]) -> dict:
    """After `mitigation_ids` (M14 included), the highest risk of every goal that asks for root, asked instead with
    user privileges on its host, per (goal, scenario): the data exposed below the goal (Task 4, section 6.5)."""
    modified, factor = apply_mitigations(model, mitigation_ids)
    graph = scale_graph(ag.build(modified, cvss), factor)
    out = {}
    for goal in sorted(modified["goals"], key=lambda g: g["id"]):
        if goal["privilege"] != "root":
            continue
        lower = {**goal, "privilege": "user"}
        for scenario in sorted(modified["attacker_scenarios"], key=lambda s: s["id"]):
            ranking = ag.ranked(ag.all_paths(graph, ag.start_node(scenario), lower))
            out[(goal["id"], scenario["id"])] = ranking[0][1]["risk"] if ranking else 0.0
    return out


def reached_nodes(model: dict, cvss: dict[str, str], mitigation_ids: tuple[str, ...] | list[str]) -> dict:
    """After `mitigation_ids`, the nodes (privilege, host) that each scenario can reach in the attack graph."""
    modified, _ = apply_mitigations(model, mitigation_ids)
    graph = ag.build(modified, cvss)
    out = {}
    for scenario in sorted(modified["attacker_scenarios"], key=lambda s: s["id"]):
        start = ag.start_node(scenario)
        seen, todo = {start}, [start]
        while todo:
            for edge in graph.out.get(todo.pop(), []):
                if edge.target not in seen:
                    seen.add(edge.target)
                    todo.append(edge.target)
        out[scenario["id"]] = sorted(n for n in seen if n != start)
    return out


def _and_list(items: list[str]) -> str:
    """'A, B and C'."""
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def _nodes_text(nodes: list) -> str:
    """'user on H14, root on H16 and H19' for [('root', 'H16'), ('root', 'H19'), ('user', 'H14')]; 'none' if empty."""
    if not nodes:
        return "none"
    parts = []
    for priv in ("user", "root"):
        hosts = sorted(h for p, h in nodes if p == priv)
        if hosts:
            parts.append(f"{priv} on " + (hosts[0] if len(hosts) == 1 else ", ".join(hosts[:-1]) + " and " + hosts[-1]))
    return ", ".join(parts)


def scale_graph(
    graph: ag.AttackGraph,
    time_factor: float,
    scale_kinds: frozenset[str] | None = None,
) -> ag.AttackGraph:
    """Scale exit rates `lambda` by `1 / time_factor` (multiplying sojourn time by `time_factor`).

    When `scale_kinds` is None, scales every step kind (A-19: vulnerability, misconfiguration, trust).
    """
    if math.isclose(time_factor, 1.0, rel_tol=0.0, abs_tol=1e-15):
        return graph
    if time_factor <= 0:
        raise MitigationError(f"time_factor must be positive, got {time_factor}")
    scaled_steps = [
        ag.Step(
            s.id,
            s.kind,
            s.src,
            s.dst,
            s.requires,
            s.grants,
            s.vector,
            s.lam / time_factor if (scale_kinds is None or s.kind in scale_kinds) else s.lam,
            s.impact,
        )
        for s in graph.steps
    ]
    return ag.AttackGraph(scaled_steps, graph.useless, ag.edges(scaled_steps))


@dataclass(frozen=True)
class Evaluation:
    mitigations: tuple[str, ...]
    cost: int
    pair_risks: dict[tuple[str, str], float]
    pair_paths: dict[tuple[str, str], int]
    total_risk: float
    total_paths: int


def evaluate_graph_fast(
    graph: ag.AttackGraph,
    scenarios: list[dict],
    goals: list[dict],
) -> tuple[dict[tuple[str, str], float], float]:
    """Compute max risk per (goal, scenario) using ag.best_path (no full path enumeration)."""
    pair_risks: dict[tuple[str, str], float] = {}
    for scenario in scenarios:
        start = ag.start_node(scenario)
        for goal in goals:
            found = ag.best_path(graph, start, goal)
            pair_risks[(goal["id"], scenario["id"])] = found[1]["risk"] if found is not None else 0.0
    return pair_risks, sum(pair_risks.values())


def evaluate_subset(
    model: dict,
    cvss: dict[str, str],
    mitigation_ids: list[str] | tuple[str, ...] | set[str],
    *,
    enumerate_paths: bool = True,
    scale_kinds: frozenset[str] | None = None,
) -> Evaluation:
    """Apply `mitigation_ids` to a deep copy of `model` and evaluate risk via script/ag.py."""
    by_id = validate_mitigations(model)
    ordered = tuple(sorted(set(mitigation_ids)))
    cost = sum(by_id[mid]["cost"] for mid in ordered)
    modified, time_factor = apply_mitigations(model, ordered)
    scenarios = sorted(modified["attacker_scenarios"], key=lambda s: s["id"])
    goals = sorted(modified["goals"], key=lambda g: g["id"])

    if enumerate_paths:
        if math.isclose(time_factor, 1.0, rel_tol=0.0, abs_tol=1e-15):
            analysis = ag.analyse(modified, cvss)
            pair_risks = {}
            pair_paths = {}
            for res in analysis["results"]:
                key = (res["goal"], res["scenario"])
                ranking = res["ranking"]
                pair_paths[key] = len(ranking)
                pair_risks[key] = ranking[0][1]["risk"] if ranking else 0.0
        else:
            graph = scale_graph(ag.build(modified, cvss), time_factor, scale_kinds=scale_kinds)
            pair_risks = {}
            pair_paths = {}
            for scenario in scenarios:
                start = ag.start_node(scenario)
                for goal in goals:
                    paths = ag.all_paths(graph, start, goal)
                    ranking = ag.ranked(paths)
                    key = (goal["id"], scenario["id"])
                    pair_paths[key] = len(ranking)
                    pair_risks[key] = ranking[0][1]["risk"] if ranking else 0.0
        return Evaluation(
            mitigations=ordered,
            cost=cost,
            pair_risks=pair_risks,
            pair_paths=pair_paths,
            total_risk=sum(pair_risks.values()),
            total_paths=sum(pair_paths.values()),
        )

    graph = scale_graph(ag.build(modified, cvss), time_factor, scale_kinds=scale_kinds)
    pair_risks, total_risk = evaluate_graph_fast(graph, scenarios, goals)
    return Evaluation(
        mitigations=ordered,
        cost=cost,
        pair_risks=pair_risks,
        pair_paths={},
        total_risk=total_risk,
        total_paths=-1,
    )


# ---------------------------------------------------------------- optimization solvers


def _edge_key(edge: ag.Edge) -> tuple[tuple[str, str], tuple[str, str], str]:
    return (edge.source, edge.target, edge.step.id)


def _mitigation_edge_removals(
    model: dict,
    cvss: dict[str, str],
    base_graph: ag.AttackGraph,
) -> dict[str, frozenset[tuple[tuple[str, str], tuple[str, str], str]]]:
    """Exact set of baseline MultiGraph edges removed by each structural mitigation."""
    base_keys = {_edge_key(e) for e in base_graph.edges}
    out: dict[str, frozenset[tuple[tuple[str, str], tuple[str, str], str]]] = {}
    for mit in model["mitigations"]:
        if mit["type"] in ("scale_time", "detect_only"):
            out[mit["id"]] = frozenset()
            continue
        modified, _ = apply_mitigations(model, [mit["id"]])
        reduced = ag.build(modified, cvss)
        red_keys = {_edge_key(e) for e in reduced.edges}
        if not red_keys <= base_keys:
            raise MitigationError(f"{mit['id']} introduced unexpected graph edges")
        out[mit["id"]] = frozenset(base_keys - red_keys)
    return out


def _subgraph_without(
    base_graph: ag.AttackGraph,
    removed_keys: set[tuple[tuple[str, str], tuple[str, str], str]],
) -> ag.AttackGraph:
    kept = [e for e in base_graph.edges if _edge_key(e) not in removed_keys]
    return ag.AttackGraph(base_graph.steps, base_graph.useless, kept)


def solve_greedy(
    model: dict,
    cvss: dict[str, str],
    budget: int,
    *,
    static: bool = False,
) -> tuple[Evaluation, list[dict]]:
    """Greedy mitigation selection within `budget`.

    Default (`static=False`): iterative greedy recomputing marginal risk reduction per euro
    at each step, stopping when no affordable mitigation strictly reduces total risk.
    With `static=True`: ranks mitigations once from single-mitigation baseline risk reduction
    per euro and packs them in order within budget (sensitivity comparison).
    """
    by_id = validate_mitigations(model)
    mit_ids = sorted(by_id)
    base_eval = evaluate_subset(model, cvss, [], enumerate_paths=False)

    if static:
        ranked_candidates = []
        for mid in mit_ids:
            cost = by_id[mid]["cost"]
            if cost <= 0:
                raise MitigationError(f"{mid}: positive cost required for risk-reduction-per-cost ratio")
            single = evaluate_subset(model, cvss, [mid], enumerate_paths=False)
            gain = base_eval.total_risk - single.total_risk
            if gain > EPS:
                ratio = gain / cost
                ranked_candidates.append(((-round(ratio, 12), -round(gain, 12), cost, mid), mid, gain, cost))
        ranked_candidates.sort(key=lambda item: item[0])
        chosen: list[str] = []
        spent = 0
        trace: list[dict] = []
        for _, mid, gain, cost in ranked_candidates:
            if spent + cost <= budget:
                chosen.append(mid)
                spent += cost
                trace.append({"step": len(chosen), "mitigation": mid, "cost": cost, "baseline_gain": gain})
        return evaluate_subset(model, cvss, chosen, enumerate_paths=True), trace

    chosen = []
    spent = 0
    current_risk = base_eval.total_risk
    trace = []
    while True:
        best = None
        for mid in mit_ids:
            if mid in chosen:
                continue
            cost = by_id[mid]["cost"]
            if spent + cost > budget:
                continue
            if cost <= 0:
                raise MitigationError(f"{mid}: positive cost required for risk-reduction-per-cost ratio")
            cand = evaluate_subset(model, cvss, [*chosen, mid], enumerate_paths=False)
            gain = current_risk - cand.total_risk
            if gain > EPS:
                ratio = gain / cost
                key = (-round(ratio, 12), -round(gain, 12), cost, mid)
                if best is None or key < best[0]:
                    best = (key, mid, gain, cand.total_risk, cost)
        if best is None:
            break
        _, mid, gain, new_risk, cost = best
        chosen.append(mid)
        spent += cost
        current_risk = new_risk
        trace.append(
            {
                "step": len(chosen),
                "mitigation": mid,
                "cost": cost,
                "marginal_gain": gain,
                "ratio": gain / cost,
                "risk_after": new_risk,
            }
        )
    return evaluate_subset(model, cvss, chosen, enumerate_paths=True), trace


def solve_exact(
    model: dict,
    cvss: dict[str, str],
    budget: int,
    base_analysis: dict | None = None,
) -> tuple[Evaluation, dict]:
    """Exact optimal mitigation selection within `budget` via pruned branch-and-bound.

    1. Prunes `detect_only` mitigations and structural mitigations that touch zero edges on
       any baseline attack path (provably exact because edge removal is monotone).
    2. Splits over every feasible combination of `scale_time` mitigations (M14 = 0 and M14 = 1).
    3. Within each fixed time-scaling subproblem, runs exact branch-and-bound using the
       monotone lower bound obtained by enabling all remaining affordable active mitigations.
    4. Ties are broken by (lowest risk, lowest cost, fewest surviving paths, lexicographical IDs)
       (A-18), and the winning subset is cross-checked by full `evaluate_subset(..., enumerate_paths=True)`.
    """
    by_id = validate_mitigations(model)
    analysis = base_analysis if base_analysis is not None else ag.analyse(model, cvss)
    base_graph: ag.AttackGraph = analysis["graph"]
    scenarios = sorted(model["attacker_scenarios"], key=lambda s: s["id"])
    goals = sorted(model["goals"], key=lambda g: g["id"])

    # Edges appearing on at least one baseline attack path.
    path_edge_keys = {_edge_key(e) for r in analysis["results"] for p, _ in r["ranking"] for e in p}
    removals = _mitigation_edge_removals(model, cvss, base_graph)

    scale_mids = sorted(mid for mid, mit in by_id.items() if mit["type"] == "scale_time")
    active_structural = sorted(
        mid
        for mid, mit in by_id.items()
        if mit["type"] not in ("scale_time", "detect_only") and bool(removals[mid] & path_edge_keys)
    )
    pruned_inactive = sorted(
        mid
        for mid, mit in by_id.items()
        if mit["type"] == "detect_only"
        or (mit["type"] != "scale_time" and not bool(removals[mid] & path_edge_keys))
    )

    # Order active structural mitigations by decreasing single-mitigation risk reduction per euro
    # so branch-and-bound finds tight upper bounds immediately.
    base_risk = evaluate_graph_fast(base_graph, scenarios, goals)[1]
    order_scores = {}
    for mid in active_structural:
        sub_risk = evaluate_graph_fast(_subgraph_without(base_graph, set(removals[mid])), scenarios, goals)[1]
        gain = base_risk - sub_risk
        order_scores[mid] = (-round(gain / max(by_id[mid]["cost"], 1), 12), by_id[mid]["cost"], mid)
    active_structural.sort(key=lambda mid: order_scores[mid])

    # Enumerate all feasible combinations of scale_time mitigations (here: [] and ["M14"]).
    scale_combos: list[tuple[str, ...]] = [()]
    for smid in scale_mids:
        scale_combos += [(*combo, smid) for combo in scale_combos]

    # Seed best solution with the iterative greedy solution (guaranteed feasible upper bound).
    greedy_seed, _ = solve_greedy(model, cvss, budget, static=False)
    best_key = (
        round(greedy_seed.total_risk, 12),
        greedy_seed.cost,
        greedy_seed.total_paths,
        greedy_seed.mitigations,
    )
    best_subset: tuple[str, ...] = greedy_seed.mitigations

    nodes_visited = 0
    nodes_pruned = 0
    n_active = len(active_structural)
    costs = [by_id[mid]["cost"] for mid in active_structural]
    rem_sets = [removals[mid] for mid in active_structural]

    def dfs(
        idx: int,
        spent: int,
        chosen: list[str],
        removed: frozenset,
        scale_combo: tuple[str, ...],
        scaled_base: ag.AttackGraph,
    ) -> None:
        nonlocal best_key, best_subset, nodes_visited, nodes_pruned
        nodes_visited += 1

        # Evaluate current partial subset as a candidate solution.
        cur_graph = _subgraph_without(scaled_base, set(removed))
        _, cur_risk = evaluate_graph_fast(cur_graph, scenarios, goals)
        cur_r = round(cur_risk, 12)
        if (cur_r, spent) <= (best_key[0], best_key[1]):
            # Only count full paths when tied or strictly improving on (risk, cost).
            cand_tuple = tuple(sorted([*scale_combo, *chosen]))
            cand_paths = sum(
                len(ag.all_paths(cur_graph, ag.start_node(s), g)) for s in scenarios for g in goals
            )
            cand_key = (cur_r, spent, cand_paths, cand_tuple)
            if cand_key < best_key:
                best_key = cand_key
                best_subset = cand_tuple

        if idx == n_active:
            return

        # Monotone lower bound: apply ALL remaining individually-affordable active mitigations.
        lb_removed = set(removed)
        any_affordable = False
        for j in range(idx, n_active):
            if spent + costs[j] <= budget:
                lb_removed.update(rem_sets[j])
                any_affordable = True
        if not any_affordable:
            return

        lb_risk = round(
            evaluate_graph_fast(_subgraph_without(scaled_base, lb_removed), scenarios, goals)[1], 12
        )
        # Adding more mitigations can never decrease `spent` (all costs >= 0), and cannot beat `lb_risk`.
        if lb_risk > best_key[0] + EPS:
            nodes_pruned += 1
            return
        if (
            abs(lb_risk - best_key[0]) <= EPS
            and spent >= best_key[1]
            and all(costs[j] > 0 for j in range(idx, n_active))
        ):
            nodes_pruned += 1
            return

        # Branch 1: include active_structural[idx] if affordable.
        if spent + costs[idx] <= budget:
            dfs(
                idx + 1,
                spent + costs[idx],
                [*chosen, active_structural[idx]],
                removed | rem_sets[idx],
                scale_combo,
                scaled_base,
            )
        # Branch 2: exclude active_structural[idx].
        dfs(idx + 1, spent, chosen, removed, scale_combo, scaled_base)

    for scale_combo in scale_combos:
        scale_cost = sum(by_id[mid]["cost"] for mid in scale_combo)
        if scale_cost > budget:
            continue
        tf = 1.0
        for mid in scale_combo:
            tf *= float(by_id[mid]["factor"])
        scaled_base = scale_graph(base_graph, tf)
        dfs(0, scale_cost, [], frozenset(), scale_combo, scaled_base)

    # Full cross-check on a deep-copied model through apply_mitigations + ag.analyse.
    verified = evaluate_subset(model, cvss, best_subset, enumerate_paths=True)
    if (
        not math.isclose(verified.total_risk, best_key[0], rel_tol=0.0, abs_tol=1e-9)
        or verified.cost != best_key[1]
        or verified.total_paths != best_key[2]
    ):
        raise MitigationError(
            f"exact solver verification mismatch: solver={best_key}, verified="
            f"({verified.total_risk}, {verified.cost}, {verified.total_paths})"
        )

    stats = {
        "active_structural": active_structural,
        "scale_mitigations": scale_mids,
        "pruned_inactive": pruned_inactive,
        "nodes_visited": nodes_visited,
        "nodes_pruned": nodes_pruned,
    }
    return verified, stats


def _make_fast_stride_eliminator(
    model: dict,
    threats_rows: list[dict[str, str]],
    triggers_rows: list[dict[str, str]],
):
    """Pre-index Task 2 triggers so `eliminated_count(mit_ids)` runs without deep-copying `model`."""
    by_id = validate_mitigations(model)
    orig_vuln_service = {
        (h["id"], v["cve"]): v["service"] for h in model["hosts"] for v in h["vulnerabilities"]
    }
    orig_mc_service = {
        (h["id"], c["id"]): c["service"] for h in model["hosts"] for c in h["misconfigurations"]
    }
    orig_service_port = {
        (h["id"], s["name"]): s["port"] for h in model["hosts"] for s in h["services"]
    }
    orig_hosts = {h["id"]: h for h in model["hosts"]}
    ext_flow_dst = {f["src"]: f["dst"] for f in model["data_flows"] if f["src"].startswith("ext-")}
    insider = next((s["entry_host"] for s in model["attacker_scenarios"] if "entry_host" in s), None)

    service_reach = [e for e in model["reachability"] if e["service_reachable"]]
    mit_patches: dict[str, frozenset[tuple[str, str]]] = {}
    mit_mcs: dict[str, frozenset[str]] = {}
    mit_trusts: dict[str, frozenset[str]] = {}
    mit_blocked_idx: dict[str, frozenset[int]] = {}
    for mid, mit in by_id.items():
        mit_patches[mid] = frozenset(tuple(t) for t in mit.get("targets", [])) if mit["type"] == "patch" else frozenset()
        mit_mcs[mid] = frozenset(mit.get("targets", [])) if mit["type"] == "fix_misconfig" else frozenset()
        mit_trusts[mid] = frozenset(mit.get("trusts", [])) if mit["type"] == "remove_trust" else frozenset()
        if mit["type"] == "block_flow":
            flows = mit["flows"]
            mit_blocked_idx[mid] = frozenset(
                i
                for i, e in enumerate(service_reach)
                if any(
                    _endpoint_matches(e["src"], e["src_zone"], bs)
                    and _endpoint_matches(e["dst"], e["dst_zone"], bd)
                    and e["port"] == bp
                    for bs, bd, bp in flows
                )
            )
        else:
            mit_blocked_idx[mid] = frozenset()

    primary_triggers = []
    dep_triggers = []
    threat_triggers: dict[str, list[int]] = defaultdict(list)
    for idx, row in enumerate(triggers_rows):
        if row["status"] != "used":
            continue
        for tid in row["threats"].split():
            threat_triggers[tid].append(idx)
        kind, elem, ref = row["kind"], row["element"], row["ref"]
        if kind in ("logging", "credentials"):
            basis_host = ref if kind == "logging" else ext_flow_dst[elem]
            dep_triggers.append((idx, basis_host, tuple(row["basis"].split())))
        elif kind == "vulnerability":
            port = orig_service_port[(elem, orig_vuln_service[(elem, ref)])]
            sources = tuple(row["sources"].split())
            primary_triggers.append((idx, kind, elem, ref, port, sources))
        elif kind == "misconfiguration":
            port = orig_service_port[(elem, orig_mc_service[(elem, ref)])]
            sources = tuple(row["sources"].split())
            primary_triggers.append((idx, kind, elem, ref, port, sources))
        elif kind == "trust":
            primary_triggers.append((idx, kind, elem, ref, 0, (row["sources"].strip(),)))
        elif kind == "internet":
            ports = tuple(s["port"] for s in orig_hosts[elem]["services"] if s["port"] > 0) if elem in orig_hosts else ()
            primary_triggers.append((idx, kind, elem, ref, ports, ()))
        elif kind == "flow":
            primary_triggers.append((idx, kind, elem, ref, 0, ()))
        elif kind == "unauthenticated":
            primary_triggers.append((idx, kind, elem, ref, _receiving_service(model, ref), tuple(row["sources"].split())))
        else:
            raise MitigationError(f"unknown trigger kind {kind!r} in output/task2/triggers.csv")

    threat_trig_lists = [threat_triggers[th["id"]] for th in threats_rows]

    def eliminated_count(mit_ids: set[str] | list[str] | tuple[str, ...]) -> int:
        patched: set[tuple[str, str]] = set()
        fixed_mc: set[str] = set()
        removed_tr: set[str] = set()
        blocked: set[int] = set()
        for mid in mit_ids:
            patched.update(mit_patches[mid])
            fixed_mc.update(mit_mcs[mid])
            removed_tr.update(mit_trusts[mid])
            blocked.update(mit_blocked_idx[mid])

        reach_port: dict[tuple[str, int], set[str]] = defaultdict(set)
        reached: set[str] = set()
        for i, e in enumerate(service_reach):
            if i not in blocked:
                reach_port[(e["dst"], e["port"])].add(e["src"])
                if e["src"] != e["dst"]:
                    reached.add(e["dst"])

        active: set[int] = set()
        active_hr: set[tuple[str, str]] = set()
        for idx, kind, elem, ref, port_info, sources in primary_triggers:
            keep = True
            if kind == "vulnerability":
                if (elem, ref) in patched:
                    keep = False
                elif sources != ("local",) and port_info > 0:
                    still = reach_port[(elem, port_info)] | ({elem} if elem == insider else set())
                    if not any(s in still for s in sources):
                        keep = False
            elif kind == "misconfiguration":
                if ref in fixed_mc or not any(s in reach_port[(elem, port_info)] for s in sources):
                    keep = False
            elif kind == "trust":
                # A-14: usable from its holder or from any other host that still reaches the target.
                if ref in removed_tr or elem not in reached:
                    keep = False
            elif kind == "internet" and port_info and not any(
                ag.INTERNET in reach_port[(elem, p)] for p in port_info
            ) or kind == "unauthenticated" and not any(s in reach_port[port_info] for s in sources):
                keep = False
            if keep:
                active.add(idx)
                active_hr.add((elem, ref))

        for idx, basis_host, basis_refs in dep_triggers:
            if any((basis_host, b) in active_hr for b in basis_refs):
                active.add(idx)

        return sum(1 for tlist in threat_trig_lists if not any(i in active for i in tlist))

    return eliminated_count


def solve_exact_stride_extended(
    model: dict,
    cvss: dict[str, str],
    threats_rows: list[dict[str, str]],
    triggers_rows: list[dict[str, str]],
    budget: int,
    target_risk: float,
    base_analysis: dict | None = None,
) -> tuple[Evaluation, dict]:
    """Exact secondary 60% solver: among subsets within `budget` achieving `target_risk`,
    maximise Task 2 STRIDE threats structurally eliminated (ties: lowest cost, fewest
    surviving attack paths, lexicographical mitigation IDs).
    """
    by_id = validate_mitigations(model)
    analysis = base_analysis if base_analysis is not None else ag.analyse(model, cvss)
    base_graph: ag.AttackGraph = analysis["graph"]
    scenarios = sorted(model["attacker_scenarios"], key=lambda s: s["id"])
    goals = sorted(model["goals"], key=lambda g: g["id"])

    path_edge_keys = {_edge_key(e) for r in analysis["results"] for p, _ in r["ranking"] for e in p}
    removals = _mitigation_edge_removals(model, cvss, base_graph)
    elim_count = _make_fast_stride_eliminator(model, threats_rows, triggers_rows)

    all_structural = sorted(mid for mid, m in by_id.items() if m["type"] not in ("scale_time", "detect_only"))
    full_elim = elim_count(all_structural)
    # Keep every structural mitigation that affects at least one attack path OR can affect STRIDE elimination.
    active_structural = sorted(
        mid
        for mid in all_structural
        if bool(removals[mid] & path_edge_keys)
        or elim_count([mid]) > 0
        or elim_count([x for x in all_structural if x != mid]) < full_elim
    )
    # Order by decreasing marginal STRIDE elimination per euro (then cost) for tight bounds.
    active_structural.sort(
        key=lambda mid: (
            -(full_elim - elim_count([x for x in all_structural if x != mid])) / max(by_id[mid]["cost"], 1),
            by_id[mid]["cost"],
            mid,
        )
    )

    scale_mids = sorted(mid for mid, mit in by_id.items() if mit["type"] == "scale_time")
    scale_combos: list[tuple[str, ...]] = [()]
    for smid in scale_mids:
        scale_combos += [(*combo, smid) for combo in scale_combos]

    target_r = round(target_risk, 12)
    best_key: tuple[int, int, int, tuple[str, ...]] | None = None
    best_subset: tuple[str, ...] | None = None
    nodes_visited = 0
    nodes_pruned = 0

    n_active = len(active_structural)
    costs = [by_id[mid]["cost"] for mid in active_structural]
    rem_sets = [removals[mid] for mid in active_structural]

    def dfs(
        idx: int,
        spent: int,
        chosen: list[str],
        removed: frozenset,
        scale_combo: tuple[str, ...],
        scaled_base: ag.AttackGraph,
    ) -> None:
        nonlocal best_key, best_subset, nodes_visited, nodes_pruned
        nodes_visited += 1

        cur_graph = _subgraph_without(scaled_base, set(removed))
        _, cur_risk = evaluate_graph_fast(cur_graph, scenarios, goals)
        cur_r = round(cur_risk, 12)
        if cur_r <= target_r + EPS:
            el = elim_count(chosen)
            if best_key is None or (-el, spent) <= (best_key[0], best_key[1]):
                cand_tuple = tuple(sorted([*scale_combo, *chosen]))
                cand_paths = sum(
                    len(ag.all_paths(cur_graph, ag.start_node(s), g)) for s in scenarios for g in goals
                )
                cand_key = (-el, spent, cand_paths, cand_tuple)
                if best_key is None or cand_key < best_key:
                    best_key = cand_key
                    best_subset = cand_tuple

        if idx == n_active:
            return

        # Monotone bounds with all remaining individually-affordable active mitigations enabled.
        lb_removed = set(removed)
        ub_chosen = list(chosen)
        any_affordable = False
        for j in range(idx, n_active):
            if spent + costs[j] <= budget:
                lb_removed.update(rem_sets[j])
                ub_chosen.append(active_structural[j])
                any_affordable = True
        if not any_affordable:
            return

        lb_risk = round(
            evaluate_graph_fast(_subgraph_without(scaled_base, lb_removed), scenarios, goals)[1], 12
        )
        if lb_risk > target_r + EPS:
            nodes_pruned += 1
            return

        if best_key is not None:
            ub_elim = elim_count(ub_chosen)
            if -ub_elim > best_key[0]:
                nodes_pruned += 1
                return
            if -ub_elim == best_key[0] and spent >= best_key[1] and all(costs[j] > 0 for j in range(idx, n_active)):
                nodes_pruned += 1
                return

        if spent + costs[idx] <= budget:
            dfs(
                idx + 1,
                spent + costs[idx],
                [*chosen, active_structural[idx]],
                removed | rem_sets[idx],
                scale_combo,
                scaled_base,
            )
        dfs(idx + 1, spent, chosen, removed, scale_combo, scaled_base)

    for scale_combo in scale_combos:
        scale_cost = sum(by_id[mid]["cost"] for mid in scale_combo)
        if scale_cost > budget:
            continue
        tf = 1.0
        for mid in scale_combo:
            tf *= float(by_id[mid]["factor"])
        scaled_base = scale_graph(base_graph, tf)
        dfs(0, scale_cost, [], frozenset(), scale_combo, scaled_base)

    if best_key is None or best_subset is None:
        raise MitigationError(f"no subset within budget {budget} achieves target risk {target_risk}")

    verified = evaluate_subset(model, cvss, best_subset, enumerate_paths=True)
    cov_check = _threat_coverage_for_plan(model, threats_rows, triggers_rows, best_subset)
    verified_elim = sum(1 for info in cov_check.values() if info["status"] == "eliminated")
    if (
        verified_elim != -best_key[0]
        or verified.cost != best_key[1]
        or verified.total_paths != best_key[2]
        or round(verified.total_risk, 12) > target_r + 1e-9
    ):
        raise MitigationError(f"STRIDE-extended solver mismatch: {best_key} vs {verified_elim}/{verified}")

    return verified, {
        "eliminated_threats": verified_elim,
        "nodes_visited": nodes_visited,
        "nodes_pruned": nodes_pruned,
    }


# ---------------------------------------------------------------- critical element & CVSS comparison


def analyse_critical_elements(
    model: dict,
    cvss: dict[str, str],
    cvss_scores: dict[str, float],
    base_analysis: dict,
) -> tuple[list[dict], list[dict]]:
    """Compute path-breaking counts and single-removal risk reductions.

    Returns:
      - `elements`: ranked atomic elements (per-host CVEs, trusts, misconfigs, block_flow
        mitigations, and top single MultiGraph edges).
      - `cvss_rows`: all 24 (host, cve) vulnerability instances comparing CVSS rank vs.
        path-breaking rank and single-removal goal risk reduction.
    """
    base_graph: ag.AttackGraph = base_analysis["graph"]
    scenarios = sorted(model["attacker_scenarios"], key=lambda s: s["id"])
    goals = sorted(model["goals"], key=lambda g: g["id"])
    base_risk = evaluate_graph_fast(base_graph, scenarios, goals)[1]
    total_paths = sum(len(r["ranking"]) for r in base_analysis["results"])

    # Count paths per atomic element (kind, host/dst, id) and per single edge (src, dst, id).
    elem_paths: Counter[tuple[str, str, str]] = Counter()
    elem_goal: dict[tuple[str, str, str], Counter[str]] = defaultdict(Counter)
    edge_paths: Counter[tuple[str, str, str]] = Counter()
    edge_goal: dict[tuple[str, str, str], Counter[str]] = defaultdict(Counter)

    for res in base_analysis["results"]:
        gid = res["goal"]
        for path, _ in res["ranking"]:
            for key in {(e.step.kind, e.step.dst, e.step.id) for e in path}:
                elem_paths[key] += 1
                elem_goal[key][gid] += 1
            for ekey in {(e.step.src, e.step.dst, e.step.id) for e in path}:
                edge_paths[ekey] += 1
                edge_goal[ekey][gid] += 1

    # Map each (host, cve) to its patch mitigation if one exists.
    patch_for: dict[tuple[str, str], tuple[str, int]] = {}
    for mit in model["mitigations"]:
        if mit["type"] == "patch":
            for hid, cve in mit["targets"]:
                patch_for[(hid, cve)] = (mit["id"], mit["cost"])

    # Compute single-removal risk reduction for every (kind, dst, id) present in model.
    def single_elem_risk_red(kind: str, dst: str, ident: str) -> float:
        kept = [e for e in base_graph.edges if not (e.step.kind == kind and e.step.dst == dst and e.step.id == ident)]
        new_risk = evaluate_graph_fast(ag.AttackGraph(base_graph.steps, base_graph.useless, kept), scenarios, goals)[1]
        return base_risk - new_risk

    elements: list[dict] = []
    # 1. All 24 per-host vulnerability instances
    cvss_rows: list[dict] = []
    for host in sorted(model["hosts"], key=lambda h: h["id"]):
        for vuln in sorted(host["vulnerabilities"], key=lambda v: v["cve"]):
            hid, cve = host["id"], vuln["cve"]
            key = ("vulnerability", hid, cve)
            cnt = elem_paths[key]
            red = single_elem_risk_red("vulnerability", hid, cve)
            mit_id, mit_cost = patch_for.get((hid, cve), ("", 0))
            row = {
                "element_kind": "vulnerability",
                "host": hid,
                "id": cve,
                "label": f"{hid}:{cve}",
                "cvss_score": cvss_scores[cve],
                "paths_broken": cnt,
                "paths_broken_pct": round(100.0 * cnt / total_paths, 4) if total_paths else 0.0,
                "g1_broken": elem_goal[key]["G1"],
                "g2_broken": elem_goal[key]["G2"],
                "g3_broken": elem_goal[key]["G3"],
                "single_risk_reduction": round(red, 4),
                "mitigation_id": mit_id,
                "mitigation_cost": mit_cost if mit_id else "",
            }
            elements.append(row)
            cvss_rows.append({k: v for k, v in row.items() if k not in ("element_kind", "label")})

    # 2. All 9 trust relations
    for tr in sorted(model["trust_relations"], key=lambda t: t["id"]):
        key = ("trust", tr["to_host"], tr["id"])
        cnt = elem_paths[key]
        red = single_elem_risk_red("trust", tr["to_host"], tr["id"])
        mit_ids = [m["id"] for m in model["mitigations"] if m["type"] == "remove_trust" and tr["id"] in m["trusts"]]
        elements.append(
            {
                "element_kind": "trust",
                "host": f"{tr['from_host']}->{tr['to_host']}",
                "id": tr["id"],
                "label": f"{tr['id']} ({tr['from_host']}->{tr['to_host']})",
                "cvss_score": "",
                "paths_broken": cnt,
                "paths_broken_pct": round(100.0 * cnt / total_paths, 4) if total_paths else 0.0,
                "g1_broken": elem_goal[key]["G1"],
                "g2_broken": elem_goal[key]["G2"],
                "g3_broken": elem_goal[key]["G3"],
                "single_risk_reduction": round(red, 4),
                "mitigation_id": " ".join(mit_ids),
                "mitigation_cost": "",
            }
        )

    # 3. All 2 misconfigurations
    for host in sorted(model["hosts"], key=lambda h: h["id"]):
        for mc in sorted(host["misconfigurations"], key=lambda c: c["id"]):
            key = ("misconfiguration", host["id"], mc["id"])
            cnt = elem_paths[key]
            red = single_elem_risk_red("misconfiguration", host["id"], mc["id"])
            mit_ids = [
                m["id"] for m in model["mitigations"] if m["type"] == "fix_misconfig" and mc["id"] in m["targets"]
            ]
            elements.append(
                {
                    "element_kind": "misconfiguration",
                    "host": host["id"],
                    "id": mc["id"],
                    "label": f"{host['id']}:{mc['id']}",
                    "cvss_score": "",
                    "paths_broken": cnt,
                    "paths_broken_pct": round(100.0 * cnt / total_paths, 4) if total_paths else 0.0,
                    "g1_broken": elem_goal[key]["G1"],
                    "g2_broken": elem_goal[key]["G2"],
                    "g3_broken": elem_goal[key]["G3"],
                    "single_risk_reduction": round(red, 4),
                    "mitigation_id": " ".join(mit_ids),
                    "mitigation_cost": "",
                }
            )

    # 4. Block-flow mitigations (M10, M11, M13)
    removals = _mitigation_edge_removals(model, cvss, base_graph)
    for mit in sorted((m for m in model["mitigations"] if m["type"] == "block_flow"), key=lambda m: m["id"]):
        rem = removals[mit["id"]]
        cnt = 0
        g_cnt: Counter[str] = Counter()
        for res in base_analysis["results"]:
            gid = res["goal"]
            for path, _ in res["ranking"]:
                if any(_edge_key(e) in rem for e in path):
                    cnt += 1
                    g_cnt[gid] += 1
        red = base_risk - evaluate_graph_fast(_subgraph_without(base_graph, set(rem)), scenarios, goals)[1]
        elements.append(
            {
                "element_kind": "flow_block",
                "host": "; ".join(f"{s}->{d}:{p}" for s, d, p in mit["flows"]),
                "id": mit["id"],
                "label": f"{mit['id']} (block_flow)",
                "cvss_score": "",
                "paths_broken": cnt,
                "paths_broken_pct": round(100.0 * cnt / total_paths, 4) if total_paths else 0.0,
                "g1_broken": g_cnt["G1"],
                "g2_broken": g_cnt["G2"],
                "g3_broken": g_cnt["G3"],
                "single_risk_reduction": round(red, 4),
                "mitigation_id": mit["id"],
                "mitigation_cost": mit["cost"],
            }
        )

    # 5. Top 10 single directed MultiGraph edges (src -> dst via step)
    top_edges = sorted(edge_paths.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    for (src, dst, sid), cnt in top_edges:
        kept = [e for e in base_graph.edges if not (e.step.src == src and e.step.dst == dst and e.step.id == sid)]
        red = base_risk - evaluate_graph_fast(ag.AttackGraph(base_graph.steps, base_graph.useless, kept), scenarios, goals)[1]
        elements.append(
            {
                "element_kind": "single_edge",
                "host": f"{src}->{dst}",
                "id": sid,
                "label": f"{src}->{dst} ({sid})",
                "cvss_score": cvss_scores.get(sid, ""),
                "paths_broken": cnt,
                "paths_broken_pct": round(100.0 * cnt / total_paths, 4) if total_paths else 0.0,
                "g1_broken": edge_goal[(src, dst, sid)]["G1"],
                "g2_broken": edge_goal[(src, dst, sid)]["G2"],
                "g3_broken": edge_goal[(src, dst, sid)]["G3"],
                "single_risk_reduction": round(red, 4),
                "mitigation_id": "",
                "mitigation_cost": "",
            }
        )

    elements.sort(
        key=lambda r: (-r["paths_broken"], -r["single_risk_reduction"], r["element_kind"], r["label"])
    )

    # Add CVSS rank and path-breaking rank to cvss_rows
    cvss_sorted = sorted(cvss_rows, key=lambda r: (-r["cvss_score"], r["host"], r["id"]))
    for rank, r in enumerate(cvss_sorted, start=1):
        r["cvss_rank"] = rank
    path_sorted = sorted(cvss_rows, key=lambda r: (-r["paths_broken"], -r["single_risk_reduction"], r["host"], r["id"]))
    for rank, r in enumerate(path_sorted, start=1):
        r["path_rank"] = rank
    cvss_rows.sort(key=lambda r: (r["cvss_rank"], r["host"], r["id"]))
    return elements, cvss_rows


def solve_cvss_first(
    model: dict,
    cvss: dict[str, str],
    cvss_scores: dict[str, float],
    budget: int,
) -> Evaluation:
    """Naive baseline: pick `patch` mitigations strictly by highest target CVSS base score first.

    Deterministic tie-breaking: highest max CVSS score among targets, lowest cost, lexicographical id.
    """
    patches = [m for m in model["mitigations"] if m["type"] == "patch"]
    ranked_patches = sorted(
        patches,
        key=lambda m: (-max(cvss_scores[cve] for _, cve in m["targets"]), m["cost"], m["id"]),
    )
    chosen: list[str] = []
    spent = 0
    for mit in ranked_patches:
        if spent + mit["cost"] <= budget:
            chosen.append(mit["id"])
            spent += mit["cost"]
    return evaluate_subset(model, cvss, chosen, enumerate_paths=True)


# ---------------------------------------------------------------- Task 2 STRIDE residual risk


def _active_triggers_after(
    model: dict,
    triggers_rows: list[dict[str, str]],
    mitigation_ids: list[str] | tuple[str, ...] | set[str],
) -> tuple[set[int], bool]:
    """Propagate mitigation removals over Task 2 `triggers.csv` (strictly per A-21).

    Returns (active_row_indices, has_scale_time).
    Matches `stride.elicit()` on the mitigated model (cross-verified in test/test_mitigate.py).
    """
    modified, time_factor = apply_mitigations(model, mitigation_ids)
    has_scale_time = not math.isclose(time_factor, 1.0, rel_tol=0.0, abs_tol=1e-15)

    hosts_by_id = {h["id"]: h for h in modified["hosts"]}
    flows_by_id = {f["flow"]: f for f in modified["data_flows"]}
    remaining_trusts = {t["id"] for t in modified["trust_relations"]}
    insider = next((s["entry_host"] for s in modified["attacker_scenarios"] if "entry_host" in s), None)

    # Index remaining service-reachable connections in the mitigated model.
    reach_port: dict[tuple[str, int], set[str]] = defaultdict(set)
    reach_pair: set[tuple[str, str]] = set()
    for e in modified["reachability"]:
        if e["service_reachable"]:
            reach_port[(e["dst"], e["port"])].add(e["src"])
            reach_pair.add((e["src"], e["dst"]))

    # Index original host services & vulnerabilities for port lookups.
    orig_hosts = {h["id"]: h for h in model["hosts"]}
    orig_vuln_service = {
        (h["id"], v["cve"]): v["service"] for h in model["hosts"] for v in h["vulnerabilities"]
    }
    orig_mc_service = {
        (h["id"], c["id"]): c["service"] for h in model["hosts"] for c in h["misconfigurations"]
    }
    orig_service_port = {
        (h["id"], s["name"]): s["port"] for h in model["hosts"] for s in h["services"]
    }
    ext_flow_dst = {f["src"]: f["dst"] for f in model["data_flows"] if f["src"].startswith("ext-")}

    # Step 1: evaluate primary (non-basis) triggers.
    active: set[int] = set()
    active_by_host_ref: dict[tuple[str, str], list[int]] = defaultdict(list)
    active_host_acting: set[str] = set()

    for idx, row in enumerate(triggers_rows):
        if row["status"] != "used":
            continue
        kind = row["kind"]
        elem = row["element"]
        ref = row["ref"]
        if kind in ("logging", "credentials"):
            continue

        keep = True
        if kind == "vulnerability":
            rem_cves = {v["cve"] for v in hosts_by_id[elem]["vulnerabilities"]}
            if ref not in rem_cves:
                keep = False
            else:
                svc = orig_vuln_service[(elem, ref)]
                port = orig_service_port[(elem, svc)]
                sources = row["sources"].split()
                if sources != ["local"] and port > 0:
                    still = reach_port[(elem, port)] | ({elem} if elem == insider else set())
                    if not (set(sources) & still):
                        keep = False
        elif kind == "misconfiguration":
            rem_mcs = {c["id"] for c in hosts_by_id[elem]["misconfigurations"]}
            if ref not in rem_mcs:
                keep = False
            else:
                svc = orig_mc_service[(elem, ref)]
                port = orig_service_port[(elem, svc)]
                sources = row["sources"].split()
                if not (set(sources) & reach_port[(elem, port)]):
                    keep = False
        elif kind == "trust":
            # A-14: a credential is used from its holder or from any other host that reaches the target.
            if ref not in remaining_trusts or not any(s != elem for s, d in reach_pair if d == elem):
                keep = False
        elif kind == "unauthenticated":
            # Whoever else reaches the receiving service can still send in the sender's name.
            if not set(row["sources"].split()) & reach_port[_receiving_service(model, ref)]:
                keep = False
        elif kind == "internet":
            if elem in orig_hosts:
                # Remains active if INTERNET still reaches at least one listening service on `elem`.
                ports = [s["port"] for s in orig_hosts[elem]["services"] if s["port"] > 0]
                if not any(ag.INTERNET in reach_port[(elem, p)] for p in ports):
                    keep = False
            elif elem in flows_by_id:
                keep = True  # flow flooding from internet; flows are not removed by mitigations
        elif kind == "flow":
            keep = True
        else:
            raise MitigationError(f"unknown trigger kind {kind!r} in output/task2/triggers.csv")

        if keep:
            active.add(idx)
            active_by_host_ref[(elem, ref)].append(idx)
            cats = set(row["categories"].split())
            if elem in orig_hosts and (cats & {"S", "E", "T"}):
                active_host_acting.add(elem)

    # Step 2: evaluate dependent triggers (`credentials` and `logging`) via `basis`.
    for idx, row in enumerate(triggers_rows):
        if row["status"] != "used":
            continue
        kind = row["kind"]
        if kind not in ("credentials", "logging"):
            continue
        elem = row["element"]
        ref = row["ref"]
        basis_refs = row["basis"].split()
        if not basis_refs:
            raise MitigationError(f"dependent trigger ({elem}, {kind}, {ref}) has empty basis")

        if kind == "logging":
            # For external entities, `ref` is the host receiving the flow; for hosts, `ref == elem`.
            basis_host = ref
            if any(active_by_host_ref[(basis_host, b)] for b in basis_refs):
                active.add(idx)
        elif kind == "credentials":
            basis_host = ext_flow_dst[elem]
            if any(active_by_host_ref[(basis_host, b)] for b in basis_refs):
                active.add(idx)

    return active, has_scale_time


def _threat_coverage_for_plan(
    model: dict,
    threats_rows: list[dict[str, str]],
    triggers_rows: list[dict[str, str]],
    mitigation_ids: list[str] | tuple[str, ...] | set[str],
) -> dict[str, dict[str, str]]:
    """Map each Task 2 threat id -> {structural_status, status, active_triggers}."""
    active_idx, has_scale_time = _active_triggers_after(model, triggers_rows, mitigation_ids)

    # Map threat_id -> list of trigger row indices that originally generated it.
    threat_triggers: dict[str, list[int]] = defaultdict(list)
    for idx, row in enumerate(triggers_rows):
        if row["status"] != "used":
            continue
        for tid in row["threats"].split():
            threat_triggers[tid].append(idx)

    out: dict[str, dict[str, str]] = {}
    for th in threats_rows:
        tid = th["id"]
        orig_idxs = threat_triggers[tid]
        if not orig_idxs:
            raise MitigationError(f"Task 2 threat {tid} has no used trigger in triggers.csv")
        rem_idxs = [i for i in orig_idxs if i in active_idx]
        if not rem_idxs:
            structural = "eliminated"
            status = "eliminated"
        elif len(rem_idxs) < len(orig_idxs):
            structural = "partially_reduced"
            status = "partially_reduced"
        else:
            structural = "unchanged"
            # M14 (EDR) slows exploit/misconfig/trust triggers (and dependent logging/credentials),
            # but leaves all triggers intact and does not mitigate unencrypted-flow interception
            # or volumetric internet DoS flooding.
            slowable = any(
                triggers_rows[i]["kind"] in ("vulnerability", "misconfiguration", "trust", "logging", "credentials")
                for i in rem_idxs
            )
            status = "slowed_only" if (has_scale_time and slowable) else "uncovered"
        rem_refs = " ".join(dict.fromkeys(triggers_rows[i]["ref"] for i in rem_idxs))
        out[tid] = {"structural": structural, "status": status, "remaining_triggers": rem_refs}
    return out


def _catalogue_controls(model: dict) -> dict[str, list[str]]:
    """Trigger -> the catalogue mitigations that remove it: 'H01:CVE-2021-41773', 'MC2', 'T6' as keys."""
    out: dict[str, list[str]] = defaultdict(list)
    for mit in model["mitigations"]:
        if mit["type"] == "patch":
            for hid, cve in mit["targets"]:
                out[f"{hid}:{cve}"].append(mit["id"])
        elif mit["type"] == "fix_misconfig":
            for mc in mit["targets"]:
                out[mc].append(mit["id"])
        elif mit["type"] == "remove_trust":
            for tid in mit["trusts"]:
                out[tid].append(mit["id"])
    return out


def _with_control(ref: str, key: str, controls: dict[str, list[str]]) -> str:
    """`ref`, followed by the catalogue mitigation that removes it, if any."""
    return f"{ref} ({', '.join(controls[key])})" if controls.get(key) else ref


def _specific_actions(elem: str, rem_set: set[str], rows: list[dict[str, str]], logged: frozenset[str],
                      controls: dict[str, list[str]] | None = None) -> list[str]:
    """The actions that remove each remaining trigger of a threat, named by its kind and, where the catalogue has
    one, by the mitigation that does it (no generic advice)."""
    controls = controls or {}
    actions = []
    for kind in ("unauthenticated", "credentials", "vulnerability", "misconfiguration", "trust", "flow", "logging",
                 "internet"):
        live = [r for r in rows if r["kind"] == kind and r["ref"] in rem_set]
        refs = sorted({r["ref"] for r in live})
        if not refs:
            continue
        if kind == "unauthenticated":
            how = "an account or a confirmation of each order" if elem.startswith("ext-") else "mutual TLS"
            actions.append(f"authenticate {elem} where {', '.join(refs)} arrives ({how}): the protocol alone does not "
                           "say who sends (A-11)")
        elif kind == "credentials":
            actions.append(f"patch {', '.join(refs)}, which discloses the stored credentials of {elem}, and reset them")
        elif kind == "vulnerability":
            actions.append(f"patch {', '.join(_with_control(r, f'{elem}:{r}', controls) for r in refs)} on {elem}")
        elif kind == "misconfiguration":
            actions.append(f"fix {', '.join(_with_control(r, r, controls) for r in refs)} on {elem}")
        elif kind == "trust":
            removable = [r for r in refs if controls.get(r)]
            other = [r for r in refs if not controls.get(r)]
            if removable:
                actions.append(f"remove {', '.join(_with_control(r, r, controls) for r in removable)}")
            if other:
                actions.append(f"replace the credentials of {', '.join(other)} with short-lived ones")
        elif kind == "flow":
            actions.append(f"encrypt {', '.join(refs)} (TLS, A-11)")
        elif kind == "logging":
            basis = sorted({b for r in live for b in r["basis"].split()})
            hosts = [h for h in refs if h in logged]
            local = [h for h in refs if h not in logged]
            if hosts:
                actions.append(f"remove the elevation ({', '.join(basis)}) that would put what {', '.join(hosts)} "
                               "sends to H19 in an attacker's hands")
            if local:
                actions.append(f"send the audit logs of {', '.join(local)} to H19 (A-12)")
        else:
            actions.append("move the flooding from the internet to an upstream scrubbing service")
    if not actions:
        raise ValueError(f"no remaining trigger of a known kind on {elem}: {sorted(rem_set)}")
    return actions


def _sentence(actions: list[str]) -> str:
    """Actions joined into one sentence, its first letter in capitals (identifiers keep their case)."""
    text = "; ".join(actions)
    return text[:1].upper() + text[1:] + "."


def _governance_treatment(
    threat: dict[str, str],
    status_30: str,
    remaining_triggers: str,
    triggers_by_threat: dict[str, list[dict[str, str]]],
    logged: frozenset[str] = frozenset(),
    controls: dict[str, list[str]] | None = None,
) -> tuple[str, str]:
    """Assign governance treatment (mitigated / reduce / avoid / transfer / accept) with rationale: the first rule
    that applies (report, section 7.5)."""
    if status_30 == "eliminated":
        return "mitigated", "Eliminated structurally by the selected mitigation plan."

    elem = threat["element"]
    stride_cat = threat["stride"]
    severity = int(threat["severity"])
    rem_set = set(remaining_triggers.split())
    rem_kinds = {
        r["kind"] for r in triggers_by_threat[threat["id"]] if r["ref"] in rem_set
    }
    actions = _specific_actions(elem, rem_set, triggers_by_threat[threat["id"]], logged, controls)

    # 1. TRANSFER: a denial of service whose only remaining trigger is flooding from the internet, which no change on
    #    the host removes (also on the partner FTP service, which keeps facing the internet after M04)
    if stride_cat == "D" and rem_kinds == {"internet"}:
        return (
            "transfer",
            "Transfer volumetric internet flooding risk via upstream CDN/DDoS scrubbing SLA and cyber-interruption insurance.",
        )

    # 2. AVOID: legacy unencrypted partner FTP service (H05 / F8 / ext-partner)
    if elem in ("H05", "F8", "ext-partner"):
        return (
            "avoid",
            "Decommission legacy plaintext FTP (vsftpd 2.3.4 on H05 and flow F8) and replace with managed SFTP/HTTPS.",
        )

    # 3. REDUCE: central log server H19 (Log4Shell compromises audit integrity for all of server-lan)
    if elem == "H19" and rem_kinds == {"unauthenticated"}:
        return "reduce", _sentence(actions)
    if elem == "H19":
        return (
            "reduce",
            "Patch Log4Shell (CVE-2021-44228) on H19 out-of-catalogue to protect central audit-log integrity for server-lan.",
        )

    # 4. REDUCE: the unencrypted internal flows (F2 HTTP, F3 MySQL, F4 PostgreSQL, F10 HTTP), which the plan encrypts
    if elem in ("F2", "F3", "F4", "F10"):
        return (
            "reduce",
            f"Enable TLS encryption in transit on {elem} (currently unencrypted under A-11) to protect the data it carries.",
        )

    # 5. ACCEPT: low-severity (<= 3) residual threats on non-goal, low-criticality elements
    if severity <= 3:
        return (
            "accept",
            f"Low severity ({severity}, Task 2) on non-goal element {elem}; accept formally, under periodic review.",
        )

    # 6. REDUCE: all remaining medium/high-severity residual threats (severity >= 4), by their remaining triggers
    return "reduce", _sentence(actions)


def build_residual_table(
    model: dict,
    threats_rows: list[dict[str, str]],
    triggers_rows: list[dict[str, str]],
    plan_30: Evaluation,
    plan_60_stride: Evaluation,
    step_model: dict | None = None,
    plan_step_30: Evaluation | None = None,
) -> list[dict]:
    """Build per-threat residual risk table covering every Task 2 STRIDE threat for both plans, and for the plan of the
    report (A-26) when `step_model` and `plan_step_30` are given."""
    cov_30 = _threat_coverage_for_plan(model, threats_rows, triggers_rows, plan_30.mitigations)
    cov_60s = _threat_coverage_for_plan(model, threats_rows, triggers_rows, plan_60_stride.mitigations)
    cov_step = (_threat_coverage_for_plan(step_model, threats_rows, triggers_rows, plan_step_30.mitigations)
                if step_model is not None and plan_step_30 is not None else None)
    controls = _catalogue_controls(model)
    all_struct = [m["id"] for m in model["mitigations"] if m["type"] not in ("scale_time", "detect_only")]
    cov_all = _threat_coverage_for_plan(model, threats_rows, triggers_rows, all_struct)

    # The hosts whose logs reach the log server (A-12): their repudiation rests on an elevation, not on local logs.
    log_servers = {h["id"] for h in model["hosts"] if any(re.search(r"(^|-)logs?(-|$)", a) for a in h["data_assets"])}
    logged = frozenset(e["src"] for e in model["reachability"]
                       if e["service_reachable"] and e["dst"] in log_servers and e["src"] != e["dst"])
    triggers_by_threat: dict[str, list[dict[str, str]]] = defaultdict(list)
    for row in triggers_rows:
        if row["status"] == "used":
            for tid in row["threats"].split():
                triggers_by_threat[tid].append(row)

    rows: list[dict] = []
    for th in threats_rows:
        tid = th["id"]
        c30, c60s, call = cov_30[tid], cov_60s[tid], cov_all[tid]
        treat_30, rat_30 = _governance_treatment(th, c30["status"], c30["remaining_triggers"], triggers_by_threat,
                                                 logged, controls)
        treat_60s, rat_60s = _governance_treatment(
            th, c60s["status"], c60s["remaining_triggers"], triggers_by_threat, logged, controls
        )
        coverable = "yes" if call["structural"] == "eliminated" else (
            "partial" if call["structural"] == "partially_reduced" else "no"
        )
        rows.append(
            {
                "id": tid,
                "element": th["element"],
                "element_type": th["element_type"],
                "stride": th["stride"],
                "category": th["category"],
                "severity": int(th["severity"]),
                "exposure": th["exposure"],
                "goals": th["goals"],
                "triggers": th["triggers"],
                "status_30": c30["status"],
                "remaining_triggers_30": c30["remaining_triggers"],
                "treatment_30": treat_30,
                "status_60_stride": c60s["status"],
                "remaining_triggers_60_stride": c60s["remaining_triggers"],
                "treatment_60_stride": treat_60s,
                "coverable_by_catalogue": coverable,
                "rationale_30": rat_30,
                "rationale_60_stride": rat_60s,
            }
        )
        if cov_step is not None:
            cs = cov_step[tid]
            treat_s, rat_s = _governance_treatment(th, cs["status"], cs["remaining_triggers"], triggers_by_threat,
                                                   logged, controls)
            rows[-1].update({"status_step_30": cs["status"], "remaining_triggers_step_30": cs["remaining_triggers"],
                             "treatment_step_30": treat_s, "rationale_step_30": rat_s})
    return rows


# ---------------------------------------------------------------- report fragments & export


def _write_csv(path: Path, rows: list[dict], fieldnames: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def _num(n: int) -> str:
    return f"{n:,}".replace(",", "{,}")


def _tex(text: object) -> str:
    esc = {
        "&": r"\&",
        "%": r"\%",
        "$": r"\$",
        "#": r"\#",
        "_": r"\_",
        "{": r"\{",
        "}": r"\}",
    }
    out = "".join(esc.get(ch, ch) for ch in str(text))
    return out.replace("->", r"$\to$")


def _tex_cve(text: str) -> str:
    return re.sub(r"(CVE-\d{4}-\d+)", r"\\mbox{\1}", _tex(text))


def _table(columns: str, head: list[str], rows: list[str], env: str = "tabular") -> str:
    width = "{\\textwidth}" if env == "tabularx" else ""
    lines = [
        "% Generated by script/mitigate.py: do not edit.",
        f"\\begin{{{env}}}{width}{{{columns}}}",
        "\\toprule",
        *head,
        "\\midrule",
        *rows,
        "\\bottomrule",
        f"\\end{{{env}}}",
    ]
    return "\n".join(lines) + "\n"


def write_report_fragments(
    outdir: Path,
    model: dict,
    plans_rows: list[dict],
    before_after_rows: list[dict],
    critical_rows: list[dict],
    cvss_rows: list[dict],
    residual_rows: list[dict],
    summary_data: dict,
) -> None:
    """Write LaTeX macros and tables into `output/task5/report.tex` so Section 7 takes every number from output/."""
    macros = {
        "MitigationCount": str(summary_data["mitigation_count"]),
        "ControlTypeCount": str(summary_data["control_type_count"]),
        "GoalCriticality": str(summary_data["goal_criticality"]),
        "MFourteenFactor": f"{summary_data['m14_factor']:.1f}",
        "TotalCost": _num(summary_data["total_mitigation_cost"]),
        "BudgetThirty": _num(summary_data["budget_30"]),
        "BudgetSixty": _num(summary_data["budget_60"]),
        "BaseRisk": f"{summary_data['baseline_risk']:.4f}",
        "BasePaths": _num(summary_data["baseline_paths"]),
        "BaseGThreeSTwoRisk": f"{summary_data['baseline_g3_s2_risk']:.4f}",
        "BaseGThreeSTwoPaths": _num(summary_data["baseline_g3_s2_paths"]),
        "CostMOne": _num(summary_data["cost_m01"]),
        "CostMTwo": _num(summary_data["cost_m02"]),
        "CostMThree": _num(summary_data["cost_m03"]),
        "CostMSeven": _num(summary_data["cost_m07"]),
        "CostMNine": _num(summary_data["cost_m09"]),
        "CostMEleven": _num(summary_data["cost_m11"]),
        "CostMThirteen": _num(summary_data["cost_m13"]),
        "CostMFourteen": _num(summary_data["cost_m14"]),
        "CostMFifteen": _num(summary_data["cost_m15"]),
        "CostMSixteen": _num(summary_data["cost_m16"]),
        "CostMSeventeen": _num(summary_data["cost_m17"]),
        "ExactThirtyCount": str(len(summary_data["exact_30_mitigations"])),
        "ExactThirtyCost": _num(summary_data["exact_30_cost"]),
        "ExactThirtyRisk": f"{summary_data['exact_30_risk']:.4f}",
        "ExactThirtyRedPct": f"{summary_data['exact_30_reduction_pct']:.1f}",
        "ExactThirtyPaths": _num(summary_data["exact_30_paths"]),
        "ExactThirtyMids": ", ".join(summary_data["exact_30_mitigations"]),
        "ExactSixtyCost": _num(summary_data["exact_60_cost"]),
        "ExactSixtyRisk": f"{summary_data['exact_60_risk']:.4f}",
        "ExactSixtyStrideCount": str(len(summary_data["exact_60_stride_mitigations"])),
        "ExactSixtyStrideCost": _num(summary_data["exact_60_stride_cost"]),
        "ExactSixtyStrideRisk": f"{summary_data['exact_60_stride_risk']:.4f}",
        "ExactSixtyStridePaths": _num(summary_data["exact_60_stride_paths"]),
        "ExactSixtyStrideMids": ", ".join(summary_data["exact_60_stride_mitigations"]),
        "GreedyThirtyPaths": _num(summary_data["greedy_30_paths"]),
        "GreedyExtraPaths": _num(summary_data["greedy_30_extra_paths"]),
        "GreedyThirtyMids": ", ".join(summary_data["greedy_30_mitigations"]),
        "StaticThirtyCost": _num(summary_data["static_greedy_30_cost"]),
        "StaticThirtyRisk": f"{summary_data['static_greedy_30_risk']:.4f}",
        "StaticThirtyPaths": _num(summary_data["static_greedy_30_paths"]),
        "StaticThirtyMids": ", ".join(summary_data["static_greedy_30_mitigations"]),
        "StaticSixtyCost": _num(summary_data["static_greedy_60_cost"]),
        "PlusMSeventeenCost": _num(summary_data["exact_30_plus_m17_cost"]),
        "PlusMSeventeenPaths": _num(summary_data["exact_30_plus_m17_paths"]),
        "MFourteenVulnOnlyRisk": f"{summary_data['m14_vuln_only_risk']:.4f}",
        "MFourteenVulnMcRisk": f"{summary_data['m14_vuln_mc_risk']:.4f}",
        "ActiveCount": str(summary_data["active_structural_count"]),
        "PrunedCount": str(summary_data["pruned_inactive_count"]),
        "CvssThirtyCost": _num(summary_data["cvss_first_30_cost"]),
        "CvssThirtyCount": str(len(summary_data["cvss_first_30_mitigations"])),
        "CvssThirtyRisk": f"{summary_data['cvss_first_30_risk']:.4f}",
        "CvssThirtyRedPct": f"{summary_data['cvss_first_30_reduction_pct']:.1f}",
        "CvssSixtyCost": _num(summary_data["cvss_first_60_cost"]),
        "CvssSixtyRisk": f"{summary_data['cvss_first_60_risk']:.4f}",
        "CvssSixtyRedPct": f"{summary_data['cvss_first_60_reduction_pct']:.1f}",
        "VulnInstanceCount": str(summary_data["vuln_instance_count"]),
        "CritVulnHost": summary_data["critical_vuln_host"],
        "CritVulnId": summary_data["critical_vuln_id"],
        "CritVulnCvss": f"{summary_data['critical_vuln_cvss']:.1f}",
        "CritVulnPaths": _num(summary_data["critical_vuln_paths"]),
        "CritVulnPct": f"{summary_data['critical_vuln_pct']:.1f}",
        "CritEdgeLabel": _tex_cve(summary_data["critical_edge_label"]),
        "CritEdgePaths": _num(summary_data["critical_edge_paths"]),
        "CritEdgePct": f"{summary_data['critical_edge_pct']:.1f}",
        "CritEdgeRiskRed": f"{summary_data['critical_edge_risk_reduction']:.4f}",
        "ZerologonCvss": f"{summary_data['zerologon_cvss']:.1f}",
        "ZerologonPaths": _num(summary_data["zerologon_paths"]),
        "ZerologonPct": f"{summary_data['zerologon_pct']:.1f}",
        "ZerologonRiskRed": f"{summary_data['zerologon_risk_reduction']:.4f}",
        "ZerologonRiskPct": f"{summary_data['zerologon_risk_pct']:.1f}",
        "LogFourShellPaths": _num(summary_data["log4shell_paths"]),
        "GitLabPaths": _num(summary_data["gitlab_paths"]),
        "DirtyCowCvss": f"{summary_data['dirty_cow_cvss']:.1f}",
        "DirtyCowCvssRank": str(summary_data["dirty_cow_cvss_rank"]),
        "OpenSshCvss": f"{summary_data['openssh_cvss']:.1f}",
        "OpenSshCvssRank": str(summary_data["openssh_cvss_rank"]),
        "ThreatsTotal": str(summary_data["threats_total"]),
        "ThreatsElim": str(summary_data["threats_eliminated_30"]),
        "ThreatsPart": str(summary_data["threats_partially_reduced_30"]),
        "ThreatsSlow": str(summary_data["threats_slowed_only_30"]),
        "ThreatsSlowRep": str(summary_data["threats_slowed_only_repudiation_30"]),
        "ThreatsUncov": str(summary_data["threats_uncovered_30"]),
        "ThreatsElimSixty": str(summary_data["threats_eliminated_60_stride"]),
        "ThreatsExtraElimSixty": str(summary_data["threats_extra_eliminated_60_stride"]),
        "ThreatsPartSixty": str(summary_data["threats_partially_reduced_60_stride"]),
        "ThreatsSlowSixty": str(summary_data["threats_slowed_only_60_stride"]),
        "ThreatsSlowRepSixty": str(summary_data["threats_slowed_only_repudiation_60_stride"]),
        "ThreatsUncovSixty": str(summary_data["threats_uncovered_60_stride"]),
        "ThreatsUncovAll": str(summary_data["threats_uncovered_catalogue"]),
        "ThreatsRemAll": str(summary_data["threats_remaining_catalogue"]),
        "ThreatsElimAll": str(summary_data["threats_eliminated_catalogue"]),
        "ThreatsRemSixty": str(summary_data["threats_remaining_60_stride"]),
        "NoOpensshMids": ", ".join(summary_data["no_openssh_30_mitigations"]),
        "NoOpensshCost": _num(summary_data["no_openssh_30_cost"]),
        "NoOpensshRisk": f"{summary_data['no_openssh_30_risk']:.4f}",
        "NoOpensshPaths": _num(summary_data["no_openssh_30_paths"]),
        "ThreatsPartialAll": str(summary_data["threats_partial_catalogue"]),
        "TreatMitigated": str(summary_data["treatment_counts_30"]["mitigated"]),
        "TreatReduce": str(summary_data["treatment_counts_30"]["reduce"]),
        "TreatAvoid": str(summary_data["treatment_counts_30"]["avoid"]),
        "TreatTransfer": str(summary_data["treatment_counts_30"]["transfer"]),
        "TreatAccept": str(summary_data["treatment_counts_30"]["accept"]),
        "TreatSixtyMitigated": str(summary_data["treatment_counts_60_stride"]["mitigated"]),
        "TreatSixtyReduce": str(summary_data["treatment_counts_60_stride"]["reduce"]),
        "TreatSixtyAvoid": str(summary_data["treatment_counts_60_stride"]["avoid"]),
        "TreatSixtyTransfer": str(summary_data["treatment_counts_60_stride"]["transfer"]),
        "TreatSixtyAccept": str(summary_data["treatment_counts_60_stride"]["accept"]),
        "UnpatchedVulnCount": str(summary_data["unpatched_vuln_count"]),
        "UnmitigatedTrustCount": str(summary_data["unmitigated_trust_count"]),
        "UnencryptedFlowCount": str(summary_data["unencrypted_flow_count"]),
        # A-26: the plan of the report, after R15 is limited to the admin workstation
        "StepRule": summary_data["step_rule"],
        "StepKeep": ", ".join(summary_data["step_keep_sources"]),
        "StepRemoved": str(summary_data["step_connections_removed"]),
        "StepPricedAs": summary_data["step_priced_as"],
        "StepHighAs": summary_data["step_priced_high_as"],
        "StepHighCost": _num(summary_data["step_high_cost"]),
        "StepHighMids": ", ".join(summary_data["step_high_30_mitigations"]),
        "StepHighElim": str(summary_data["step_high_30_eliminated"]),
        "StepHighRisk": f"{summary_data['step_high_30_risk']:.4f}",
        "StepHighDrops": _and_list(sorted(set(summary_data["step_stride_30_mitigations"])
                                          - set(summary_data["step_high_30_mitigations"])) or ["none"]),
        "StepThirtyLeft": _num(summary_data["budget_30"] - summary_data["step_stride_30_cost"] - summary_data["step_cost"]),
        "StepCost": _num(summary_data["step_cost"]),
        "StepExactThirtyTotal": _num(summary_data["step_exact_30_cost"] + summary_data["step_cost"]),
        "StepThirtyTotal": _num(summary_data["step_stride_30_cost"] + summary_data["step_cost"]),
        "StepSixtyTotal": _num(summary_data["step_stride_60_cost"] + summary_data["step_cost"]),
        "StepExactThirtyMids": ", ".join(summary_data["step_exact_30_mitigations"]),
        "StepExactThirtyCost": _num(summary_data["step_exact_30_cost"]),
        "StepThirtyMids": ", ".join(summary_data["step_stride_30_mitigations"]),
        "StepThirtyCount": str(len(summary_data["step_stride_30_mitigations"])),
        "StepThirtyCost": _num(summary_data["step_stride_30_cost"]),
        "StepThirtyRisk": f"{summary_data['step_stride_30_risk']:.4f}",
        "StepThirtyPaths": _num(summary_data["step_stride_30_paths"]),
        "StepThirtyElim": str(summary_data["threats_eliminated_step_30"]),
        "StepThirtyRem": str(summary_data["threats_remaining_step_30"]),
        "StepSixtyMids": ", ".join(summary_data["step_stride_60_mitigations"]),
        "StepSixtyCost": _num(summary_data["step_stride_60_cost"]),
        "StepSixtyElim": str(summary_data["threats_eliminated_step_60"]),
        "StepSixtyAdds": ", ".join(sorted(set(summary_data["step_stride_60_mitigations"])
                                          - set(summary_data["step_stride_30_mitigations"]))),
        "StepReachSOne": _nodes_text([tuple(n.split("@")) for n in summary_data["step_30_reached"]["S1"]]),
        "StepReachSTwo": _nodes_text([tuple(n.split("@")) for n in summary_data["step_30_reached"]["S2"]]),
        "StepTwoReachSOne": _nodes_text([tuple(n.split("@")) for n in summary_data["step_2_reached"]["S1"]]),
        "StepTwoReachSTwo": _nodes_text([tuple(n.split("@")) for n in summary_data["step_2_reached"]["S2"]]),
        "UncataloguedCount": str(len(summary_data["uncatalogued_flaws"])),
        "UncataloguedHosts": _and_list(sorted({f.split(":")[0] for f in summary_data["uncatalogued_flaws"]})),
        "CvssThirtyElim": str(summary_data["cvss_first_30_eliminated"]),
        "CvssThirtyGOneSTwo": f"{summary_data['cvss_first_30_pair_risk']['G1/S2']:.4f}",
        "CvssThirtyGThreeSTwo": f"{summary_data['cvss_first_30_pair_risk']['G3/S2']:.4f}",
        "UserOldSOne": f"{summary_data['user_level_risk']['exact_30_plus_m17']['G1/S1']:.4f}",
        "UserOldSTwo": f"{summary_data['user_level_risk']['exact_30_plus_m17']['G1/S2']:.4f}",
        "UserStepSOne": f"{summary_data['user_level_risk']['step_stride_30']['G1/S1']:.4f}",
        "UserStepSTwo": f"{summary_data['user_level_risk']['step_stride_30']['G1/S2']:.4f}",
        "TreatStepMitigated": str(summary_data["treatment_counts_step_30"]["mitigated"]),
        "TreatStepReduce": str(summary_data["treatment_counts_step_30"]["reduce"]),
        "TreatStepAvoid": str(summary_data["treatment_counts_step_30"]["avoid"]),
        "TreatStepTransfer": str(summary_data["treatment_counts_step_30"]["transfer"]),
        "TreatStepAccept": str(summary_data["treatment_counts_step_30"]["accept"]),
    }
    lines = ["% Generated by script/mitigate.py: do not edit."]
    lines += [f"\\newcommand{{\\tFive{k}}}{{{v}}}" for k, v in macros.items()]
    report_tex = "\n".join(lines) + "\n"
    tables = {}

    # Table 1: Plans comparison
    display_labels = {
        "baseline": "Baseline (none)",
        "exact_30": "Exact (30\\%)",
        "greedy_30": "Iterative greedy (30\\%)",
        "static_greedy_30": "Static greedy (30\\%)",
        "cvss_first_30": "CVSS-first patches (30\\%)",
        "exact_60": "Exact (60\\%)",
        "exact_60_stride": "Exact (60\\%, STRIDE)",
        "greedy_60": "Iterative greedy (60\\%)",
        "static_greedy_60": "Static greedy (60\\%)",
        "cvss_first_60": "CVSS-first patches (60\\%)",
        "exact_30_plus_m17": "Exact (30\\%) + M17",
        "step_stride_30": f"Exact (30\\%, STRIDE), {STEP_RULE} limited",
        "step_stride_60": f"Exact (60\\%, STRIDE), {STEP_RULE} limited",
    }
    plan_tex = []
    for row in plans_rows:
        mids = row["mitigations"] or "--"
        plan_tex.append(
            f"{display_labels[row['plan']]} & {_num(row['budget_eur'])} & {_num(row['spent_eur'])} & "
            f"{mids} & {row['total_risk']:.4f} & {row['risk_reduction_pct']:.1f}\\% & "
            f"{_num(row['surviving_paths'])} & {row['stride_eliminated']} \\\\"
        )
    tables["Plans"] = _table(
        "@{}lrr>{\\raggedright\\arraybackslash}Xrrrr@{}",
        ["Plan & Cap (EUR) & Spent & Selected mitigations & Risk & Red. & Paths & Elim. \\\\"],
        plan_tex,
        env="tabularx",
    )

    # Table 2: Before and after (exact 30% / 60% plan vs baseline per goal and scenario)
    ba_30 = [r for r in before_after_rows if r["plan"] == "exact_30"]
    ba_tex = []
    for row in ba_30:
        ba_tex.append(
            f"{row['goal']} & {row['scenario']} & {row['before_risk']:.4f} & {row['after_risk']:.4f} & "
            f"{row['risk_reduction']:.4f} & {_num(row['before_paths'])} & {_num(row['after_paths'])} \\\\"
        )
    ba_tex.append(r"\midrule")
    ba_tex.append(
        f"Total & All & {summary_data['baseline_risk']:.4f} & {summary_data['exact_30_risk']:.4f} & "
        f"{summary_data['baseline_risk'] - summary_data['exact_30_risk']:.4f} & "
        f"{_num(summary_data['baseline_paths'])} & {_num(summary_data['exact_30_paths'])} \\\\"
    )
    tables["BeforeAfter"] = _table(
        "@{}llrrrrr@{}",
        ["Goal & Scenario & Risk before & Risk after & Reduction & Paths before & Paths after \\\\"],
        ba_tex,
    )

    # Table 3: Top critical atomic elements (excluding single_edge duplicates)
    top_atomic = [r for r in critical_rows if r["element_kind"] != "single_edge"][:10]
    crit_tex = []
    for row in top_atomic:
        cvss_str = f"{row['cvss_score']:.1f}" if row["cvss_score"] != "" else "--"
        crit_tex.append(
            f"{_tex_cve(row['label'].replace('(block_flow)', '(blocked flows)'))} & "
            f"{_tex(KIND_WORDS.get(row['element_kind'], row['element_kind']))} & {cvss_str} & "
            f"{_num(row['paths_broken'])} & {row['paths_broken_pct']:.1f}\\% & "
            f"{row['single_risk_reduction']:.4f} & {row['mitigation_id'] or '--'} \\\\"
        )
    tables["Critical"] = _table(
        "@{}llrrrrl@{}",
        ["Element & Kind & CVSS & Paths broken & Share & Solo $\\Delta$Risk & Mitigation \\\\"],
        crit_tex,
    )

    # Table 4: CVSS-first paradox highlights (selected representative CVEs from cvss_comparison.csv)
    highlight_keys = [
        ("H13", "CVE-2020-1472"),
        ("H04", "CVE-2019-11510"),
        ("H16", "CVE-2021-22205"),
        ("H19", "CVE-2021-44228"),
        ("H05", "CVE-2011-2523"),
        ("H23", "CVE-2022-22965"),
        ("H27", "CVE-2021-43798"),
        ("H20", "CVE-2016-5195"),
        ("H26", "CVE-2018-15473"),
    ]
    by_hc = {(r["host"], r["id"]): r for r in cvss_rows}
    cvss_tex = []
    for key in highlight_keys:
        r = by_hc[key]
        cost_str = _num(r["mitigation_cost"]) if r["mitigation_cost"] != "" else "--"
        cvss_tex.append(
            f"{r['host']} & \\mbox{{{r['id']}}} & {r['cvss_score']:.1f} & {r['cvss_rank']} & "
            f"{_num(r['paths_broken'])} & {r['path_rank']} & {r['single_risk_reduction']:.4f} & "
            f"{r['mitigation_id'] or '--'} & {cost_str} \\\\"
        )
    tables["Cvss"] = _table(
        "@{}llrrrrrlr@{}",
        ["Host & CVE & CVSS & CVSS rk & Paths & Path rk & Solo $\\Delta$Risk & Patch & Cost \\\\"],
        cvss_tex,
    )

    # Table 5: Residual risk summary by STRIDE category (30% split + 60% STRIDE-extended)
    stride_order = [
        ("S", "Spoofing"),
        ("T", "Tampering"),
        ("R", "Repudiation"),
        ("I", "Information disclosure"),
        ("D", "Denial of service"),
        ("E", "Elevation of privilege"),
    ]
    res_tex = []
    for code, name in stride_order:
        cat_rows = [r for r in residual_rows if r["stride"] == code]
        elim30 = sum(r["status_30"] == "eliminated" for r in cat_rows)
        part30 = sum(r["status_30"] == "partially_reduced" for r in cat_rows)
        slow30 = sum(r["status_30"] == "slowed_only" for r in cat_rows)
        uncov30 = sum(r["status_30"] == "uncovered" for r in cat_rows)
        elim60 = sum(r["status_60_stride"] == "eliminated" for r in cat_rows)
        uncov_cat = sum(r["coverable_by_catalogue"] == "no" for r in cat_rows)
        res_tex.append(
            f"{name} ({code}) & {len(cat_rows)} & {elim30} & {part30} & {slow30} & "
            f"{uncov30} & {elim60} & {uncov_cat} \\\\"
        )
    res_tex.append(r"\midrule")
    res_tex.append(
        f"Total & {len(residual_rows)} & {summary_data['threats_eliminated_30']} & "
        f"{summary_data['threats_partially_reduced_30']} & {summary_data['threats_slowed_only_30']} & "
        f"{summary_data['threats_uncovered_30']} & {summary_data['threats_eliminated_60_stride']} & "
        f"{summary_data['threats_uncovered_catalogue']} \\\\"
    )
    tables["Residual"] = _table(
        "@{}lrrrrrrr@{}",
        [
            "& & \\multicolumn{4}{c}{30\\% optimal plan} & \\multicolumn{2}{c}{60\\% / catalogue} \\\\",
            "\\cmidrule(lr){3-6}\\cmidrule(l){7-8}",
            "STRIDE category & Total & Elim. & Part. & M14 & Uncov. & Elim. (60\\%) & No cat. \\\\",
        ],
        res_tex,
    )
    report_tex += "".join(f"\\newcommand{{\\tFiveTable{name}}}{{%\n{table}}}\n" for name, table in tables.items())
    (outdir / "report.tex").write_text(report_tex, encoding="utf-8", newline="\n")


# ---------------------------------------------------------------- pipeline entry point


def run_pipeline(outdir: Path = OUTDIR) -> dict:
    """Execute full Task 5 analysis and write all outputs to `outdir`."""
    for required in (MODEL_PATH, THREATS_CSV, TRIGGERS_CSV, AG_JSON, CVSS_CSV):
        if not required.is_file():
            raise MitigationError(f"missing required input: {required}")

    model = json.loads(MODEL_PATH.read_text(encoding="utf-8"))
    by_id = validate_mitigations(model)
    cvss = ag.read_cvss(CVSS_CSV)
    cvss_scores = read_cvss_scores(CVSS_CSV)
    threats_rows = read_csv_rows(THREATS_CSV)
    triggers_rows = read_csv_rows(TRIGGERS_CSV)

    # Baseline attack graph via ag.analyse and cross-check against output/task4/attack_graph.json.
    base_analysis = ag.analyse(model, cvss)
    t4_doc = json.loads(AG_JSON.read_text(encoding="utf-8"))
    t4_by_pair = {(r["goal"], r["scenario"]): r for r in t4_doc["results"]}
    for res in base_analysis["results"]:
        key = (res["goal"], res["scenario"])
        if len(res["ranking"]) != t4_by_pair[key]["paths"]:
            raise MitigationError(f"baseline path count mismatch with Task 4 on {key}")
    base_eval = evaluate_subset(model, cvss, [], enumerate_paths=True)

    total_cost = model["total_mitigation_cost"]
    budgets = {pct: (total_cost * pct) // 100 for pct in BUDGET_PERCENTS}

    # Solve 30% and 60% plans: iterative greedy, static greedy, exact, naive CVSS-first, and 60% STRIDE-extended.
    exact_plans: dict[int, Evaluation] = {}
    exact_stats: dict[int, dict] = {}
    greedy_plans: dict[int, Evaluation] = {}
    static_plans: dict[int, Evaluation] = {}
    cvss_plans: dict[int, Evaluation] = {}
    for pct, b in budgets.items():
        greedy_plans[pct], _ = solve_greedy(model, cvss, b, static=False)
        static_plans[pct], _ = solve_greedy(model, cvss, b, static=True)
        exact_plans[pct], exact_stats[pct] = solve_exact(model, cvss, b, base_analysis=base_analysis)
        cvss_plans[pct] = solve_cvss_first(model, cvss, cvss_scores, b)

    exact_60_stride, _ = solve_exact_stride_extended(
        model,
        cvss,
        threats_rows,
        triggers_rows,
        budgets[60],
        exact_plans[60].total_risk,
        base_analysis=base_analysis,
    )

    # Sensitivity checks: (1) exact_30 + M17 defense-in-depth, (2) M14 step-kind scaling.
    plus_m17 = evaluate_subset(model, cvss, [*exact_plans[30].mitigations, "M17"], enumerate_paths=True)
    m14_vuln_only = evaluate_subset(
        model,
        cvss,
        exact_plans[30].mitigations,
        enumerate_paths=True,
        scale_kinds=frozenset({"vulnerability"}),
    )
    m14_vuln_mc = evaluate_subset(
        model,
        cvss,
        exact_plans[30].mitigations,
        enumerate_paths=True,
        scale_kinds=frozenset({"vulnerability", "misconfiguration"}),
    )
    # (3) CVE-2018-15473 only enumerates user names, yet the CVSS rule grants it user on H26 (Section 6): the best
    # 30% plan if it granted nothing, re-solved on the model without it.
    no_openssh_model = copy.deepcopy(model)
    for host in no_openssh_model["hosts"]:
        if host["id"] == "H26":
            host["vulnerabilities"] = [v for v in host["vulnerabilities"] if v["cve"] != "CVE-2018-15473"]
    no_openssh, _ = solve_exact(no_openssh_model, cvss, budgets[30])
    # (4) A-26: the plan of the report starts with R15 limited to the admin workstation, a step outside the catalogue;
    # both budgets are then solved again on that network, as for the 60% STRIDE-extended plan: the least goal risk
    # first, then the most Task 2 threats eliminated, then the lowest cost.
    step_model = limit_rule(model, STEP_RULE, STEP_KEEP_SOURCES)
    step_cost = by_id[STEP_PRICED_AS]["cost"]
    step_analysis = ag.analyse(step_model, cvss)
    step_exact: dict[int, Evaluation] = {}
    step_stride: dict[int, Evaluation] = {}
    for pct, b in budgets.items():
        step_exact[pct], _ = solve_exact(step_model, cvss, b - step_cost, base_analysis=step_analysis)
        step_stride[pct], _ = solve_exact_stride_extended(
            step_model, cvss, threats_rows, triggers_rows, b - step_cost, step_exact[pct].total_risk,
            base_analysis=step_analysis,
        )
    # the price of the step is an assumption (A-26): the 30% plan if the step cost as much as M10, the catalogue's
    # other change of a single connection
    step_alt_cost = by_id[STEP_PRICED_HIGH]["cost"]
    step_alt_exact, _ = solve_exact(step_model, cvss, budgets[30] - step_alt_cost, base_analysis=step_analysis)
    step_alt, _ = solve_exact_stride_extended(
        step_model, cvss, threats_rows, triggers_rows, budgets[30] - step_alt_cost, step_alt_exact.total_risk,
        base_analysis=step_analysis,
    )
    # the data below the goals: each goal that asks for root, asked at user level after the plan
    user_risks = {
        "exact_30_plus_m17": user_level_risks(model, cvss, plus_m17.mitigations),
        "step_stride_30": user_level_risks(step_model, cvss, step_stride[30].mitigations),
        "step_stride_60": user_level_risks(step_model, cvss, step_stride[60].mitigations),
    }

    # Assemble plans.csv
    plan_specs = [
        ("baseline", "none", 0, 0, base_eval),
        ("exact_30", "exact", 30, budgets[30], exact_plans[30]),
        ("greedy_30", "iterative_greedy", 30, budgets[30], greedy_plans[30]),
        ("static_greedy_30", "static_greedy", 30, budgets[30], static_plans[30]),
        ("cvss_first_30", "cvss_first", 30, budgets[30], cvss_plans[30]),
        ("exact_60", "exact", 60, budgets[60], exact_plans[60]),
        ("exact_60_stride", "exact_stride", 60, budgets[60], exact_60_stride),
        ("greedy_60", "iterative_greedy", 60, budgets[60], greedy_plans[60]),
        ("static_greedy_60", "static_greedy", 60, budgets[60], static_plans[60]),
        ("cvss_first_60", "cvss_first", 60, budgets[60], cvss_plans[60]),
        ("exact_30_plus_m17", "sensitivity_m17", 30, budgets[30], plus_m17),
        ("step_stride_30", "exact_stride_after_step", 30, budgets[30], step_stride[30]),
        ("step_stride_60", "exact_stride_after_step", 60, budgets[60], step_stride[60]),
    ]
    elim_counter = _make_fast_stride_eliminator(model, threats_rows, triggers_rows)
    step_elim_counter = _make_fast_stride_eliminator(step_model, threats_rows, triggers_rows)
    plans_rows: list[dict] = []
    for name, method, pct, cap, ev in plan_specs:
        red = base_eval.total_risk - ev.total_risk
        red_pct = 100.0 * red / base_eval.total_risk if base_eval.total_risk > 0 else 0.0
        eliminated_pairs = sum(1 for rk in ev.pair_risks.values() if rk <= EPS)
        plans_rows.append(
            {
                "plan": name,
                "method": method,
                "budget_pct": pct,
                "budget_eur": cap,
                "spent_eur": ev.cost + (step_cost if name.startswith("step_") else 0),
                "mitigations": " ".join(([f"{STEP_RULE}-limited"] if name.startswith("step_") else [])
                                        + list(ev.mitigations)),
                "total_risk": round(ev.total_risk, 4),
                "risk_reduction": round(red, 4),
                "risk_reduction_pct": round(red_pct, 2),
                "surviving_paths": ev.total_paths,
                "pairs_eliminated": eliminated_pairs,
                "stride_eliminated": (step_elim_counter if name.startswith("step_") else elim_counter)(ev.mitigations),
                "m14_selected": "yes" if "M14" in ev.mitigations else "no",
            }
        )

    # Assemble before_after.csv
    before_after_rows: list[dict] = []
    pairs = sorted(base_eval.pair_risks.keys())
    for name, _, _, cap, ev in plan_specs[1:]:
        for gid, sid in pairs:
            b_risk = base_eval.pair_risks[(gid, sid)]
            a_risk = ev.pair_risks[(gid, sid)]
            before_after_rows.append(
                {
                    "plan": name,
                    "goal": gid,
                    "scenario": sid,
                    "before_risk": round(b_risk, 4),
                    "after_risk": round(a_risk, 4),
                    "risk_reduction": round(b_risk - a_risk, 4),
                    "before_paths": base_eval.pair_paths[(gid, sid)],
                    "after_paths": ev.pair_paths[(gid, sid)],
                    "budget_eur": cap,
                    "spent_eur": ev.cost + (step_cost if name.startswith("step_") else 0),
                    "mitigations": " ".join(([f"{STEP_RULE}-limited"] if name.startswith("step_") else [])
                                            + list(ev.mitigations)),
                }
            )

    # Critical elements & CVSS comparison
    critical_rows, cvss_rows = analyse_critical_elements(model, cvss, cvss_scores, base_analysis)

    # Residual risk table against Task 2 STRIDE threats (30% optimal + 60% STRIDE-extended)
    residual_rows = build_residual_table(model, threats_rows, triggers_rows, exact_plans[30], exact_60_stride,
                                         step_model, step_stride[30])

    # Summary JSON
    top_vuln = next(r for r in critical_rows if r["element_kind"] == "vulnerability")
    top_edge = next(r for r in critical_rows if r["element_kind"] == "single_edge")
    cvss_by_hc = {(r["host"], r["id"]): r for r in cvss_rows}
    zerologon = cvss_by_hc[("H13", "CVE-2020-1472")]
    dirty_cow = cvss_by_hc[("H20", "CVE-2016-5195")]
    openssh = cvss_by_hc[("H26", "CVE-2018-15473")]
    log4shell = cvss_by_hc[("H19", "CVE-2021-44228")]
    gitlab = cvss_by_hc[("H16", "CVE-2021-22205")]

    hosts_by_id = {h["id"]: h for h in model["hosts"]}
    goal_crits = {hosts_by_id[g["host"]]["criticality"] for g in model["goals"]}
    goal_criticality = next(iter(goal_crits)) if len(goal_crits) == 1 else max(goal_crits)

    patched_pairs = {tuple(t) for m in model["mitigations"] if m["type"] == "patch" for t in m["targets"]}
    all_vuln_pairs = {(h["id"], v["cve"]) for h in model["hosts"] for v in h["vulnerabilities"]}
    # step 2 of the plan of the report also patches, outside the catalogue, every flaw that no catalogue control
    # patches: what each attacker reaches then
    step2_model = copy.deepcopy(step_model)
    for host in step2_model["hosts"]:
        host["vulnerabilities"] = [v for v in host["vulnerabilities"] if (host["id"], v["cve"]) in patched_pairs]
    step2_reached = reached_nodes(step2_model, cvss, step_stride[30].mitigations)
    removed_trusts = {tid for m in model["mitigations"] if m["type"] == "remove_trust" for tid in m["trusts"]}
    all_trusts = {t["id"] for t in model["trust_relations"]}
    unencrypted_flows = sum(f["protocol"] not in ("HTTPS", "SSH") for f in model["data_flows"])

    treat_counts_30 = Counter(r["treatment_30"] for r in residual_rows)
    treat_counts_60s = Counter(r["treatment_60_stride"] for r in residual_rows)
    treat_counts_step = Counter(r["treatment_step_30"] for r in residual_rows)
    for k in ("mitigated", "reduce", "avoid", "transfer", "accept"):
        treat_counts_30.setdefault(k, 0)
        treat_counts_60s.setdefault(k, 0)
        treat_counts_step.setdefault(k, 0)

    elim_30 = sum(r["status_30"] == "eliminated" for r in residual_rows)
    elim_60s = sum(r["status_60_stride"] == "eliminated" for r in residual_rows)

    summary_data = {
        "mitigation_count": len(model["mitigations"]),
        "control_type_count": len({m["type"] for m in model["mitigations"]}),
        "goal_criticality": goal_criticality,
        "m14_factor": float(by_id["M14"]["factor"]),
        "total_mitigation_cost": total_cost,
        "budget_30": budgets[30],
        "budget_60": budgets[60],
        "cost_m01": by_id["M01"]["cost"],
        "cost_m02": by_id["M02"]["cost"],
        "cost_m03": by_id["M03"]["cost"],
        "cost_m07": by_id["M07"]["cost"],
        "cost_m09": by_id["M09"]["cost"],
        "cost_m11": by_id["M11"]["cost"],
        "cost_m13": by_id["M13"]["cost"],
        "cost_m14": by_id["M14"]["cost"],
        "cost_m15": by_id["M15"]["cost"],
        "cost_m16": by_id["M16"]["cost"],
        "cost_m17": by_id["M17"]["cost"],
        "baseline_risk": round(base_eval.total_risk, 4),
        "baseline_paths": base_eval.total_paths,
        "baseline_g3_s2_risk": round(base_eval.pair_risks[("G3", "S2")], 4),
        "baseline_g3_s2_paths": base_eval.pair_paths[("G3", "S2")],
        "exact_30_mitigations": list(exact_plans[30].mitigations),
        "exact_30_cost": exact_plans[30].cost,
        "exact_30_risk": round(exact_plans[30].total_risk, 4),
        "exact_30_reduction_pct": round(
            100.0 * (base_eval.total_risk - exact_plans[30].total_risk) / base_eval.total_risk, 2
        ),
        "exact_30_paths": exact_plans[30].total_paths,
        "exact_60_mitigations": list(exact_plans[60].mitigations),
        "exact_60_cost": exact_plans[60].cost,
        "exact_60_risk": round(exact_plans[60].total_risk, 4),
        "exact_60_paths": exact_plans[60].total_paths,
        "exact_60_stride_mitigations": list(exact_60_stride.mitigations),
        "exact_60_stride_cost": exact_60_stride.cost,
        "exact_60_stride_risk": round(exact_60_stride.total_risk, 4),
        "exact_60_stride_paths": exact_60_stride.total_paths,
        "greedy_30_mitigations": list(greedy_plans[30].mitigations),
        "greedy_30_risk": round(greedy_plans[30].total_risk, 4),
        "greedy_30_paths": greedy_plans[30].total_paths,
        "greedy_30_extra_paths": greedy_plans[30].total_paths - exact_plans[30].total_paths,
        "static_greedy_30_mitigations": list(static_plans[30].mitigations),
        "static_greedy_30_cost": static_plans[30].cost,
        "static_greedy_30_risk": round(static_plans[30].total_risk, 4),
        "static_greedy_30_paths": static_plans[30].total_paths,
        "static_greedy_60_mitigations": list(static_plans[60].mitigations),
        "static_greedy_60_cost": static_plans[60].cost,
        "static_greedy_60_risk": round(static_plans[60].total_risk, 4),
        "cvss_first_30_mitigations": list(cvss_plans[30].mitigations),
        "cvss_first_30_cost": cvss_plans[30].cost,
        "cvss_first_30_risk": round(cvss_plans[30].total_risk, 4),
        "cvss_first_30_reduction_pct": round(
            100.0 * (base_eval.total_risk - cvss_plans[30].total_risk) / base_eval.total_risk, 2
        ),
        "cvss_first_60_mitigations": list(cvss_plans[60].mitigations),
        "cvss_first_60_cost": cvss_plans[60].cost,
        "cvss_first_60_risk": round(cvss_plans[60].total_risk, 4),
        "cvss_first_60_reduction_pct": round(
            100.0 * (base_eval.total_risk - cvss_plans[60].total_risk) / base_eval.total_risk, 2
        ),
        "exact_30_plus_m17_cost": plus_m17.cost,
        "exact_30_plus_m17_risk": round(plus_m17.total_risk, 4),
        "exact_30_plus_m17_paths": plus_m17.total_paths,
        "m14_vuln_only_risk": round(m14_vuln_only.total_risk, 4),
        "m14_vuln_mc_risk": round(m14_vuln_mc.total_risk, 4),
        "no_openssh_30_mitigations": list(no_openssh.mitigations),
        "no_openssh_30_cost": no_openssh.cost,
        "no_openssh_30_risk": round(no_openssh.total_risk, 4),
        "no_openssh_30_paths": no_openssh.total_paths,
        "active_structural_count": len(exact_stats[30]["active_structural"]),
        "active_structural_mitigations": exact_stats[30]["active_structural"],
        "pruned_inactive_count": len(exact_stats[30]["pruned_inactive"]),
        "pruned_inactive_mitigations": exact_stats[30]["pruned_inactive"],
        "vuln_instance_count": len(cvss_rows),
        "critical_vuln_host": top_vuln["host"],
        "critical_vuln_id": top_vuln["id"],
        "critical_vuln_cvss": top_vuln["cvss_score"],
        "critical_vuln_paths": top_vuln["paths_broken"],
        "critical_vuln_pct": top_vuln["paths_broken_pct"],
        "critical_edge_label": top_edge["label"],
        "critical_edge_paths": top_edge["paths_broken"],
        "critical_edge_pct": top_edge["paths_broken_pct"],
        "critical_edge_risk_reduction": top_edge["single_risk_reduction"],
        "zerologon_cvss": zerologon["cvss_score"],
        "zerologon_paths": zerologon["paths_broken"],
        "zerologon_pct": zerologon["paths_broken_pct"],
        "zerologon_risk_reduction": zerologon["single_risk_reduction"],
        "zerologon_risk_pct": round(100.0 * zerologon["single_risk_reduction"] / base_eval.total_risk, 2),
        "log4shell_paths": log4shell["paths_broken"],
        "gitlab_paths": gitlab["paths_broken"],
        "dirty_cow_cvss": dirty_cow["cvss_score"],
        "dirty_cow_cvss_rank": dirty_cow["cvss_rank"],
        "openssh_cvss": openssh["cvss_score"],
        "openssh_cvss_rank": openssh["cvss_rank"],
        "threats_total": len(residual_rows),
        "threats_eliminated_30": elim_30,
        "threats_partially_reduced_30": sum(r["status_30"] == "partially_reduced" for r in residual_rows),
        "threats_slowed_only_30": sum(r["status_30"] == "slowed_only" for r in residual_rows),
        "threats_slowed_only_repudiation_30": sum(
            r["status_30"] == "slowed_only" and r["stride"] == "R" for r in residual_rows
        ),
        "threats_uncovered_30": sum(r["status_30"] == "uncovered" for r in residual_rows),
        "threats_eliminated_60_stride": elim_60s,
        "threats_extra_eliminated_60_stride": elim_60s - elim_30,
        "threats_partially_reduced_60_stride": sum(
            r["status_60_stride"] == "partially_reduced" for r in residual_rows
        ),
        "threats_slowed_only_60_stride": sum(r["status_60_stride"] == "slowed_only" for r in residual_rows),
        "threats_slowed_only_repudiation_60_stride": sum(
            r["status_60_stride"] == "slowed_only" and r["stride"] == "R" for r in residual_rows
        ),
        "threats_uncovered_60_stride": sum(r["status_60_stride"] == "uncovered" for r in residual_rows),
        "threats_uncovered_catalogue": sum(r["coverable_by_catalogue"] == "no" for r in residual_rows),
        "threats_partial_catalogue": sum(r["coverable_by_catalogue"] == "partial" for r in residual_rows),
        "threats_remaining_catalogue": sum(r["coverable_by_catalogue"] != "yes" for r in residual_rows),
        "threats_eliminated_catalogue": sum(r["coverable_by_catalogue"] == "yes" for r in residual_rows),
        "threats_remaining_60_stride": sum(r["status_60_stride"] != "eliminated" for r in residual_rows),
        "treatment_counts_30": dict(sorted(treat_counts_30.items())),
        "treatment_counts_60_stride": dict(sorted(treat_counts_60s.items())),
        "step_rule": STEP_RULE,
        "step_keep_sources": list(STEP_KEEP_SOURCES),
        "step_connections_removed": len(model["reachability"]) - len(step_model["reachability"]),
        "step_priced_as": STEP_PRICED_AS,
        "step_cost": step_cost,
        "step_priced_high_as": STEP_PRICED_HIGH,
        "step_high_cost": step_alt_cost,
        "step_high_30_mitigations": list(step_alt.mitigations),
        "step_high_30_cost": step_alt.cost,
        "step_high_30_risk": round(step_alt.total_risk, 4),
        "step_high_30_eliminated": step_elim_counter(step_alt.mitigations),
        "step_exact_30_mitigations": list(step_exact[30].mitigations),
        "step_exact_30_cost": step_exact[30].cost,
        "step_exact_30_risk": round(step_exact[30].total_risk, 4),
        "step_stride_30_mitigations": list(step_stride[30].mitigations),
        "step_stride_30_cost": step_stride[30].cost,
        "step_stride_30_risk": round(step_stride[30].total_risk, 4),
        "step_stride_30_paths": step_stride[30].total_paths,
        "step_stride_60_mitigations": list(step_stride[60].mitigations),
        "step_stride_60_cost": step_stride[60].cost,
        "step_stride_60_risk": round(step_stride[60].total_risk, 4),
        "step_stride_60_paths": step_stride[60].total_paths,
        "threats_eliminated_step_30": sum(r["status_step_30"] == "eliminated" for r in residual_rows),
        "threats_eliminated_step_60": step_elim_counter(step_stride[60].mitigations),
        "threats_remaining_step_30": sum(r["status_step_30"] != "eliminated" for r in residual_rows),
        "treatment_counts_step_30": dict(sorted(treat_counts_step.items())),
        "user_level_risk": {plan: {f"{g}/{s}": round(r, 4) for (g, s), r in sorted(risks.items())}
                            for plan, risks in user_risks.items()},
        "uncatalogued_flaws": [f"{h}:{c}" for h, c in sorted(all_vuln_pairs - patched_pairs)],
        "step_2_reached": {sid: [f"{p}@{h}" for p, h in nodes] for sid, nodes in step2_reached.items()},
        "step_30_reached": {sid: [f"{p}@{h}" for p, h in nodes]
                            for sid, nodes in reached_nodes(step_model, cvss, step_stride[30].mitigations).items()},
        "cvss_first_30_eliminated": next(r["stride_eliminated"] for r in plans_rows if r["plan"] == "cvss_first_30"),
        "cvss_first_30_pair_risk": {f"{r['goal']}/{r['scenario']}": r["after_risk"] for r in before_after_rows
                                    if r["plan"] == "cvss_first_30"},
        "unpatched_vuln_count": len(all_vuln_pairs - patched_pairs),
        "unmitigated_trust_count": len(all_trusts - removed_trusts),
        "unencrypted_flow_count": unencrypted_flows,
    }

    outdir.mkdir(parents=True, exist_ok=True)
    _write_csv(
        outdir / "plans.csv",
        plans_rows,
        [
            "plan",
            "method",
            "budget_pct",
            "budget_eur",
            "spent_eur",
            "mitigations",
            "total_risk",
            "risk_reduction",
            "risk_reduction_pct",
            "surviving_paths",
            "pairs_eliminated",
            "stride_eliminated",
            "m14_selected",
        ],
    )
    _write_csv(
        outdir / "before_after.csv",
        before_after_rows,
        [
            "plan",
            "goal",
            "scenario",
            "before_risk",
            "after_risk",
            "risk_reduction",
            "before_paths",
            "after_paths",
            "budget_eur",
            "spent_eur",
            "mitigations",
        ],
    )
    _write_csv(
        outdir / "residual.csv",
        residual_rows,
        [
            "id",
            "element",
            "element_type",
            "stride",
            "category",
            "severity",
            "exposure",
            "goals",
            "triggers",
            "status_30",
            "remaining_triggers_30",
            "treatment_30",
            "status_60_stride",
            "remaining_triggers_60_stride",
            "treatment_60_stride",
            "coverable_by_catalogue",
            "rationale_30",
            "rationale_60_stride",
            "status_step_30",
            "remaining_triggers_step_30",
            "treatment_step_30",
            "rationale_step_30",
        ],
    )
    _write_csv(
        outdir / "critical_elements.csv",
        critical_rows,
        [
            "element_kind",
            "host",
            "id",
            "label",
            "cvss_score",
            "paths_broken",
            "paths_broken_pct",
            "g1_broken",
            "g2_broken",
            "g3_broken",
            "single_risk_reduction",
            "mitigation_id",
            "mitigation_cost",
        ],
    )
    _write_csv(
        outdir / "cvss_comparison.csv",
        cvss_rows,
        [
            "cvss_rank",
            "path_rank",
            "host",
            "id",
            "cvss_score",
            "paths_broken",
            "paths_broken_pct",
            "g1_broken",
            "g2_broken",
            "g3_broken",
            "single_risk_reduction",
            "mitigation_id",
            "mitigation_cost",
        ],
    )
    (outdir / "summary.json").write_text(
        json.dumps(summary_data, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )
    write_report_fragments(
        outdir,
        model,
        plans_rows,
        before_after_rows,
        critical_rows,
        cvss_rows,
        residual_rows,
        summary_data,
    )
    return summary_data


def apply_command(mitigation_ids: list[str]) -> int:
    """What-if analysis: the risk and the attack paths of each goal and scenario once the given mitigations are
    applied to the model, against the baseline."""
    model = json.loads(MODEL_PATH.read_text(encoding="utf-8"))
    by_id = validate_mitigations(model)
    if unknown := sorted(set(mitigation_ids) - set(by_id)):
        raise MitigationError(f"unknown mitigation: {', '.join(unknown)}")
    cvss = ag.read_cvss(CVSS_CSV)
    base = evaluate_subset(model, cvss, [], enumerate_paths=True)
    after = evaluate_subset(model, cvss, sorted(set(mitigation_ids)), enumerate_paths=True)
    print(f"{' '.join(after.mitigations)}: EUR {after.cost}")
    for goal, scenario in sorted(base.pair_risks):
        key = (goal, scenario)
        print(f"  {goal} {scenario}  risk {base.pair_risks[key]:.4f} -> {after.pair_risks[key]:.4f}  "
              f"paths {base.pair_paths[key]} -> {after.pair_paths[key]}")
    print(f"  total   risk {base.total_risk:.4f} -> {after.total_risk:.4f}  paths {base.total_paths} -> {after.total_paths}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MITIGATE, Task 5: mitigation selection and residual risk")
    parser.add_argument("--outdir", default=str(OUTDIR), help=argparse.SUPPRESS)  # used by tests
    parser.add_argument("--apply", nargs="+", metavar="ID", help="only apply these mitigations (e.g. M03 M07) "
                        "and print the risk and paths of each goal and scenario")
    args = parser.parse_args(argv)
    if args.apply:
        try:
            return apply_command(args.apply)
        except MitigationError as exc:
            print(f"ERROR - {exc}", file=sys.stderr)
            return 1
    try:
        summary_data = run_pipeline(Path(args.outdir))
    except MitigationError as exc:
        print(f"ERROR - {exc}", file=sys.stderr)
        return 1
    print(
        f"baseline   risk={summary_data['baseline_risk']:.4f}  paths={summary_data['baseline_paths']}\n"
        f"exact 30%  EUR {summary_data['exact_30_cost']:>6} / {summary_data['budget_30']}  "
        f"risk={summary_data['exact_30_risk']:.4f} (-{summary_data['exact_30_reduction_pct']:.1f}%)  "
        f"paths={summary_data['exact_30_paths']}  elim={summary_data['threats_eliminated_30']}  "
        f"mitigations={' '.join(summary_data['exact_30_mitigations'])}\n"
        f"exact 60%  EUR {summary_data['exact_60_cost']:>6} / {summary_data['budget_60']}  "
        f"risk={summary_data['exact_60_risk']:.4f}  "
        f"paths={summary_data['exact_60_paths']}  elim={summary_data['threats_eliminated_30']}  "
        f"mitigations={' '.join(summary_data['exact_60_mitigations'])}\n"
        f"60% STRIDE EUR {summary_data['exact_60_stride_cost']:>6} / {summary_data['budget_60']}  "
        f"risk={summary_data['exact_60_stride_risk']:.4f}  "
        f"paths={summary_data['exact_60_stride_paths']}  elim={summary_data['threats_eliminated_60_stride']}  "
        f"mitigations={' '.join(summary_data['exact_60_stride_mitigations'])}\n"
        f"residual 30%   {summary_data['threats_total']} threats: "
        f"{summary_data['threats_eliminated_30']} eliminated, "
        f"{summary_data['threats_partially_reduced_30']} partially reduced, "
        f"{summary_data['threats_slowed_only_30']} M14-only "
        f"({summary_data['threats_slowed_only_repudiation_30']} R), "
        f"{summary_data['threats_uncovered_30']} uncovered\n"
        f"{summary_data['step_rule']} limited to {', '.join(summary_data['step_keep_sources'])} (A-26), then exact 30% STRIDE: "
        f"EUR {summary_data['step_stride_30_cost']}  risk={summary_data['step_stride_30_risk']:.4f}  "
        f"elim={summary_data['threats_eliminated_step_30']}  "
        f"mitigations={' '.join(summary_data['step_stride_30_mitigations'])}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
