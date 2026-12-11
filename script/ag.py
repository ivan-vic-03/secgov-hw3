"""AG, Task 4: MultiGraph attack graph, attack paths and their risk.

    uv run script/ag.py                 # everything, PNG included (needs Graphviz)
    uv run script/ag.py --no-render     # the DOT files, without the PNG files

Reads `output/task1/model.json` (hosts, services, vulnerabilities, misconfigurations, trust relations,
service-reachable connections, scenarios, goals) and `data/cvss.csv` (one CVSS vector per CVE, A-10). Writes to
`output/task4/`. Model, with the slide numbers of "Attack graphs":

- A node is (privilege, host), privileges none < user < root; the internet is one node, where the external
  attacker holds `none` (slide 45; S1 in `network.json`).
- An edge is one step: a vulnerability, a misconfiguration or a trust relation. It leaves every node of the
  source host whose privilege is at least the one the step requires (monotone privileges) and enters the node of
  the privilege it grants on the destination (slides 36, 38, 45).
- A network step needs a service-reachable connection to the vulnerable service (Task 1), or the same host
  (A-04); a local step (AV:L) stays on its host; a trust relation needs no connection (see `TRUST`).
- A path is a simple path from the start node of a scenario that ends at the first node meeting the goal. No node
  is repeated, but a path may leave a host and come back to it with another privilege (A-17).
- Risk of a path (slides 66-68): lambda = AV*AC*Au (v2) or AV*AC*PR*UI (v3.1); MTAO = sum of 1/lambda;
  likelihood = -20*log10((MTAO - MTAO_MIN)/MTAO); impact = C+I+A of the last step; risk = likelihood*impact.
"""

import argparse
import csv
import json
import math
import shutil
import subprocess
import sys
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODEL = ROOT / "output" / "task1" / "model.json"
CVSS = ROOT / "data" / "cvss.csv"
OUTDIR = ROOT / "output" / "task4"
INTERNET = "INTERNET"
RANK = {"none": 0, "user": 1, "root": 2}
MTAO_MIN = 1.0  # slide 67: "default to 1"

# CVSS weights: v3.1 specification, Table 16; v2 guide, section 3.2.1 (report/references.bib: cvss31, cvss2).
V3 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}
V3_PR = {("N", "U"): 0.85, ("L", "U"): 0.62, ("H", "U"): 0.27, ("N", "C"): 0.85, ("L", "C"): 0.68, ("H", "C"): 0.5}
V2 = {
    "AV": {"N": 1.0, "A": 0.646, "L": 0.395},
    "AC": {"L": 0.71, "M": 0.61, "H": 0.35},
    "Au": {"N": 0.704, "S": 0.56, "M": 0.45},
    "CIA": {"C": 0.660, "P": 0.275, "N": 0.0},
}

# Steps without a CVE get an assumed CVSS v3.1 vector, chosen so that the slide-38 rule gives back the privilege
# that network.json grants (A-15). Trust relations: PR from `requires` (none stated: user), S:C if they grant root.
MISCONFIGURATION = {
    "MC1": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # default administrator credentials
    "MC2": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",  # password authentication, no lockout
}
TRUST = "CVSS:3.1/AV:N/AC:L/PR:{pr}/UI:N/S:{s}/C:H/I:H/A:H"


@dataclass(frozen=True)
class Step:
    """One way to move: from `src` holding at least `requires`, to `dst` with `grants`."""

    id: str  # the CVE, the misconfiguration or the trust relation
    kind: str  # vulnerability, misconfiguration, trust
    src: str
    dst: str
    requires: str
    grants: str
    vector: str
    lam: float
    impact: float

    @property
    def label(self) -> str:
        return self.id


@dataclass(frozen=True)
class Edge:
    source: tuple[str, str]  # (privilege, host)
    target: tuple[str, str]
    step: Step


def node_id(node: tuple[str, str]) -> str:
    return f"{node[0]}@{node[1]}"


# ---------------------------------------------------------------- CVSS: privileges and risk factors


def parse_vector(vector: str) -> tuple[str, dict[str, str]]:
    """('3.1' or '2.0', metrics) of a CVSS vector string."""
    parts = vector.split("/")
    if parts[0].startswith("CVSS:"):
        version, parts = parts[0].removeprefix("CVSS:"), parts[1:]
        if version != "3.1":
            raise ValueError(f"unsupported CVSS version in {vector}")
    else:
        version = "2.0"
    metrics = dict(part.split(":", 1) for part in parts)
    needed = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"} if version == "3.1" else {"AV", "AC", "Au", "C", "I", "A"}
    if not needed <= metrics.keys():
        raise ValueError(f"incomplete CVSS vector {vector}")
    return version, metrics


def privileges(vector: str) -> tuple[str, str, str]:
    """(access, required privilege, granted privilege): slides 36 (v2) and 38 (v3), plus A-13."""
    version, m = parse_vector(vector)
    access = {"N": "remote", "A": "adjacent", "L": "local", "P": "physical"}[m["AV"]]
    if version == "2.0":
        requires = {"N": "none", "S": "user", "M": "root"}[m["Au"]]
        worst = max(("N", "P", "C").index(m[k]) for k in ("C", "I", "A"))
        grants = ("none", "user", "root")[worst]
    else:
        requires = {"N": "none", "L": "user", "H": "root"}[m["PR"]]
        worst = max(("N", "L", "H").index(m[k]) for k in ("C", "I", "A"))
        grants = ("none", "user", "user" if m["S"] == "U" else "root")[worst]
        # A-13: a local exploit that needs a user account and fully compromises the host is an escalation to
        # root (slide 40: "allows local users to gain root privilege"; slide 46 draws it user -> root).
        if access == "local" and requires == "user" and worst == 2:
            grants = "root"
    return access, requires, grants


def exploitability(vector: str) -> float:
    """lambda of slide 66: AV*AC*Au (v2) or AV*AC*PR*UI (v3)."""
    version, m = parse_vector(vector)
    if version == "2.0":
        return V2["AV"][m["AV"]] * V2["AC"][m["AC"]] * V2["Au"][m["Au"]]
    return V3["AV"][m["AV"]] * V3["AC"][m["AC"]] * V3_PR[(m["PR"], m["S"])] * V3["UI"][m["UI"]]


def impact(vector: str) -> float:
    """C + I + A of slide 67, with the CVSS weights of the vector's version (A-16)."""
    version, m = parse_vector(vector)
    weights = V2["CIA"] if version == "2.0" else V3["CIA"]
    return sum(weights[m[k]] for k in ("C", "I", "A"))


def discloses_only(vector: str) -> bool:
    """True if the vector has an impact on confidentiality and none on integrity or availability: the step only
    discloses information, although the rule of slide 38 may grant a privilege for it."""
    _, m = parse_vector(vector)
    return m["C"] != "N" and m["I"] == "N" and m["A"] == "N"


def mtao(path: list[Edge]) -> float:
    return sum(1 / edge.step.lam for edge in path)


def likelihood(mtao_value: float, mtao_min: float = MTAO_MIN) -> float:
    if mtao_value <= mtao_min:
        raise ValueError(f"MTAO {mtao_value} is not above MTAO_min {mtao_min}")
    return -20 * math.log10((mtao_value - mtao_min) / mtao_value)


def path_risk(path: list[Edge], mtao_min: float = MTAO_MIN) -> dict[str, float]:
    value = mtao(path)
    like = likelihood(value, mtao_min)
    hit = path[-1].step.impact
    return {"mtao": value, "likelihood": like, "impact": hit, "risk": like * hit}


# ---------------------------------------------------------------- graph


def read_cvss(path: Path = CVSS) -> dict[str, str]:
    with path.open(encoding="utf-8", newline="") as handle:
        return {row["cve"]: row["vector"] for row in csv.DictReader(handle)}


def steps(model: dict, cvss: dict[str, str]) -> tuple[list[Step], list[dict]]:
    """Every step instance (source, destination) of the model, and the steps that grant nothing."""
    hosts = {h["id"]: h for h in model["hosts"]}
    reach: dict[tuple[str, str], set[str]] = {}
    for e in model["reachability"]:
        if e["service_reachable"]:
            reach.setdefault((e["src"], e["dst"]), set()).update(e["services"])
    for h in hosts.values():  # A-04: a host reaches its own network services
        reach.setdefault((h["id"], h["id"]), set()).update(s["name"] for s in h["services"] if s["port"] > 0)
    sources = sorted({src for src, _ in reach})

    def remote(dst: str, service: str) -> list[str]:
        return [src for src in sources if service in reach.get((src, dst), ())]

    found: list[Step] = []
    useless: list[dict] = []
    for h in sorted(hosts.values(), key=lambda h: h["id"]):
        items = [(v["cve"], "vulnerability", v["service"], None) for v in h["vulnerabilities"]]
        items += [(c["id"], "misconfiguration", c["service"], c["grants"]) for c in h["misconfigurations"]]
        for ident, kind, service, stated in items:
            if kind == "vulnerability":
                if ident not in cvss:
                    raise KeyError(f"{ident} on {h['id']} has no vector in data/cvss.csv")
                vector = cvss[ident]
            else:
                if ident not in MISCONFIGURATION:
                    raise KeyError(f"misconfiguration {ident} has no assumed vector (A-15)")
                vector = MISCONFIGURATION[ident]
            access, requires, grants = privileges(vector)
            if stated is not None and grants != stated:
                raise AssertionError(f"assumed vector of {ident} grants {grants}, network.json states {stated} (A-15)")
            if grants == "none":
                useless.append({"id": ident, "host": h["id"], "vector": vector, "reason": "grants no privilege"})
                continue
            if access == "local":
                srcs = [h["id"]]
            elif access == "remote":
                srcs = remote(h["id"], service)
            else:
                raise ValueError(f"{ident} on {h['id']}: access '{access}' is not modelled")
            for src in srcs:
                found.append(Step(ident, kind, src, h["id"], requires, grants, vector,
                                  exploitability(vector), impact(vector)))
    for t in sorted(model["trust_relations"], key=lambda t: t["id"]):
        requires = {None: "user", "user on source": "user", "root on source": "root"}[t["requires"]]
        vector = TRUST.format(pr="L" if requires == "user" else "H", s="U" if t["grants"] == "user" else "C")
        access, requires_v, grants_v = privileges(vector)
        if (requires_v, grants_v) != (requires, t["grants"]):
            raise AssertionError(f"assumed vector of {t['id']} does not reproduce network.json (A-15)")
        found.append(Step(t["id"], "trust", t["from_host"], t["to_host"], requires, t["grants"], vector,
                          exploitability(vector), impact(vector)))
    return found, useless


def held(host: str) -> tuple[str, ...]:
    """The privileges of the nodes of `host`: none on the internet, user or root on a host."""
    return ("none",) if host == INTERNET else ("user", "root")


def edges(all_steps: list[Step]) -> list[Edge]:
    """The MultiGraph: one edge per step and per source privilege at least the required one."""
    out = []
    for s in all_steps:
        for privilege in held(s.src):
            if RANK[privilege] < RANK[s.requires]:
                continue
            if s.src == s.dst and RANK[s.grants] <= RANK[privilege]:
                continue  # a step on the same host that gains nothing
            out.append(Edge((privilege, s.src), (s.grants, s.dst), s))
    return sorted(out, key=lambda e: (node_id(e.source), node_id(e.target), e.step.id))


@dataclass
class AttackGraph:
    steps: list[Step]
    useless: list[dict]
    edges: list[Edge]

    def __post_init__(self):
        self.out: dict[tuple[str, str], list[Edge]] = {}
        for e in self.edges:
            self.out.setdefault(e.source, []).append(e)

    @property
    def nodes(self) -> list[tuple[str, str]]:
        found = {e.source for e in self.edges} | {e.target for e in self.edges}
        return sorted(found, key=lambda n: (n[1] != INTERNET, n[1], RANK[n[0]]))


def build(model: dict, cvss: dict[str, str]) -> AttackGraph:
    found, useless = steps(model, cvss)
    return AttackGraph(found, useless, edges(found))


def start_node(scenario: dict) -> tuple[str, str]:
    """The node where the attacker of `scenario` starts. The LOADER accepts entries that the MultiGraph cannot
    start from; they are errors here, so that none of them passes for a scenario with no path."""
    sid = scenario["id"]
    if "entry_host" in scenario and "entry_zone" in scenario:
        raise ValueError(f"scenario {sid} has both an entry host and an entry zone: the attack graph needs one start")
    if "entry_host" in scenario:
        host = scenario["entry_host"]
    elif scenario.get("entry_zone") == "internet":
        host = INTERNET
    else:
        raise ValueError(f"scenario {sid} has no entry host and no internet entry")
    privilege = scenario["initial_privilege"]
    if privilege not in held(host):
        raise ValueError(f"scenario {sid} starts with '{privilege}' on {host}, but the attack graph has only "
                         f"{' and '.join(held(host))} nodes there, so no step could leave it")
    return privilege, host


def reached(node: tuple[str, str], goal: dict) -> bool:
    return node[1] == goal["host"] and RANK[node[0]] >= RANK[goal["privilege"]]


def all_paths(graph: AttackGraph, start: tuple[str, str], goal: dict, limit: int | None = None) -> list[list[Edge]]:
    """Every simple path from `start` to the first node that meets `goal` (depth-first, deterministic).
    With `limit`, only paths of at most `limit` steps (path pruning, slide 64)."""
    found: list[list[Edge]] = []
    if reached(start, goal):
        return found
    stack = [(start, iter(graph.out.get(start, ())))]
    on_path = {start}
    path: list[Edge] = []
    while stack:
        node, pending = stack[-1]
        edge = next(pending, None)
        if edge is None:
            stack.pop()
            on_path.discard(node)
            if path:
                path.pop()
            continue
        if edge.target in on_path:
            continue
        if reached(edge.target, goal):
            found.append([*path, edge])
            continue
        if limit is not None and len(path) + 1 >= limit:
            continue
        path.append(edge)
        on_path.add(edge.target)
        stack.append((edge.target, iter(graph.out.get(edge.target, ()))))
    return found


def path_text(path: list[Edge]) -> str:
    parts = [node_id(path[0].source)]
    for edge in path:
        parts += [edge.step.label, node_id(edge.target)]
    return " > ".join(parts)


def returns_to_a_host(path: list[Edge]) -> bool:
    """True if the path leaves a host and later comes back to it, which, since no node is repeated, it does with
    another privilege. An escalation on the same host, from one of its nodes to the next, is not a return. The
    paths that return are those that the slides' count of paths "(no repetition)" of hosts leaves out (slide 60)."""
    hosts = [path[0].source[1]] + [edge.target[1] for edge in path]
    visits = [host for i, host in enumerate(hosts) if i == 0 or host != hosts[i - 1]]
    return len(visits) != len(set(visits))


def reachable(graph: AttackGraph, start: tuple[str, str]) -> set[tuple[str, str]]:
    """Every node that some path from `start` reaches, `start` included."""
    seen, stack = {start}, [start]
    while stack:
        for edge in graph.out.get(stack.pop(), ()):
            if edge.target not in seen:
                seen.add(edge.target)
                stack.append(edge.target)
    return seen


def ranked(paths: list[list[Edge]]) -> list[tuple[list[Edge], dict[str, float]]]:
    scored = [(p, path_risk(p)) for p in paths]
    return sorted(scored, key=lambda item: (-round(item[1]["risk"], 12), len(item[0]), path_text(item[0])))



def best_path(graph: AttackGraph, start: tuple[str, str], goal: dict) -> tuple[list[Edge], dict[str, float]] | None:
    """The path of highest risk, without enumerating paths. MTAO is a sum over the steps and the likelihood falls
    as MTAO grows, so for each last step e the best path is a shortest path (weights 1/lambda) to the source of e
    that avoids the goal nodes; the risk is then the best of these over every last step (Dijkstra)."""
    import heapq

    dist = {start: 0.0}
    back: dict[tuple[str, str], Edge] = {}
    queue = [(0.0, node_id(start), start)]
    done = set()
    while queue:
        d, _, node = heapq.heappop(queue)
        if node in done:
            continue
        done.add(node)
        for edge in graph.out.get(node, ()):
            if reached(edge.target, goal):
                continue
            nd = d + 1 / edge.step.lam
            if nd < dist.get(edge.target, math.inf) - 1e-12:
                dist[edge.target] = nd
                back[edge.target] = edge
                heapq.heappush(queue, (nd, node_id(edge.target), edge.target))
    best = None
    for edge in graph.edges:
        if edge.source in done and reached(edge.target, goal) and not reached(edge.source, goal):
            path = []
            node = edge.source
            while node != start:
                path.append(back[node])
                node = back[node].source
            path = [*reversed(path), edge]
            risk = path_risk(path)
            key = (-round(risk["risk"], 12), len(path), path_text(path))
            if best is None or key < best[0]:
                best = (key, path, risk)
    return None if best is None else (best[1], best[2])


def flat_zones(model: dict) -> tuple[dict, int, int]:
    """Sensitivity of A-02: the model with every zone a flat LAN, and the service-reachable triples and pairs
    added (as Task 1 counts them: FlatExtraTriples, FlatExtraPairs)."""
    flat = json.loads(json.dumps(model))
    have = {(e["src"], e["dst"], e["port"]) for e in model["reachability"] if e["service_reachable"]}
    extra = set()
    for a in model["hosts"]:
        for b in model["hosts"]:
            if a["id"] != b["id"] and a["zone"] == b["zone"]:
                for s in b["services"]:
                    if s["port"] > 0 and (a["id"], b["id"], s["port"]) not in have:
                        extra.add((a["id"], b["id"], s["port"], s["name"]))
    for src, dst, port, name in sorted(extra):
        flat["reachability"].append({"src": src, "dst": dst, "port": port, "services": [name],
                                     "service_reachable": True})
    return flat, len({(a, b, port) for a, b, port, _ in extra}), len({(a, b) for a, b, _, _ in extra})


def without(graph: AttackGraph, *step_ids: str) -> AttackGraph:
    """The graph without every edge of the given steps, on whatever host they are."""
    return AttackGraph(graph.steps, graph.useless, [e for e in graph.edges if e.step.id not in step_ids])


def unconnected_trusts(model: dict) -> list[str]:
    """The trust relations whose source has no permitted connection to their target (A-02, A-14)."""
    permitted = {(e["src"], e["dst"]) for e in model["reachability"]}
    return sorted(t["id"] for t in model["trust_relations"] if (t["from_host"], t["to_host"]) not in permitted)


def coverage(model: dict, cvss: dict[str, str], graph: AttackGraph) -> dict:
    """What the graph leaves out: the hosts without a node, the hosts of which no scenario reaches a node, the
    steps of the model without an edge (and why), and the steps that a node reached by a scenario cannot take
    because of the privilege they require (slides 36, 38, 45; A-17)."""
    scenarios = sorted(model["attacker_scenarios"], key=lambda s: s["id"])
    reached = {s["id"]: reachable(graph, start_node(s)) for s in scenarios}
    every = set().union(*reached.values())
    with_node = {node[1] for node in graph.nodes}
    with_edge = {(e.step.id, e.step.dst) for e in graph.edges}
    granting_nothing = {(u["id"], u["host"]) for u in graph.useless}
    no_edge = []
    for h in sorted(model["hosts"], key=lambda h: h["id"]):
        items = [(v["cve"], "vulnerability", cvss[v["cve"]]) for v in h["vulnerabilities"]]
        items += [(c["id"], "misconfiguration", MISCONFIGURATION[c["id"]]) for c in h["misconfigurations"]]
        for ident, kind, vector in items:
            if (ident, h["id"]) in with_edge or (ident, h["id"]) in granting_nothing:
                continue
            others = {s.src for s in graph.steps if (s.id, s.dst) == (ident, h["id"])} - {h["id"]}
            if privileges(vector)[0] == "local":
                reason = "it gives no privilege beyond the one it requires"
            elif not others:
                reason = "no other host reaches its service"
            else:
                reason = "no node of a host that reaches its service holds the privilege it requires"
            no_edge.append({"id": ident, "kind": kind, "host": h["id"], "vector": vector,
                            "lambda": _r(exploitability(vector)), "reason": reason})
    for t in sorted(model["trust_relations"], key=lambda t: t["id"]):
        if (t["id"], t["to_host"]) not in with_edge:
            no_edge.append({"id": t["id"], "kind": "trust", "host": t["to_host"],
                            "reason": "no node of its source holds the privilege it requires"})
    blocked = sorted({(node_id(n), s.id, s.dst) for s in graph.steps for n in every
                      if n[1] == s.src and RANK[n[0]] < RANK[s.requires]})
    return {
        "hosts_without_node": sorted(h["id"] for h in model["hosts"] if h["id"] not in with_node),
        "hosts_not_reached": sorted(with_node - {node[1] for node in every} - {INTERNET}),
        "nodes_reached": {**{sid: len(nodes) for sid, nodes in reached.items()}, "any": len(every)},
        "steps_without_edge": no_edge,
        "steps_blocked_by_precondition": [{"node": n, "step": s, "target_host": d} for n, s, d in blocked],
    }


# ---------------------------------------------------------------- outputs


def analyse(model: dict, cvss: dict[str, str], limit: int | None = None) -> dict:
    """Graph, ranked paths and timing for every (scenario, goal) pair: what main() writes and Task 5 reuses."""
    t0 = time.perf_counter()
    graph = build(model, cvss)
    built = time.perf_counter() - t0
    results = []
    for scenario in sorted(model["attacker_scenarios"], key=lambda s: s["id"]):
        start = start_node(scenario)
        for goal in sorted(model["goals"], key=lambda g: g["id"]):
            t0 = time.perf_counter()
            paths = all_paths(graph, start, goal, limit)
            enumerated = time.perf_counter() - t0
            t0 = time.perf_counter()
            ranking = ranked(paths)
            scored = time.perf_counter() - t0
            results.append({"scenario": scenario["id"], "goal": goal["id"], "start": start, "ranking": ranking,
                            "seconds_paths": enumerated, "seconds_risk": scored})
    return {"graph": graph, "seconds_graph": built, "results": results}


def _r(x: float) -> float:
    return round(x, 4)


def write_paths(path: Path, results: list[dict]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["goal", "scenario", "path", "mtao", "likelihood", "impact", "risk"])
        for res in sorted(results, key=lambda r: (r["goal"], r["scenario"])):
            for p, risk in res["ranking"]:
                writer.writerow([res["goal"], res["scenario"], path_text(p), _r(risk["mtao"]),
                                 _r(risk["likelihood"]), _r(risk["impact"]), _r(risk["risk"])])


def off_path(analysis: dict) -> list[str]:
    """The steps of the model (vulnerabilities, misconfigurations, trust relations) on no path of any goal and
    scenario."""
    graph = analysis["graph"]
    on_path = {e.step.id for res in analysis["results"] for p, _ in res["ranking"] for e in p}
    return sorted(({s.id for s in graph.steps} | {u["id"] for u in graph.useless}) - on_path)


def graph_document(analysis: dict, covered: dict) -> dict:
    """attack_graph.json: the graph, what it leaves out (`coverage`, and the steps on no path of any goal and
    scenario), and per goal and scenario the paths: their number and lengths, the highest risk, the top three, the
    step with which they end, the steps that every one of them takes, and how many return to a host."""
    graph = analysis["graph"]
    step_fields = ("id", "kind", "src", "dst", "requires", "grants", "vector")
    summary = []
    for res in sorted(analysis["results"], key=lambda r: (r["goal"], r["scenario"])):
        ranking = res["ranking"]
        lengths = [len(p) for p, _ in ranking]
        common = set.intersection(*({e.step.id for e in p} for p, _ in ranking)) if ranking else set()
        summary.append({
            "goal": res["goal"], "scenario": res["scenario"], "start": node_id(res["start"]),
            "paths": len(ranking), "shortest": min(lengths, default=None), "longest": max(lengths, default=None),
            "risk": _r(ranking[0][1]["risk"]) if ranking else None,
            "top3": [{"path": path_text(p), **{k: _r(v) for k, v in risk.items()}} for p, risk in ranking[:3]],
            "last_steps": dict(sorted(Counter(p[-1].step.id for p, _ in ranking).items())),
            "steps_on_every_path": sorted(common),
            "paths_returning_to_a_host": sum(returns_to_a_host(p) for p, _ in ranking),
        })
    return {
        "nodes": [{"id": node_id(n), "privilege": n[0], "host": n[1]} for n in graph.nodes],
        "edges": [{"source": node_id(e.source), "target": node_id(e.target),
                   **{f: getattr(e.step, f) for f in step_fields},
                   "lambda": _r(e.step.lam), "impact": _r(e.step.impact)} for e in graph.edges],
        "steps_granting_no_privilege": graph.useless,
        **covered,
        "steps_on_no_path": off_path(analysis),
        "mtao_min": MTAO_MIN,
        "results": summary,
    }


def timing_document(analysis: dict) -> dict:
    return {
        "note": "seconds on the machine that ran the script; they change from run to run",
        "graph": round(analysis["seconds_graph"], 4),
        "pairs": [{"goal": r["goal"], "scenario": r["scenario"], "paths": len(r["ranking"]),
                   "enumeration": round(r["seconds_paths"], 4), "risk": round(r["seconds_risk"], 4)}
                  for r in sorted(analysis["results"], key=lambda r: (r["goal"], r["scenario"]))],
    }


def write_json(path: Path, document: dict) -> None:
    path.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


FLAT_LIMITS = range(1, 10)  # path pruning: maximum number of steps tried on the flat-zone graph
EXAMPLE_MTAO = 14.04  # slide 67: the MTAO of the worked example of the risk method, printed with likelihood 0.64
EXERCISE_MTAO = 9.58  # slide 80: the MTAO of the solution of the worked exercise, printed with likelihood 1.01
LECTURE_V3_HIGH = 1.5  # slide 67: the impact weight of a High C, I or A; slide 68: CVSS v3 impact in [0.125, 4.5]


def disclosure_steps(graph: AttackGraph) -> list[str]:
    """The steps with an edge that only disclose information (`discloses_only`): the rule of slide 38 grants them a
    privilege all the same. Each one is removed in turn in the sensitivity analysis."""
    return sorted({e.step.id for e in graph.edges if discloses_only(e.step.vector)})


def _best(graph: AttackGraph, model: dict) -> list[dict]:
    rows = []
    for scenario in sorted(model["attacker_scenarios"], key=lambda s: s["id"]):
        for goal in sorted(model["goals"], key=lambda g: g["id"]):
            found = best_path(graph, start_node(scenario), goal)
            rows.append({"goal": goal["id"], "scenario": scenario["id"],
                         "risk": _r(found[1]["risk"]) if found else None,
                         "path": path_text(found[0]) if found else None})
    return sorted(rows, key=lambda r: (r["goal"], r["scenario"]))


def _reduced(graph: AttackGraph, model: dict) -> list[dict]:
    """Per goal and scenario of a reduced graph: the number of paths and the exact best path."""
    scenarios = {s["id"]: s for s in model["attacker_scenarios"]}
    goals = {g["id"]: g for g in model["goals"]}
    rows = _best(graph, model)
    for row in rows:
        row["paths"] = len(all_paths(graph, start_node(scenarios[row["scenario"]]), goals[row["goal"]]))
    return rows


def host_once(results: list[dict]) -> list[dict]:
    """Per goal and scenario, the paths that visit each host once (`returns_to_a_host` false) and their highest
    risk; and how many of the paths that return to a host are slower (higher MTAO) than a path that visits each
    host once and ends with the same step, hence of lower risk (the impact depends only on the last step)."""
    rows = []
    for res in sorted(results, key=lambda r: (r["goal"], r["scenario"])):
        once = [(p, risk) for p, risk in res["ranking"] if not returns_to_a_host(p)]
        back = [(p, risk) for p, risk in res["ranking"] if returns_to_a_host(p)]
        fastest: dict[str, float] = {}
        for p, risk in once:
            fastest[p[-1].step.id] = min(fastest.get(p[-1].step.id, math.inf), risk["mtao"])
        rows.append({
            "goal": res["goal"], "scenario": res["scenario"], "paths": len(once), "returning": len(back),
            "returning_slower": sum(risk["mtao"] > fastest.get(p[-1].step.id, math.inf) for p, risk in back),
            "longest": max((len(p) for p, _ in once), default=None),
            "risk": _r(once[0][1]["risk"]) if once else None, "path": path_text(once[0][0]) if once else None,
        })
    return rows


def user_level(model: dict, graph: AttackGraph, results: list[dict]) -> list[dict]:
    """Every goal that requires root, asked instead with user privileges on its host: per scenario the paths, the
    highest risk, the steps with which the paths end, and the rank of the goal among the goals of the scenario
    (1 = highest risk) with this goal in place of the one of the file."""
    top = {(r["goal"], r["scenario"]): (r["ranking"][0][1]["risk"] if r["ranking"] else 0.0) for r in results}
    rows = []
    for goal in sorted(model["goals"], key=lambda g: g["id"]):
        if goal["privilege"] != "root":
            continue
        lower = {**goal, "privilege": "user"}
        for scenario in sorted(model["attacker_scenarios"], key=lambda s: s["id"]):
            ranking = ranked(all_paths(graph, start_node(scenario), lower))
            risk = ranking[0][1]["risk"] if ranking else 0.0
            above = sum(r > risk and not math.isclose(r, risk) for (g, s), r in top.items()
                        if s == scenario["id"] and g != goal["id"])
            rows.append({
                "goal": goal["id"], "host": goal["host"], "privilege": "user", "scenario": scenario["id"],
                "paths": len(ranking), "risk": _r(risk), "path": path_text(ranking[0][0]) if ranking else None,
                "last_steps": dict(sorted(Counter(p[-1].step.id for p, _ in ranking).items())),
                "rank": 1 + above,
            })
    return rows


def sensitivity(model: dict, cvss: dict[str, str], graph: AttackGraph, results: list[dict]) -> tuple[dict, dict]:
    """(document, seconds): flat zones (A-02) with path pruning and the exact best path; each step that only
    discloses information granting nothing; the trust relations with no permitted connection removed (A-14); the
    paths that visit each host once; the goals that require root asked with user privileges."""
    flat, triples, pairs = flat_zones(model)
    flat_graph = build(flat, cvss)
    pruned, seconds = [], []
    for limit in FLAT_LIMITS:
        t0 = time.perf_counter()
        count = sum(len(all_paths(flat_graph, start_node(s), g, limit))
                    for s in model["attacker_scenarios"] for g in model["goals"])
        seconds.append({"limit": limit, "paths": count, "seconds": round(time.perf_counter() - t0, 4)})
        pruned.append({"limit": limit, "paths": count})
    trusts = unconnected_trusts(model)
    document = {
        "flat_zones": {"extra_triples": triples, "extra_pairs": pairs, "nodes": len(flat_graph.nodes),
                       "edges": len(flat_graph.edges), "pruned": pruned, "best": _best(flat_graph, model)},
        **{f"without_{step}": _reduced(without(graph, step), model) for step in disclosure_steps(graph)},
        "without_unconnected_trusts": {"steps": trusts, "results": _reduced(without(graph, *trusts), model)},
        "paths_visiting_each_host_once": host_once(results),
        "goals_at_user_level": user_level(model, graph, results),
    }
    return document, {"flat_zones_pruned": seconds}


# ---------------------------------------------------------------- drawing

COLOURS = {"none": "#d9d9d9", "user": "#ffe08a", "root": "#f4a582"}
PATH_COLOURS = {"S1": ["#b2182b", "#d6604d", "#f4a582"], "S2": ["#2166ac", "#4393c3", "#92c5de"]}
DOT_HEAD = ['  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=18];',
            '  edge [arrowsize=0.8, fontname="Helvetica", fontsize=16];']


def _clusters(nodes: list[tuple[str, str]], model: dict) -> list[str]:
    """One dashed box per host holding its privilege nodes (slide 46); the host is named in each node, since a
    box label would be crossed by the edges that enter the box."""
    names = {h["id"]: h["name"] for h in model["hosts"]}
    by_host: dict[str, list[tuple[str, str]]] = {}
    for node in nodes:
        by_host.setdefault(node[1], []).append(node)
    lines = []
    for host, members in by_host.items():
        title = host if host == INTERNET else f"{host} {names[host]}"
        lines.append(f'  subgraph "cluster_{host}" {{ label=""; style=dashed; color="#969696";')
        for node in members:
            lines.append(f'    "{node_id(node)}" [label="{title}\\n{node[0]}", fillcolor="{COLOURS[node[0]]}"];')
        lines.append("  }")
    return lines


Top = list[tuple[str, int, list[Edge]]]  # (scenario, rank, path) of the top paths of one goal


def _bundles(top: Top) -> dict[tuple, list[tuple[str, int]]]:
    """The paths that take each step between the same two nodes: (source, target, step) -> [(scenario, rank)]."""
    bundles: dict[tuple, list[tuple[str, int]]] = {}
    for sid, rank, path in top:
        for edge in path:
            bundles.setdefault((edge.source, edge.target, edge.step.label), []).append((sid, rank))
    return bundles


def _ranks(step: str, users: list[tuple[str, int]]) -> str:
    """The label of a highlighted edge: the step and the ranks of the paths that take it (e.g. "T3 / S1: 1 2 / S2: 1")."""
    ranks = " / ".join(f"{sid}: " + " ".join(str(r) for s, r in users if s == sid) for sid in sorted({s for s, _ in users}))
    return f"{step}\\n{ranks}"


def _highlighted(source: tuple[str, str], target: tuple[str, str], step: str, users: list[tuple[str, int]],
                 label: str | None = None) -> str:
    """One edge with one coloured line per path (S1 red, S2 blue, darker for a higher rank), labelled by `_ranks`,
    or by `label` if given (none if empty)."""
    colours = ":".join(PATH_COLOURS[sid][rank - 1] for sid, rank in users)
    text = _ranks(step, users) if label is None else label
    return (f'  "{node_id(source)}" -> "{node_id(target)}" [color="{colours}", penwidth=2.5'
            + (f', label="{text}"' if text else "") + "];")


def graph_dot(graph: AttackGraph, model: dict, top: Top | None = None) -> str:
    """The whole MultiGraph: plain, with every edge labelled by its step, or with the top paths of one goal
    highlighted as in `top_paths_dot` and every other edge thin, grey and without a label, so that the labels of
    the highlighted edges stay legible (the step of a grey edge is kept as its tooltip, which a PNG does not show).
    The grey edges are drawn first, so that the highlighted edges lie on top, and the nodes after the edges, so that
    no edge crosses their labels. newrank: without it, dot 14.1.2 stops with "trouble in init_rank" on the host
    boxes of this graph."""
    lines = ["digraph AG {", '  graph [rankdir=TB, newrank=true, outputorder=edgesfirst, fontname="Helvetica"];',
             *DOT_HEAD,
             *_clusters(graph.nodes, model)]
    if top is None:
        for edge in graph.edges:
            lines.append(f'  "{node_id(edge.source)}" -> "{node_id(edge.target)}" [label="{edge.step.label}"];')
        return "\n".join([*lines, "}"]) + "\n"
    bundles = _bundles(top)
    keys = [(e.source, e.target, e.step.label) for e in graph.edges]
    if len(set(keys)) != len(keys) or not set(bundles) <= set(keys):
        raise ValueError("the highlighted paths must be made of edges of the graph, each drawn once")
    for source, target, step in keys:
        if (source, target, step) not in bundles:
            lines.append(f'  "{node_id(source)}" -> "{node_id(target)}" [color="#c8c8c8", penwidth=0.8, '
                         f'arrowsize=0.6, tooltip="{step}"];')
    # parallel highlighted edges between the same two nodes share one label: dot would draw their labels on top of
    # each other when the two nodes lie on the same rank
    parallel: dict[tuple, list[tuple]] = {}
    for key in bundles:
        parallel.setdefault(key[:2], []).append(key)
    for key, users in bundles.items():
        group = parallel[key[:2]]
        if len(group) == 1:
            label = None
        else:
            label = "\\n".join(_ranks(k[2], bundles[k]) for k in group) if key == group[0] else ""
        lines.append(_highlighted(*key, users, label))
    return "\n".join([*lines, "}"]) + "\n"


def top_paths_dot(model: dict, top: Top) -> str:
    """The part of the MultiGraph covered by the top paths of one goal; the paths that share a step between the
    same two nodes are drawn as one edge (`_highlighted`)."""
    nodes = {path[0].source for _, _, path in top} | {e.target for _, _, path in top for e in path}
    ordered = sorted(nodes, key=lambda n: (n[1] != INTERNET, n[1], RANK[n[0]]))
    lines = ["digraph TOP {",
             '  graph [rankdir=TB, ranksep=0.5, nodesep=0.35, outputorder=edgesfirst, fontname="Helvetica"];',
             *DOT_HEAD,
             *_clusters(ordered, model)]
    lines += [_highlighted(*key, users) for key, users in _bundles(top).items()]
    return "\n".join([*lines, "}"]) + "\n"


# ---------------------------------------------------------------- report fragments (section 6)


def _tex_path(text: str) -> str:
    return text.replace(" > ", r" $\to$\allowbreak{} ")


def _number(n: int) -> str:
    return f"{n:,}".replace(",", "{,}")


def _and(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def _tie_at_cut(ranking: list, cut: int = 3) -> bool:
    """True if the path ranked `cut` has the same risk as the next one, so that the tie-break picks the top three."""
    return len(ranking) > cut and math.isclose(ranking[cut - 1][1]["risk"], ranking[cut][1]["risk"], rel_tol=1e-9)


def _table(columns: str, head: list[str], rows: list[str], env: str = "tabular") -> str:
    """A whole table environment, which report.tex defines as one macro."""
    width = "{\\textwidth}" if env == "tabularx" else ""
    lines = [f"\\begin{{{env}}}{width}{{{columns}}}", "\\toprule", *head, "\\midrule", *rows, "\\bottomrule",
             f"\\end{{{env}}}"]
    return "\n".join(lines) + "\n"


def _family(name: str, values: dict[str, object]) -> list[str]:
    """A macro \\tFour<name>{key} that gives the value of `key`, and stops the build on a key it does not have
    (a bare \\csname would print nothing)."""
    head = (f"\\newcommand{{\\tFour{name}}}[1]{{\\ifcsname tFour{name}@#1\\endcsname"
            f"\\csname tFour{name}@#1\\endcsname\\else\\errmessage{{tFour{name}: no value for #1}}\\fi}}")
    return [head, *(f"\\expandafter\\def\\csname tFour{name}@{key}\\endcsname{{{value}}}"
                    for key, value in values.items())]


ORDINALS = ("first", "second", "third", "fourth", "fifth", "sixth")


def lecture_impact(vector: str) -> float:
    """The impact of a step on the scale of the slides (slides 67-68): 1.5 for a High C, I or A in CVSS v3, the
    v2 weights for a v2 vector (slide 80, maximum 1.98). Slide 67 gives no weight for Low."""
    version, m = parse_vector(vector)
    if version == "2.0":
        return impact(vector)
    if any(m[k] == "L" for k in ("C", "I", "A")):
        raise ValueError(f"slide 67 gives no impact weight for Low: {vector}")
    return sum(LECTURE_V3_HIGH for k in ("C", "I", "A") if m[k] == "H")


def report_fragments(outdir: Path, model: dict, analysis: dict, sensitive: dict, seconds: dict,
                     covered: dict) -> None:
    """Numbers and tables of section 6, so that every number of the report comes from output/task4/."""
    graph = analysis["graph"]
    results = sorted(analysis["results"], key=lambda r: (r["goal"], r["scenario"]))
    goals = {g["id"]: g for g in model["goals"]}
    flat = sensitive["flat_zones"]
    trusts = sensitive["without_unconnected_trusts"]["results"]
    losses = [100 * (1 - t["paths"] / len(r["ranking"])) for r, t in zip(results, trusts, strict=True)]
    total = sum(len(r["ranking"]) for r in results)
    once = sensitive["paths_visiting_each_host_once"]
    returning = sum(r["returning"] for r in once)
    disclosure = disclosure_steps(graph)
    factors = {round(lecture_impact(p[-1].step.vector) / p[-1].step.impact, 9)
               for r in results for p, _ in r["ranking"]}
    if len(factors) != 1:
        raise ValueError("the paths do not all end with steps of the same impact: the impact scale would change "
                         "the ranking, and section 6 says otherwise")
    factor = factors.pop()
    top_risk = max(r["ranking"][0][1]["risk"] for r in results if r["ranking"])
    slowest = min(graph.edges, key=lambda e: (e.step.lam, e.step.id)).step
    criticality = {h["criticality"] for h in model["hosts"] if h["id"] in {g["host"] for g in model["goals"]}}
    numbers = {
        "Nodes": len(graph.nodes), "Edges": len(graph.edges),
        "Paths": _number(total),
        "Longest": max(len(p) for r in results for p, _ in r["ranking"]),
        "Hosts": len(model["hosts"]), "VulnInstances": sum(len(h["vulnerabilities"]) for h in model["hosts"]),
        "FlatPairs": flat["extra_pairs"], "FlatTriples": flat["extra_triples"], "FlatNodes": flat["nodes"],
        "FlatEdges": flat["edges"], "FlatLimit": flat["pruned"][-1]["limit"],
        "FlatPaths": _number(flat["pruned"][-1]["paths"]),
        "FlatGrowth": f'{flat["pruned"][-1]["paths"] / flat["pruned"][-2]["paths"]:.1f}',
        "Impacts": ", ".join(sorted({f"{risk['impact']:.2f}" for r in results for _, risk in r["ranking"]})),
        "MaxLikelihood": f'{max(risk["likelihood"] for r in results for _, risk in r["ranking"]):.2f}',
        "CutTies": _and([f"{r['goal']}/{r['scenario']}" for r in results if _tie_at_cut(r["ranking"])]),
        "TrustLossMin": f"{min(losses):.0f}", "TrustLossMax": f"{max(losses):.0f}",
        "ExerciseLikelihood": f"{likelihood(EXERCISE_MTAO):.2f}",
        "ExampleLikelihood": f"{likelihood(EXAMPLE_MTAO):.2f}",
        "LectureImpact": _and(sorted({f"{lecture_impact(p[-1].step.vector):.2f}"
                                      for r in results for p, _ in r["ranking"]})),
        "ImpactFactor": f"{factor:.2f}", "MaxRisk": f"{top_risk:.2f}", "LectureMaxRisk": f"{top_risk * factor:.2f}",
        "GoalCriticality": _and([str(c) for c in sorted(criticality)]),
        "SlowestTime": f"{1 / slowest.lam:.2f}",
        "NoEdge": _and([f"{s['id']} on {s['host']}" for s in covered["steps_without_edge"]]),
        "UnreachedHosts": _and(covered["hosts_not_reached"]),
        "Returning": _number(returning), "ReturningShare": f"{100 * returning / total:.1f}",
        "HostOnce": _number(sum(r["paths"] for r in once)), "HostOnceLongest": max(r["longest"] for r in once),
        "Disclosure": _and(disclosure),
        "TrustOffPath": _and([t["id"] for t in sorted(model["trust_relations"], key=lambda t: t["id"])
                              if t["id"] in off_path(analysis)]),
    }
    lines = ["% Generated by script/ag.py: do not edit."]
    lines += [f"\\newcommand{{\\tFour{k}}}{{{v}}}" for k, v in numbers.items()]

    def per_goal(get) -> dict[str, str]:
        return {gid: get([r for r in results if r["goal"] == gid]) for gid in sorted(goals)}

    lines += _family("GoalPaths", per_goal(lambda rs: _number(sum(len(r["ranking"]) for r in rs))))
    lines += _family("GoalLast", per_goal(
        lambda rs: _and(sorted({p[-1].step.id for r in rs for p, _ in r["ranking"]}))))
    lines += _family("GoalCommon", per_goal(lambda rs: _and(sorted(set.intersection(
        *({e.step.id for e in p} for r in rs for p, _ in r["ranking"]))))))
    lines += _family("Risk", {r["goal"] + r["scenario"]: f"{r['ranking'][0][1]['risk']:.2f}" for r in results})
    lines += _family("Shortest", {r["goal"] + r["scenario"]: min(len(p) for p, _ in r["ranking"]) for r in results})
    user = sensitive["goals_at_user_level"]
    lines += _family("UserRisk", {u["goal"] + u["scenario"]: f"{u['risk']:.2f}" for u in user})
    lines += _family("UserLast", {gid: _and(sorted({s for u in user if u["goal"] == gid for s in u["last_steps"]}))
                                  for gid in sorted({u["goal"] for u in user})})

    def rank_text(gid: str) -> str:
        ranks = {u["scenario"]: ORDINALS[u["rank"] - 1] for u in user if u["goal"] == gid}
        if len(set(ranks.values())) == 1:
            return next(iter(ranks.values()))
        return _and([f"{rank} for {sid}" for sid, rank in sorted(ranks.items())])

    lines += _family("UserRank", {gid: rank_text(gid) for gid in sorted({u["goal"] for u in user})})
    left = {step: sum(row["paths"] for row in sensitive[f"without_{step}"]) for step in disclosure}
    lines += _family("DisclosureShare", {step: f"{100 * (1 - n / total):.1f}" for step, n in left.items()})
    lines += _family("DisclosureLeft", {step: _number(n) for step, n in left.items()})
    report_tex = "\n".join(lines) + "\n"
    tables = {}

    rows = []
    for r in results:
        ranking = r["ranking"]
        lengths = [len(p) for p, _ in ranking]
        best = ranking[0][1]
        rows.append(f"{r['goal']} & {r['scenario']} & {_number(len(ranking))} & {min(lengths)}--{max(lengths)} & "
                    f"{best['mtao']:.2f} & {best['likelihood']:.2f} & {best['impact']:.2f} & {best['risk']:.2f} & "
                    f"\\csname tFourMs{r['goal']}{r['scenario']}\\endcsname \\\\")
    tables["Results"] = _table("@{}llrcrrrrr@{}",
           ["Goal & Scenario & Paths & Steps & MTAO & Likelihood & Impact & Risk & Time (ms) \\\\"], rows)

    rows = []
    for r in results:
        for rank, (p, risk) in enumerate(r["ranking"][:3], start=1):
            rows.append(f"{r['goal']} & {r['scenario']}.{rank} & {_tex_path(path_text(p))} & {risk['mtao']:.2f} & "
                        f"{risk['likelihood']:.2f} & {risk['impact']:.2f} & {risk['risk']:.2f} \\\\")
        rows.append(r"\addlinespace")
    tables["Top"] = _table("@{}ll>{\\raggedright\\arraybackslash}Xrrrr@{}",
           ["Goal & Rank & Path & MTAO & Lik. & Imp. & Risk \\\\"], rows[:-1], env="tabularx")

    cuts = [sensitive[f"without_{step}"] for step in disclosure]
    rows = []
    for i, (full, best) in enumerate(zip(results, flat["best"], strict=True)):
        top = full["ranking"][0][1]["risk"]
        reduced = [cut[i] for cut in cuts]
        if any((row["goal"], row["scenario"]) != (full["goal"], full["scenario"]) for row in [best, *reduced]):
            raise ValueError("the sensitivity results are not in the order of the goals and scenarios")
        rows.append(f"{full['goal']} & {full['scenario']} & {top:.2f} & {best['risk']:.2f} & "
                    + " & ".join(f"{_number(row['paths'])} & {row['risk']:.2f}" for row in reduced) + " \\\\")
    tables["Sensitivity"] = _table("@{}llrr" + "rr" * len(disclosure) + "@{}",
           ["& & & & " + " & ".join(f"\\multicolumn{{2}}{{c}}{{Without {step}}}" for step in disclosure) + " \\\\",
            "".join(f"\\cmidrule(l){{{5 + 2 * i}-{6 + 2 * i}}}" for i in range(len(disclosure))),
            "Goal & Scenario & Risk & Flat zones & " + " & ".join("Paths & Risk" for _ in disclosure) + " \\\\"],
           rows)

    scenarios = sorted({r["scenario"] for r in results})
    by_pair = {(r["goal"], r["scenario"]): r["ranking"] for r in results}
    rows = []
    for gid in sorted(goals):
        last = sorted({p[-1].step.id for s in scenarios for p, _ in by_pair[(gid, s)]})
        cells = [f"{_number(len(by_pair[(gid, s)]))} & {by_pair[(gid, s)][0][1]['risk']:.2f}" for s in scenarios]
        rows.append(f"{gid} & {goals[gid]['privilege']} on {goals[gid]['host']} & {', '.join(last)} & "
                    + " & ".join(cells) + " \\\\")
        mine = {u["scenario"]: u for u in user if u["goal"] == gid}
        if any((mine[s]["paths"], mine[s]["risk"]) != (len(by_pair[(gid, s)]), _r(by_pair[(gid, s)][0][1]["risk"]))
               for s in mine):
            last = sorted({step for u in mine.values() for step in u["last_steps"]})
            cells = [f"{_number(mine[s]['paths'])} & {mine[s]['risk']:.2f}" for s in scenarios]
            rows.append(f"{gid} at user level & user on {goals[gid]['host']} & {', '.join(last)} & "
                        + " & ".join(cells) + " \\\\")
    tables["Goals"] = _table("@{}lll" + "rr" * len(scenarios) + "@{}",
           ["& & & " + " & ".join(f"\\multicolumn{{2}}{{c}}{{{s}}}" for s in scenarios) + " \\\\",
            "".join(f"\\cmidrule(l){{{4 + 2 * i}-{5 + 2 * i}}}" for i in range(len(scenarios))),
            "Goal & Target & Last step & " + " & ".join("Paths & Risk" for _ in scenarios) + " \\\\"],
           rows)

    pruned = " & ".join(f"{row['limit']}" for row in flat["pruned"])
    counts = " & ".join(_number(row["paths"]) for row in flat["pruned"])
    tables["Flat"] = _table(f"@{{}}l*{{{len(flat['pruned'])}}}{{r}}@{{}}", [f"Steps at most & {pruned} \\\\"],
           [f"Paths & {counts} \\\\"])

    pairs = [r["seconds_paths"] + r["seconds_risk"] for r in results]
    flat_last = seconds["flat_zones_pruned"][-1]["seconds"]
    timing = ["% Generated by script/ag.py, from timing.json: changes from run to run.",
              f"\\newcommand{{\\tFourSecondsAll}}{{{sum(pairs) + analysis['seconds_graph']:.2f}}}",
              f"\\newcommand{{\\tFourSecondsFlat}}{{{flat_last:.1f}}}"]
    timing += [f"\\expandafter\\def\\csname tFourMs{r['goal']}{r['scenario']}\\endcsname{{{1000 * s:.1f}}}"
               for r, s in zip(results, pairs, strict=True)]
    (outdir / "report_timing.tex").write_text("\n".join(timing) + "\n", encoding="utf-8", newline="\n")
    report_tex += "".join(f"\\newcommand{{\\tFourTable{name}}}{{%\n{table}}}\n" for name, table in tables.items())
    (outdir / "report.tex").write_text(report_tex, encoding="utf-8", newline="\n")


def render_png(dot_path: Path, png_path: Path, dpi: int = 150) -> None:
    exe = shutil.which("dot")
    if exe is None:
        raise RuntimeError("Graphviz 'dot' is not on PATH: install Graphviz, or run with --no-render")
    subprocess.run([exe, "-Tpng", f"-Gdpi={dpi}", str(dot_path), "-o", str(png_path)], check=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AG, Task 4: attack graph and path risk")
    parser.add_argument("--no-render", action="store_true", help="write the DOT files but not the PNG files")
    parser.add_argument("--outdir", default=str(OUTDIR), help=argparse.SUPPRESS)  # used by the tests
    args = parser.parse_args(argv)
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    model = json.loads(MODEL.read_text(encoding="utf-8"))
    cvss = read_cvss()
    analysis = analyse(model, cvss)
    graph = analysis["graph"]
    covered = coverage(model, cvss, graph)
    write_paths(outdir / "paths.csv", analysis["results"])
    write_json(outdir / "attack_graph.json", graph_document(analysis, covered))
    sensitive, seconds = sensitivity(model, cvss, graph, analysis["results"])
    write_json(outdir / "sensitivity.json", sensitive)
    write_json(outdir / "timing.json", timing_document(analysis) | seconds)
    report_fragments(outdir, model, analysis, sensitive, seconds, covered)
    (outdir / "attack_graph.dot").write_text(graph_dot(graph, model), encoding="utf-8", newline="\n")
    for goal in sorted(model["goals"], key=lambda g: g["id"]):
        top = [(r["scenario"], rank, p) for r in sorted(analysis["results"], key=lambda r: r["scenario"])
               if r["goal"] == goal["id"] for rank, (p, _) in enumerate(r["ranking"][:3], start=1)]
        for name, text, dpi in ((f"top_paths_{goal['id']}", top_paths_dot(model, top), 150),
                                (f"attack_graph_{goal['id']}", graph_dot(graph, model, top), 72)):
            dot_path = outdir / f"{name}.dot"
            dot_path.write_text(text, encoding="utf-8", newline="\n")
            if not args.no_render:
                render_png(dot_path, dot_path.with_suffix(".png"), dpi)
    print(f"graph    {len(graph.nodes)} nodes, {len(graph.edges)} edges, {len(graph.steps)} step instances")
    for r in sorted(analysis["results"], key=lambda r: (r["goal"], r["scenario"])):
        top = r["ranking"][0][1]["risk"] if r["ranking"] else float("nan")
        print(f"{r['goal']} {r['scenario']}  {len(r['ranking']):>7} paths  max risk {top:.4f}  "
              f"{r['seconds_paths']:.3f} s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
