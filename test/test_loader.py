"""Task 1: the LOADER rejects malformed input, and the model, the reachability matrix, the diagrams and the
files in output/task1/ agree with network.json."""

import copy
import dataclasses
import filecmp
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "script"))

import loader
from loader import (
    INTERNET,
    INTERNET_ZONE,
    MODIFIED,
    ORIGINAL,
    NetworkValidationError,
    Reachability,
    boundary_id,
    build_network,
    dfd_type,
    load_network,
    validate,
)


def raw(path: Path = ORIGINAL) -> dict:
    return copy.deepcopy(json.loads(path.read_text(encoding="utf-8")))


def errors_of(data) -> str:
    return "\n".join(validate(data)[0])


@pytest.fixture(scope="module")
def nets():
    return {"original": load_network(ORIGINAL)[0], "modified": load_network(MODIFIED)[0]}


@pytest.fixture(scope="module", params=["original", "modified"])
def net(request, nets):
    return nets[request.param]


# ---------------------------------------------------------------------------
# LOADER: valid files
# ---------------------------------------------------------------------------
def test_both_files_are_valid():
    assert validate(raw(ORIGINAL))[0] == []
    assert validate(raw(MODIFIED))[0] == []


def test_warnings_on_the_original_are_the_missing_ssh_services():
    warnings = load_network(ORIGINAL)[1]
    assert len(warnings) == 9
    assert sum("R18" in w and "port 22" in w for w in warnings) == 1
    assert sum("R25" in w and "port 22" in w for w in warnings) == 1
    assert sorted(re.findall(r"data flow (F\d+)", "\n".join(warnings))) == ["F5", "F6", "F7"]
    assert sorted(re.findall(r"trust relation (T\d+)", "\n".join(warnings))) == ["T3", "T4", "T7", "T8"]
    assert sum("T3" in w and "declares no service" in w for w in warnings) == 1


def test_modified_file_warns_only_on_trust_relations_without_a_connection():
    # A-09 fixes the SSH warnings and T3; T4 and T7 are inside server-lan (A-02), T8 has no rule
    warnings = load_network(MODIFIED)[1]
    assert sorted(re.findall(r"trust relation (T\d+)", "\n".join(warnings))) == ["T4", "T7", "T8"]
    assert len(warnings) == 3 and all("no permitted connection" in w for w in warnings)


def test_trust_warning_disappears_when_a_rule_allows_the_connection():
    d = raw(MODIFIED)
    d["network"]["firewall_rules"].append({"src_zone": "server-lan", "src_host": "H16", "dst_zone": "server-lan",
                                           "dst_host": "H17", "ports": [8080]})
    assert not any("T4" in w for w in validate(d)[1])


# ---------------------------------------------------------------------------
# LOADER: malformed input is rejected with a clear message
# ---------------------------------------------------------------------------
def test_missing_file():
    with pytest.raises(NetworkValidationError, match="file not found"):
        load_network("/nonexistent/network.json")


def test_invalid_json(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text('{"network": ', encoding="utf-8")
    with pytest.raises(NetworkValidationError, match=r"not valid JSON \(line 1"):
        load_network(p)


def test_not_utf8(tmp_path):
    p = tmp_path / "bad.json"
    p.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(NetworkValidationError, match="UTF-8"):
        load_network(p)


def test_top_level_must_be_an_object():
    assert "must be a JSON object" in errors_of([1, 2, 3])


def _load_text(tmp_path, text: str):
    p = tmp_path / "net.json"
    p.write_text(text, encoding="utf-8")
    return load_network(p)


def _text_with(old: str, new: str) -> str:
    text = ORIGINAL.read_text(encoding="utf-8")
    assert text.count(old) == 1
    return text.replace(old, new)


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity", "1e999"])
def test_numbers_must_be_finite_json(tmp_path, constant):
    # Python's json module would accept all four as floats; JSON has no such numbers
    with pytest.raises(NetworkValidationError) as exc:
        _load_text(tmp_path, _text_with('"factor": 2.0', f'"factor": {constant}'))
    message = f"mitigations[13].factor: {constant} is not valid JSON (a JSON number must be finite)"
    assert exc.value.errors == [message]


def test_non_finite_number_is_rejected_by_the_validator_too():
    d = raw()
    d["mitigations"][13]["factor"] = float("nan")
    assert "mitigations[13].factor: must be a finite number, got nan" in errors_of(d)


def test_repeated_keys_are_rejected(tmp_path):
    # Python keeps the last value silently: here the web shop would move to the database zone
    role = '"role": "Public e-commerce front end",'
    text = _text_with(role, role + ' "zone": "db-zone",')
    with pytest.raises(NetworkValidationError) as exc:
        _load_text(tmp_path, text)
    message = "network.hosts[0]: the key 'zone' appears more than once (JSON leaves its value undefined)"
    assert exc.value.errors == [message]


def test_every_problem_of_strict_json_is_listed(tmp_path):
    text = _text_with('"factor": 2.0', '"factor": NaN, "factor": 1')
    with pytest.raises(NetworkValidationError) as exc:
        _load_text(tmp_path, text.replace('"cost": 200,', '"cost": Infinity,'))
    assert len(exc.value.errors) == 2
    assert "mitigations[15].cost: Infinity" in exc.value.errors[1]


@pytest.mark.parametrize("depth", [150, 1_000_000])
def test_too_deep_a_file_gets_a_message_not_a_crash(tmp_path, depth):
    # 150 levels parse, but are beyond the format; a million exhaust the parser itself
    with pytest.raises(NetworkValidationError, match="nested"):
        _load_text(tmp_path, '{"metadata": ' + "[" * depth + "]" * depth + "}")


def test_any_other_parse_failure_gets_a_message(tmp_path):
    # an integer of 5000 digits is valid JSON that Python refuses to convert
    with pytest.raises(NetworkValidationError, match="cannot parse the file as JSON: Exceeds the limit"):
        _load_text(tmp_path, '{"total_mitigation_cost": ' + "9" * 5000 + "}")


def test_the_same_cve_twice_on_a_host_is_rejected():
    d = raw()
    d["network"]["hosts"][0]["vulnerabilities"].append(dict(d["network"]["hosts"][0]["vulnerabilities"][0]))
    assert ("network.hosts[0] (H01).vulnerabilities[1].cve: 'CVE-2021-41773' is listed more than once on this host"
            in errors_of(d))


@pytest.mark.parametrize(("index", "key", "items"), [
    (0, "targets", [["H01", "CVE-2021-41773"], ["H01", "CVE-2021-41773"]]),
    (15, "targets", ["MC1", "MC1"]),
    (9, "flows", [["H01", "H20", 3306], ["H01", "H20", 3306]]),
    (11, "trusts", ["T6", "T9", "T6"]),
])
def test_a_mitigation_target_listed_twice_is_rejected(index, key, items):
    d = raw()
    d["mitigations"][index][key] = items
    last = len(items) - 1
    assert f"mitigations[{index}].{key}[{last}]: repeats {items[last]!r}, already listed at [0]" in errors_of(d)


def test_unknown_keys_are_warnings():
    d = raw()
    d["network"]["hosts"][0]["zones"] = "dmz"                       # misspelt, besides the right key
    d["mitigations"][13]["scop"] = "all-hosts"
    d["mitigations"][0]["factor"] = 2.0                            # a key of another type of mitigation
    d["comment"] = "x"
    errors, warnings = validate(d)
    assert errors == []
    assert set(warnings) >= {
        "network.hosts[0] (H01): unknown key 'zones' (not used)",
        "mitigations[13]: unknown key 'scop' (not used by a mitigation of type 'scale_time')",
        "mitigations[0]: unknown key 'factor' (not used by a mitigation of type 'patch')",
        "$: unknown key 'comment' (not used)",
    }


def test_the_given_files_have_no_unknown_key():
    for path in (ORIGINAL, MODIFIED):
        assert not [w for w in validate(raw(path))[1] if "unknown key" in w]


def _set(path: str, value):
    """A mutation of the original file: `path` is a dotted path with list indexes, e.g. network.hosts.0.zone."""
    def apply(d):
        *parents, last = path.split(".")
        for key in parents:
            d = d[int(key)] if key.isdigit() else d[key]
        if value is _DELETE:
            del d[int(last) if last.isdigit() else last]
        else:
            d[int(last) if last.isdigit() else last] = value
    return apply


_DELETE = object()

MALFORMED = [
    ("metadata.name", 5, "must be a non-empty string, got int"),
    ("metadata.name", _DELETE, "missing required field 'name'"),
    ("metadata.hosts", "27", "must be an integer"),
    ("metadata.changes", ["SSH"], "must be an assumption id"),
    ("network", _DELETE, "missing required field 'network'"),
    ("network.zones", _DELETE, "missing required field 'zones'"),
    ("network.zones.0.id", "dmz", "duplicate zone id 'dmz'"),
    ("network.zones.0", {"id": "outside", "trusted": False}, "the zone 'internet'"),
    ("network.hosts.1.id", "H01", "duplicate host id 'H01'"),
    ("network.hosts.1.name", "web-shop", "duplicate host name 'web-shop'"),
    ("network.hosts.0.id", "web1", "must look like H01"),
    ("network.hosts.0.zone", "moon-base", "unknown zone 'moon-base'"),
    ("network.hosts.0.zone", "internet", "are not modelled"),
    ("network.hosts.0.criticality", 9, "must be between 1 and 5"),
    ("network.hosts.0.criticality", True, "must be an integer"),
    ("network.hosts.0.os", "", "got empty string"),
    ("network.hosts.0.services.0.port", 70000, "port must be an integer"),
    ("network.hosts.0.services.0.port", "80", "port must be an integer"),
    ("network.hosts.0.services.1.name", "http", "duplicate service name"),
    ("network.hosts.0.services.0.assumption", "M1", "must be an assumption id"),
    ("network.hosts.0.vulnerabilities.0.service", "gopher", "not a service of this host"),
    ("network.hosts.0.vulnerabilities.0.cve", "CVE-21-1", "not a valid CVE identifier"),
    ("network.hosts.19.vulnerabilities.1.cve", "CVE-2012-2122", "'CVE-2012-2122' is listed more than once"),
    ("network.hosts.0.accounts.0.privilege", "admin", "must be one of ['none', 'user', 'root']"),
    ("network.hosts.11.misconfigurations.0.service", "telnet", "is not a service of this host"),
    ("network.hosts.25.misconfigurations.0.id", "MC1", "duplicate misconfiguration id 'MC1'"),
    ("network.firewall_rules.0.dst_host", "H99", "unknown host 'H99'"),
    ("network.firewall_rules.0.dst_host", "H20", "belongs to zone 'db-zone'"),
    ("network.firewall_rules.0.src_zone", "nowhere", "unknown zone 'nowhere'"),
    ("network.firewall_rules.0.src_host", "H01", "hosts of zone 'internet' are not modelled"),
    ("network.firewall_rules.0.action", "deny", "must be one of ['allow']"),
    ("network.firewall_rules.0.ports", [], "at least one port"),
    ("network.firewall_rules.0.ports", [80, 80], "duplicate ports"),
    ("network.firewall_rules.0.ports", [0], "port must be an integer in 1..65535"),
    ("network.trust_relations.0.to_host", "H77", "unknown host 'H77'"),
    ("network.trust_relations.0.to_host", "H26", "from a host to itself"),
    ("network.trust_relations.1.id", "T1", "duplicate trust relation id 'T1'"),
    ("network.trust_relations.5.requires", "admin", "must be one of ['user on source', 'root on source']"),
    ("network.data_flows.0.dst", "H99", "unknown host 'H99'"),
    ("network.data_flows.0.src", "somebody", "neither a host id"),
    ("network.data_flows.0.dst", "ext-customer", "same element"),
    ("network.data_flows.1.id", "F1", "duplicate flow id 'F1'"),
    ("attacker_scenarios.0.entry_zone", "mars", "unknown zone 'mars'"),
    ("attacker_scenarios.1.entry_host", "H99", "unknown host 'H99'"),
    ("goals.0.host", "H99", "unknown host 'H99'"),
    ("goals.0.property", "secrecy", "must be one of ['confidentiality', 'integrity', 'availability']"),
    ("goals.1.id", "G1", "duplicate goal id 'G1'"),
    ("mitigations.1.id", "M01", "duplicate mitigation id 'M01'"),
    ("mitigations.0.cost", -1, "must not be negative"),
    ("mitigations.0.type", "pray", "must be one of"),
    ("mitigations.0.targets", [["H01", "CVE-1999-0001"]], "has no vulnerability"),
    ("mitigations.15.targets", ["MC9"], "unknown misconfiguration 'MC9'"),
    ("mitigations.9.flows", [["H01", "nowhere", 3306]], "neither a host nor a zone"),
    ("mitigations.11.trusts", ["T99"], "unknown trust relation 'T99'"),
    ("mitigations.13.factor", 0, "must be positive"),
    ("mitigations.13.scope", 1, "must be a non-empty string"),
]


@pytest.mark.parametrize(("path", "value", "message"), MALFORMED, ids=[f"{p}={v!r}" for p, v, _ in MALFORMED])
def test_malformed_input_is_rejected(path, value, message):
    d = raw()
    _set(path, value)(d)
    assert message in errors_of(d)


def test_declared_totals_are_checked():
    d = raw()
    d["metadata"]["hosts"] = 26
    d["total_mitigation_cost"] = 1
    warnings = "\n".join(validate(d)[1])
    assert "says 26 but the file lists 27 hosts" in warnings
    assert "mitigation costs add up to 246700" in warnings


def test_all_problems_are_reported_at_once():
    d = raw()
    d["network"]["hosts"][0]["criticality"] = 0
    d["network"]["firewall_rules"][0]["ports"] = [99999]
    d["network"]["data_flows"][0]["dst"] = "H99"
    assert len(validate(d)[0]) == 3


def test_messages_say_where():
    d = raw()
    d["network"]["hosts"][4]["criticality"] = 9
    assert "network.hosts[4] (H05).criticality: must be between 1 and 5, got 9" in errors_of(d)


def test_exception_text_lists_the_problems(tmp_path):
    d = raw()
    d["network"]["hosts"][0]["criticality"] = 9
    p = tmp_path / "x.json"
    p.write_text(json.dumps(d), encoding="utf-8")
    with pytest.raises(NetworkValidationError, match=r"1 problem\(s\) found"):
        load_network(p)


def _paths(node, prefix=()):
    yield prefix
    if isinstance(node, dict):
        for k, child in node.items():
            yield from _paths(child, (*prefix, k))
    elif isinstance(node, list):
        for i, child in enumerate(node):
            yield from _paths(child, (*prefix, i))


def test_validation_never_crashes():
    """Every value of the file replaced by a value of every other JSON kind: always a verdict, never an
    exception.  A valid file must stay valid only if the value did not change."""
    original = raw()
    for path in _paths(original):
        if not path:
            continue
        for value in (None, [], {}, "", 1.5, ["x"], {"x": 1}):
            d = copy.deepcopy(original)
            node = d
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = value
            validate(d)                       # raises if the validator crashes


# ---------------------------------------------------------------------------
# Reachability, on small synthetic networks
# ---------------------------------------------------------------------------
def mini(rules):
    def host(hid, name, zone, services):
        return {"id": hid, "name": name, "zone": zone, "os": "x", "role": "r", "criticality": 1,
                "services": services, "vulnerabilities": [], "accounts": [], "data_assets": []}
    web = {"name": "web", "product": "p", "version": "1", "port": 80}
    local = {"name": "kernel", "product": "linux", "version": "5", "port": 0}
    d = {"metadata": {"name": "mini", "hosts": 3},
         "network": {"zones": [{"id": "internet", "trusted": False}, {"id": "A", "trusted": True},
                               {"id": "B", "trusted": True}],
                     "hosts": [host("H01", "a1", "A", [dict(web)]), host("H02", "a2", "A", [dict(web), dict(local)]),
                               host("H03", "b1", "B", [dict(web)])],
                     "firewall_rules": [{"src_zone": a, "src_host": b, "dst_zone": c, "dst_host": e, "ports": p,
                                         "action": "allow"} for a, b, c, e, p in rules],
                     "trust_relations": [], "data_flows": []},
         "attacker_scenarios": [], "goals": [], "mitigations": [], "total_mitigation_cost": 0}
    assert validate(d)[0] == []
    return build_network(d)


def test_default_deny():
    assert Reachability(mini([])).edges == []


def test_nothing_is_implicit_inside_a_zone():
    r = Reachability(mini([("B", "*", "A", "*", [80])]))
    assert r.pairs(r.service_edges()) == {("H03", "H01"), ("H03", "H02")}


def test_wildcards_and_explicit_hosts():
    assert Reachability(mini([("A", "*", "B", "*", [80])])).pairs(
        Reachability(mini([("A", "*", "B", "*", [80])])).edges) == {("H01", "H03"), ("H02", "H03")}
    r = Reachability(mini([("A", "H01", "B", "H03", [80])]))
    assert r.pairs(r.edges) == {("H01", "H03")}


def test_no_reverse_direction_and_no_self_loop():
    r = Reachability(mini([("A", "H01", "B", "H03", [80]), ("A", "*", "A", "H01", [80])]))
    assert ("H03", "H01") not in r.pairs(r.edges)
    assert ("H01", "H01") not in r.pairs(r.edges)


def test_permitted_but_nothing_listening():
    r = Reachability(mini([("A", "H01", "B", "H03", [22])]))
    assert len(r.edges) == 1
    assert r.service_edges() == []


def test_local_component_is_never_reachable():
    r = Reachability(mini([("B", "H03", "A", "H02", [80])]))
    assert [e.services for e in r.service_edges()] == [("web",)]


def test_internet_is_one_node_and_egress_is_apart():
    r = Reachability(mini([("internet", "*", "A", "*", [80]), ("A", "*", "internet", "*", [443])]))
    assert {e.src for e in r.host_edges()} == {INTERNET}
    assert len(r.egress_edges()) == 2


def test_rules_are_traced():
    r = Reachability(mini([("A", "H01", "B", "H03", [80]), ("A", "*", "B", "*", [80, 22])]))
    e = next(e for e in r.edges if (e.src, e.dst, e.port) == ("H01", "H03", 80))
    assert e.rules == ("R1", "R2")


def test_blocked_triples_by_host_or_zone():
    rules = [("A", "*", "B", "*", [80, 22])]
    assert Reachability(mini(rules), blocked=[("H01", "H03", 80)]).pairs(
        Reachability(mini(rules), blocked=[("H01", "H03", 80)]).service_edges()) == {("H02", "H03")}
    assert Reachability(mini(rules), blocked=[("A", "B", 80), ("A", "B", 22)]).edges == []


def test_flat_lan_sensitivity():
    assert Reachability(mini([])).intra_zone_alternative() == {"extra_triples": 2, "extra_pairs": 2}
    alt = Reachability(mini([("A", "H01", "A", "H02", [80])])).intra_zone_alternative()
    assert alt == {"extra_triples": 1, "extra_pairs": 1}


# ---------------------------------------------------------------------------
# The model against the file (original and modified)
# ---------------------------------------------------------------------------
def test_counts_match_the_statement(net):
    assert (len(net.hosts), len(net.zones), len(net.firewall_rules), len(net.trust_relations),
            len(net.data_flows)) == (27, 7, 28, 9, 10)
    cves = [x.cve for h in net.hosts.values() for x in h.vulnerabilities]
    assert (len(cves), len(set(cves))) == (24, 22)
    assert sum(len(h.misconfigurations) for h in net.hosts.values()) == 2
    assert len(net.mitigations) == 18
    assert sum(m["cost"] for m in net.mitigations) == net.total_mitigation_cost == 246_700


def test_catalogue_has_every_element_once(net):
    ids = [e["id"] for e in loader.element_catalogue(net)]
    assert len(ids) == len(set(ids))
    assert set(ids) == set(net.hosts) | set(net.external_entities)
    assert sorted(net.external_entities) == ["ext-customer", "ext-employee", "ext-partner"]


def test_only_the_three_databases_are_data_stores(net):
    assert sorted(h.id for h in net.hosts.values() if dfd_type(h) == "data store") == ["H20", "H21", "H22"]


def test_every_declared_flow_is_backed_only_in_the_modified_file(nets):
    rows = {r["flow"]: r["backing_rules"] for r in loader.flow_table(nets["modified"])}
    assert all(rows.values())
    rows = {r["flow"]: r["backing_rules"] for r in loader.flow_table(nets["original"])}
    assert sorted(f for f, rules in rows.items() if not rules) == ["F5", "F6", "F7"]


def test_flow_boundaries_and_trust_change(net):
    rows = {r["flow"]: r for r in loader.flow_table(net)}
    assert all(r["crosses_boundary"] == "yes" for r in rows.values())
    assert [f for f, r in rows.items() if r["trust_change"] == "untrusted -> trusted"] == ["F2"]


def _brute_force(net):
    """Layer 1 re-derived without expand_rule: every (source, destination, port), every rule, literally."""
    nodes = [INTERNET, *sorted(net.hosts)]
    ports = sorted({p for r in net.firewall_rules for p in r.ports})

    def side_ok(zone, host, node):
        return zone == (INTERNET_ZONE if node == INTERNET else net.hosts[node].zone) and host in ("*", node)

    found = {}
    for s in nodes:
        for d in nodes:
            for p in ports:
                ids = {r.rule_id for r in net.firewall_rules if s != d and p in r.ports
                       and side_ok(r.src_zone, r.src_host, s) and side_ok(r.dst_zone, r.dst_host, d)}
                if ids:
                    found[(s, d, p)] = ids
    return found


def test_layer1_equals_brute_force(net):
    assert {(e.src, e.dst, e.port): set(e.rules) for e in Reachability(net).edges} == _brute_force(net)


def test_layer2_is_layer1_plus_a_listening_service(net):
    for e in Reachability(net).edges:
        listens = e.dst != INTERNET and any(s.port == e.port > 0 for s in net.hosts[e.dst].services)
        assert e.service_reachable == listens


def test_structural_properties(net):
    edges = Reachability(net).edges
    assert all(e.rules == ("R19",) for e in edges if e.src_zone == e.dst_zone and e.src != INTERNET)
    assert not [e for e in edges if e.src_zone == "db-zone"]
    assert {e.dst_zone for e in edges if e.src == INTERNET} == {"dmz"}


def test_regression_numbers(nets):
    key = ("permitted_triples", "permitted_pairs", "service_triples", "service_pairs", "from_internet_triples",
           "egress_triples")
    assert tuple(Reachability(nets["original"]).stats()[k] for k in key) == (461, 189, 139, 119, 8, 18)
    assert tuple(Reachability(nets["modified"]).stats()[k] for k in key) == (461, 189, 148, 122, 8, 18)


def test_a09_adds_ssh_from_the_backup_server_and_from_mgmt(nets):
    before = {(e.src, e.dst, e.port) for e in Reachability(nets["original"]).service_edges()}
    after = {(e.src, e.dst, e.port) for e in Reachability(nets["modified"]).service_edges()}
    assert after - before == {(s, d, 22) for s in ("H18", "H26", "H27") for d in ("H20", "H21", "H22")}
    assert before <= after


def test_level1_diagram_covers_the_model(net):
    dot = loader.build_level1_dot(net)
    for e in net.external_entities:
        assert f'"{e}" [shape=box' in dot
    for f in net.data_flows:
        assert f'"{f.src}" -> "{f.dst}" [color=' in dot and f'label="{f.id}: {f.protocol}' in dot
    for z in net.zones:
        assert boundary_id(z) in dot
    assert set(re.findall(r'^\s+"(H\d+)" \[shape', dot, flags=re.MULTILINE)) == set(net.hosts)
    assert len(re.findall(r'^\s+"[^"]+" -> "[^"]+" \[color=', dot, flags=re.MULTILINE)) == len(net.data_flows)


def test_level1_keeps_the_replies_of_level0(net):
    # a child DFD keeps the flows of its parent (slide 40): Level 1 draws the replies that Level 0 draws
    level0 = (ROOT / "output" / "task1" / "dfd_level0.dot").read_text(encoding="utf-8")
    level1 = loader.build_level1_dot(net)
    drawn = sorted(f.id for f in net.data_flows if f'"{f.src}" -> "{f.dst}" [dir=back, style=dashed' in level1)
    assert sorted(re.findall(r'label="reply to (F\d+)"', level0)) == drawn == sorted(loader.REPLIES)
    assert level1.count("style=dashed, color=") == len(loader.REPLIES)


def test_flows_are_drawn_where_their_data_move(net):
    # the backups (db-backup) are kept by H18 (db-backups): they move from the databases to H18, which opens
    # the connections; every other flow is drawn as the file gives it
    turned = {f.id: loader.data_direction(net, f) for f in net.data_flows
              if loader.data_direction(net, f) != (f.src, f.dst)}
    assert turned == {"F5": ("H20", "H18"), "F6": ("H21", "H18"), "F7": ("H22", "H18")}
    dot = loader.build_level1_dot(net)
    assert sorted(re.findall(r'label="(F\d+): [^"]+", decorate=true, dir=back\]', dot)) == ["F5", "F6", "F7"]
    assert ('"H18" -> "H20" [color="black", fontcolor="black", penwidth=1.8, label="F5: SSH", decorate=true, '
            'dir=back];') in dot
    permitted = {(e.src, e.dst, e.port): e.rules for e in Reachability(net).edges}     # the file's direction
    assert permitted[("H18", "H20", 22)] == ("R18",)
    assert ("H20", "H18", 22) not in permitted


def test_the_direction_rule_reads_the_data_assets():
    n = mini([])
    hosts = dict(n.hosts)
    hosts["H01"] = dataclasses.replace(hosts["H01"], data_assets=("logs",))
    n.hosts = hosts
    for data, expected in (("logs", ("H02", "H01")), ("log", ("H02", "H01")), ("orders", ("H01", "H02"))):
        assert loader.data_direction(n, loader.DataFlow("F", "H01", "H02", "SSH", data)) == expected
    hosts["H02"] = dataclasses.replace(hosts["H02"], data_assets=("logs",))         # both keep them: as declared
    assert loader.data_direction(n, loader.DataFlow("F", "H01", "H02", "SSH", "logs")) == ("H01", "H02")


def test_three_services_are_out_of_reach(nets):
    # A-02: no rule reaches the printer's web interface (MC1) or the two web applications of dev-lan
    net = nets["modified"]
    svc = {(e.dst, e.port) for e in Reachability(net).service_edges()}
    unreached = {(h.id, s.port) for h in net.hosts.values() for s in h.services if s.is_network_service
                 and (h.id, s.port) not in svc}
    assert unreached == {("H12", 80), ("H23", 8080), ("H24", 80)}
    summary = json.loads((ROOT / "output" / "task1" / "summary.json").read_text(encoding="utf-8"))
    assert summary["UnreachedServices"] == len(unreached)


def test_connectivity_view_lists_every_rule(net):
    dot = loader.build_connectivity_dot(net)
    shown: list[int] = []
    for part in re.findall(r'-> "[^"]+" \[[^]]*label="([^"]+)"', dot):
        for item in part.split(", "):
            a, _, b = item.partition("-")
            shown += range(int(a[1:]), int((b or a)[1:]) + 1)
    assert sorted(shown) == list(range(1, len(net.firewall_rules) + 1))     # every rule, exactly once


def test_rule_ranges():
    assert loader._rule_ranges(["R1", "R2", "R3", "R5", "R7", "R8"]) == "R1-R3, R5, R7-R8"
    assert loader._rule_ranges(["R10"]) == "R10"


# ---------------------------------------------------------------------------
# data/network.json: the only differences are the documented assumptions
# ---------------------------------------------------------------------------
def test_modified_copy_differs_only_by_a09():
    o, m = raw(ORIGINAL), raw(MODIFIED)
    assert m["metadata"].pop("derived_from") == "assignment/network.json"
    assert m["metadata"].pop("changes") == ["A-09"]
    added = {}
    for ho, hm in zip(o["network"]["hosts"], m["network"]["hosts"], strict=True):
        new = [s for s in hm["services"] if s not in ho["services"]]
        if new:
            added[hm["id"]] = new
            hm["services"] = [s for s in hm["services"] if s not in new]
    ssh = {"name": "ssh", "product": "unknown", "version": "unknown", "port": 22, "assumption": "A-09"}
    assert added == {h: [ssh] for h in ("H20", "H21", "H22")}
    assert m == o


def test_every_assumption_used_is_documented():
    documented = set(re.findall(r"\*\*(A-\d{2})\.", (ROOT / "docs" / "assumptions.md").read_text(encoding="utf-8")))
    used = {s.assumption for h in load_network(MODIFIED)[0].hosts.values() for s in h.services if s.assumption}
    assert used <= documented
    assert {f"A-{i:02d}" for i in range(1, 10)} <= documented


# ---------------------------------------------------------------------------
# output/task1/: written by the script, and up to date
# ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def fresh(tmp_path_factory):
    out = tmp_path_factory.mktemp("task1")
    assert loader.main(["--outdir", str(out), "--no-render"]) == 0
    return out


def test_committed_outputs_are_up_to_date(fresh):
    generated = sorted(str(p.relative_to(fresh)) for p in fresh.rglob("*") if p.is_file())
    for name in generated:
        assert filecmp.cmp(fresh / name, ROOT / "output" / "task1" / name, shallow=False), \
            f"output/task1/{name} is stale: run `uv run script/loader.py`"


def test_interface_files(fresh, nets):
    model = json.loads((fresh / "model.json").read_text(encoding="utf-8"))
    text = (fresh / "model.json").read_text(encoding="utf-8")
    assert text == json.dumps(model, indent=2, sort_keys=True, ensure_ascii=False) + "\n"     # sorted keys
    assert {"zones", "hosts", "external_entities", "data_flows", "firewall_rules", "trust_relations",
            "reachability", "goals", "attacker_scenarios", "mitigations"} <= model.keys()
    host = next(h for h in model["hosts"] if h["id"] == "H20")
    assert [v["cve"] for v in host["vulnerabilities"]] == ["CVE-2012-2122", "CVE-2016-5195"]
    assert host["dfd_type"] == "data store" and host["accounts"] == [{"user": "mysql", "privilege": "user"}]
    rows = (fresh / "reachability.csv").read_text(encoding="utf-8").splitlines()
    assert rows[0].split(",")[1] == "H01" and rows[1].startswith(f"{INTERNET},80/443,")
    ones = sum(bool(c) for r in rows[1:] for c in r.split(",")[1:])
    assert ones == Reachability(nets["modified"]).stats()["service_pairs"]


@pytest.mark.parametrize("key", ["firewall_rules", "data_flows"])
def test_empty_lists_are_valid_and_written(tmp_path, key):
    # a file with no rule or no flow is not malformed: every output is still written
    d = raw(MODIFIED)
    d["network"][key] = []
    src = tmp_path / "net.json"
    src.write_text(json.dumps(d), encoding="utf-8")
    net, _ = load_network(src)
    base, base_warnings = load_network(ORIGINAL)
    out = tmp_path / "out"
    out.mkdir()
    loader.write_outputs(out, net, Reachability(net), base, base_warnings, "test")
    assert json.loads((out / "model.json").read_text(encoding="utf-8"))[key] == []
    assert (out / "report.tex").exists()


def test_every_png_has_its_source():
    out = ROOT / "output" / "task1"
    for png in out.glob("*.png"):
        assert png.with_suffix(".dot").exists(), png.name


def test_unpaired_surrogate_is_rejected_with_its_position(tmp_path, capsys):
    # valid JSON syntax, but no Unicode text: the report names it, escaped, and does not end in a traceback
    data = json.loads(MODIFIED.read_text(encoding="utf-8"))
    data["network"]["hosts"][0]["id"] = "H\ud800"
    data["network"]["hosts"][0]["data_assets"] = {"x\udfff": 1}
    bad = tmp_path / "surrogate.json"
    bad.write_text(json.dumps(data), encoding="utf-8")              # ensure_ascii: written as \u escapes
    assert loader.main(["--check", str(bad)]) == 1
    out = capsys.readouterr().out
    assert out.startswith("REJECTED") and "Traceback" not in out
    assert "network.hosts[0].id: the text has an unpaired surrogate" in out
    assert "network.hosts[0].data_assets: the key 'x\\udfff' has an unpaired surrogate" in out    # escaped


def test_malformed_file_stops_the_script(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    assert loader.main(["--check", str(bad)]) == 1
    assert "REJECTED" in capsys.readouterr().out
