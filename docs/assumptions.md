# Assumptions

Anything the model needs and the given files do not state, cited in the report by its ID. Each entry gives what
we assume, why it is needed, why this value and not another, the task and the source, if any.

**A-01. Default-deny.** Traffic that no firewall rule permits is forbidden. Needed because the file states no
default policy. All 28 rules are `allow` and none is `deny`: under default-allow they would mean nothing, so
default-deny is the only reading that gives them a purpose. Task 1 (reachability), used by Tasks 2, 3, 4, 5.
Source: `assignment/network.json`.

**A-02. Nothing is implicit inside a zone.** Hosts of the same zone reach each other only through an explicit
rule. Needed because the file does not say whether a zone is a flat network. The course's example network treats
the hosts of one zone as connected ("Attack
graphs", slide 30: "we want to model data exchange; all device are trusted", and H1 and H2, both in the DMZ, reach
each other in the matrix). Why we keep the rules as the only source of connections, inside a zone as between zones
(A-01): the file states its policy rule by rule, and it contains one explicit intra-zone rule (R19, server-lan to
H19 on port 5044), which would be redundant if traffic inside a zone were free. Effect: no permitted connection
reaches three network services, all of them weak: the printer's web interface H12:80 (MC1) and the two web
applications of dev-lan, H23:8080 (CVE-2022-22965) and H24:80 (CVE-2018-7600); in flat zones, the other hosts of
their zone would reach them (`output/task1/summary.json`, `UnreachedServices`). The trust relations T4 (H16 to
H17) and T7 (H13 to H14) join two hosts of server-lan that no rule connects, so their holders have no permitted
connection to the target; T8 (H13 to H26) has none either, because no rule leads from H13 to mgmt, whatever A-02
says. The LOADER warns about all three; Task 1 adds no rule, and A-14 settles how they are used. Sensitivity: in
flat zones, 105 more host pairs (133 connections) would be service-reachable, against 122 pairs of nodes now
(`output/task1/summary.json`, `FlatExtraPairs` and `FlatExtraTriples`); Task 4 built the attack graph in that
case, and the highest risk of every goal and scenario is unchanged (`output/task4/sensitivity.json`,
`flat_zones`). What does depend on A-02: in flat zones, Task 2 would list the threats of MC1 on H12 (from every
host of corp-lan, the phished insider's H10 included) and of the vulnerabilities of H23 and H24 (from the other
hosts of dev-lan), which it now leaves out as impossible, and Task 3 would no longer count H12, H23 and H24 among
the hosts that nothing reaches (H09 stays among them: it runs only a local service). The attack graph would reach
the printer H12 from both scenarios, with no change in the highest risks. Task 5's finding that the
vulnerabilities of H23 and H24 lie on no attack path holds either way, since only the other hosts of dev-lan would
reach them, and no scenario reaches those. We depart from the course's example knowingly, and say so wherever a
conclusion rests on it. Task 1, used by Tasks 2, 3, 4, 5. Source: `assignment/network.json`; "Attack graphs",
slide 30.

**A-03. The `trusted` flag is declared intent, not security.** The flag says which zones the organisation
regards as internal; it is kept as given and used only to label boundary crossings. Needed because the file
does not define it. Re-labelling a zone would need a threshold of weaknesses that the data do not give; the
weaknesses stay attached to the hosts, where Tasks 2-4 use them. Task 1, used by Task 2.

**A-04. A service on port 0 is a local component; a host always reaches itself.** Kernel, `sudo` and `polkit`
(six entries) are not network surface: no connection can be opened to them, they matter only for local privilege
escalation. Needed because port 0 is not a valid TCP port. Local access is always possible, as in the full
diagonal of the course's reachability matrix ("Attack graphs", slide 26); the matrix of Task 1 therefore lists only
connections between different nodes. Task 1, used by Task 4.

**A-05. Criticality is ordinal.** 1 to 5, higher is more critical; Task 1 does no arithmetic on it. Needed
because the file does not define the scale. Task 1; Task 2 orders its threats by it, as the consequence of an
ordinal screening (section 4 of the report); Task 4 does not use it in the impact (A-16).

**A-06. Rules are stateful; a flow's source opens the connection; the transport protocol is not modelled.** The reply
to a permitted connection is part of that connection: no rule needs to permit it, and the reachability does not list
it. The `src` of a declared flow is the end that opens the connection: the rules permit that direction (R18 lets H18
reach the db-zone, not the reverse) and the reachability keeps it. A DFD arrow shows instead where the data move
("Introduction to threat modelling", slide 27): when the data assets of the source name the data of the flow, in the
singular or the plural, and those of the destination do not, the arrow goes from the destination to the source. This
turns F5–F7 only: their data, `db-backup`, are kept by H18 (`db-backups`), so the DFDs draw them from the databases
to H18. The DFDs also show, as dashed grey arrows, the return flows that the use cases imply (the replies to F1–F4,
F8 and F9): the file does not declare them, and each travels on the connection of its declared flow, with its
protocol and across the same boundaries. The generated Level-1 DFD draws the replies of Level 0 again (`REPLIES` in
`script/loader.py`), since a child DFD keeps the flows of its parent (slide 40). A rule is identified by its ports
only: R4 opens port 53 (DNS), which may also use UDP. Needed because the file gives neither protocol nor direction
semantics for the rules and the flows. Task 1.

**A-07. External entities and the internet.** The external entities of the DFD are the non-host endpoints named
in the data flows (`ext-customer`, `ext-partner`, `ext-employee`); the internet is one pseudo-node that stands
for any outside host; the attacker is not an element of the DFD. Needed because the file models no internet
host. Task 1; attackers are the scenarios of Task 4.

**A-08. Data stores and trust relations in the DFD.** A host whose declared role says "database" (H20, H21,
H22) is a data store, every other host is a process; trust relations are kept in the model and are not drawn
as data flows. Needed because the file does not give DFD types, and every host both keeps data and runs code.
Why: the file calls these three hosts databases ("Customer database", "Finance database", "HR database"), and the
course lists databases among the data stores, "Things that store data", while a process is "Any running code"
("Introduction to threat modelling", slide 23). The backup, file and log servers also keep data, but the file
names them by the service they run (backup server, file server, central logging), and the backup server moves
the backups: drawn as a data store, it would make F5–F7 join two data stores directly, which the course does not
allow (slide 34). The database hosts run code too: the database server, the kernel and, after A-09, SSH. Such code
is a process ("Any running code", slide 23), in front of the passive data store, with which only a process exchanges
data (slide 34). We draw one element per host, because the rules, trust relations, goals and mitigations of the file
address hosts; Task 2 therefore also looks on the three database hosts for the threats of that process, spoofing and
elevation of privilege. A trust relation is a credential, a lateral-movement path, not a flow of data. Task 1, used
by Tasks 2 and 4. Source: `assignment/network.json`; "Introduction to threat modelling", slides 23 and 34.

**A-09. SSH service on the three database hosts (change to the network).** `data/network.json` adds an SSH
service on port 22 to H20, H21 and H22, with product and version "unknown" and no CVE. Needed because the file
is inconsistent: rules R18 and R25 allow port 22 towards the database zone, the flows F5, F6 and F7 back up the
databases over SSH, and the trust relation T2 uses an SSH key towards H20, but none of the three hosts declares
an SSH service, so the LOADER warns that the three flows reach nothing. Adding the service is the smallest
change that makes the declared flows possible; product and version are not invented. Effect: 9 more
service-reachable connections, 3 from the backup server H18 and 6 from the management hosts H26 and H27 (rule
R25), so the jump host H26 can now reach the three databases over SSH, which T2 uses. SSH is also the only port
that the rules open from H18 to H21, so the trust relation T3 (backup-agent credentials) becomes usable too.
Tasks 1, 2, 4, 5.
Source: `assignment/network.json`; the change is listed in `output/task1/network_changes.csv`.

**A-10. One CVSS vector per CVE.** Every task uses, for each CVE, the vector in `data/cvss.csv`: the CVSS v3.1 vector
by NVD (source `nvd@nist.gov`); if NVD gives none, the only v3.1 vector of another source; if there is no v3.1
vector, the v2 vector by NVD. Needed because an NVD record lists the vectors of several sources: on 3 December 2026
they differ for CVE-2018-15473, CVE-2020-1472, CVE-2021-26855 and CVE-2021-41773, and CVE-2012-2122 has no v3.1
vector although `network.json` declares version 3.1. NVD's vector, because NVD is the source of the group and rates
every CVE by the same method. For CVE-2020-1472, where NVD and Microsoft differ most, the CVE's own description
agrees with NVD: it says that "an unauthenticated attacker would be required to use MS-NRPC to connect to a domain
controller", which is NVD's `AV:N/PR:N`, not Microsoft's `AV:L/PR:L`. Result: 20 v3.1 vectors by NVD, one by GitHub
(CVE-2021-43798, its only v3.1 vector), one v2 vector by NVD (CVE-2012-2122). `script/nvd_snapshot.py` applies the
rule and stops on a record it does not cover. Tasks 2 to 5. Source: `data/nvd.json` (NVD CVE API 2.0, downloaded on 3
December 2026).

**A-11. Encryption and authentication of the declared flows.** HTTPS and SSH protect a flow in transit, for
confidentiality and integrity; HTTP and FTP do not; the flows F3 (H17 to H20, MySQL) and F4 (H17 to H21, PostgreSQL)
are taken as unencrypted. Needed because the file gives each flow a protocol name and says nothing of TLS or of how a
protocol is configured. For F3 and F4 the file declares no protection, and a control that the file does not state is
not assumed to exist: the worst case is kept, so Task 2 lists tampering and disclosure on them, and whether to
protect them is for Task 5. HTTPS and SSH are taken as they are named, because the file gives no flaw of their
configuration. Likewise, an authentication that the file does not state is not assumed: HTTP and HTTPS have no login
of their own, so a receiver that keeps no credential of the sender cannot tell who sends, and Task 2 lists the
spoofing of the customer (F1), of the web shop H01 (F2) and of the log server H19 (F10). Tasks 2, 5. Source:
`output/task1/model.json`.

**A-12. Central logging.** What happens on a host is recorded outside it only if a permitted connection
reaches a service of the log server H19 (Logstash, port 5044, data asset `audit-logs`); every other host keeps
its evidence only locally, where whoever controls the host can also erase it. Needed because the file
describes no logging, and STRIDE's repudiation depends on where the evidence of an action is kept. R19, from
every host of server-lan to H19 on port 5044, is the only rule towards the log server, so H13 to H18 log
centrally and the hosts of the DMZ, corp-lan, dev-lan, mgmt and the database zone do not (A-01). This is the
only reading that gives R19 a purpose, as A-01 does for the rules: no rule or flow of the file says that other
hosts send their logs anywhere. Tasks 2, 5. Source: `assignment/network.json` (R19, host H19).

**A-13. A local exploit that fully compromises a host gives root.** A vulnerability with local access (`AV:L`)
that needs a user account (`PR:L`) and has a High impact grants root, although the rule of "Attack graphs",
slide 38, returns USER whenever the scope is unchanged. Needed because the four local escalations of the network
(CVE-2016-5195, CVE-2021-3156, CVE-2021-4034, CVE-2022-0847) are all `S:U`: under the literal rule no exploit
gives root on H20, and goal G1 is unreachable. Why: the course draws a local kernel vulnerability as user to root
(slide 46) and describes it so ("allows local users to gain root privilege", slide 40); the NVD descriptions say
"escalate their privileges", "privilege escalation to root", "administrative rights". Every other vector follows
slides 36 and 38 unchanged, including their known approximations: the two steps that only disclose information,
CVE-2018-15473 and CVE-2021-43798, grant user (`output/task4/sensitivity.json`, `without_CVE-2018-15473` and
`without_CVE-2021-43798`). Effect: G1 exists only through this assumption, since every path to it ends with
CVE-2016-5195, the only step that grants root on H20 (`output/task4/attack_graph.json`, `last_steps`); the customer
data are exposed before it, because CVE-2012-2122, T2 and T9 give user privileges on H20 (`goals_at_user_level` in
`sensitivity.json`; report, section 6). Task 4, used by Task 5. Source: slides 38, 40, 46; `data/nvd.json`.

**A-14. Trust relations need no permitted connection.** A trust relation is an edge from its source to its
destination even when no firewall rule connects them (T4 and T7 under A-02; T8 because no rule leads from H13 to
H26). T1 to T5, which state no `requires`, need user privilege on the source. Needed because the file does not say
whether a trust relation needs a permitted connection, and three have none. Why: the course lists trust as a kind of
connection of its own ("Trust, physical, network, transport or application-level connection", slide 25), and
credentials found on one host remain usable wherever they are accepted; user is the lowest privilege that can read a
key or a token stored on a host. Effect: requiring a connection would remove T4, T7 and T8 and, with them, 15% to 81%
of the paths of each goal and scenario, but no highest risk changes (`output/task4/sensitivity.json`). Task 2 applies
the same reason to its threats: whoever controls the holder uses the credential from the holder or, where the holder
has no permitted connection to the target, from any host that reaches a service of the target (report, section 4).
Tasks 2 and 4, used by Task 5. Source: slides 25, 27-28; `network.json`.

**A-15. CVSS vectors for the steps without a CVE.** The two misconfigurations and the nine trust relations get a
CVSS v3.1 vector, so that they have a precondition, a postcondition, a lambda and an impact like the
vulnerabilities: MC1 (default administrator credentials) `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`; MC2 (password
authentication with no lockout) the same with `AC:H`; a trust relation `AV:N/AC:L/UI:N/C:H/I:H/A:H` with `PR:L`
(user on the source) or `PR:H` (root on the source, T6-T8), and `S:U` for the six relations that grant user
(T1-T5, T9) and `S:C` for the three that grant root (T6-T8), only so that the rule of slide 38 returns the
privilege that `network.json` states. Needed because they have no NVD record. Why: the rules of slide 38 then give
back exactly the privileges that `network.json` states (checked by the script); `PR:N` for known credentials
follows the CVSS v3.1 guidance ("usually None for hard-coded credential vulnerabilities"); `AC:H` for guessing a
password because success "requires the attacker to invest in some measurable amount of effort". Effect: since the
privilege that a trust relation requires on its source enters `PR`, using a stolen key or credential takes longer
than an exploit that needs no privilege: the mean time 1/lambda of a step is 2.9 for T1-T5 and T9 (as for a remote
exploit that needs user privileges) and 3.6 for T6-T8, against 2.1 for MC1 and for a remote exploit with low
complexity that needs no privilege, and 3.7 for MC2 (lambda in `output/task4/attack_graph.json`, in `edges` and,
for MC1, which has no edge, in `steps_without_edge`). Task 4, used by Task 5. Source: CVSS v3.1 specification,
sections 2.1.2 and 2.1.3.

**A-16. Impact weights and MTAO_min.** The impact of a path is C + I + A of its last step with the CVSS weights of
that step's version (v3.1: High 0.56, Low 0.22; v2: Complete 0.660, Partial 0.275), and MTAO_min = 1. Needed
because slide 67 gives 1.5 for a High value, which is the CVSS v3.1 weight of a High security requirement
(CR/IR/AR), not of a High impact, and gives no value for Low; slide 80 uses the v2 impact weights. MTAO_min = 1 is
the default of slide 67 and the value of the source of the method (Gonzalez-Granadillo et al., 2018); "the easiest
single step" would make the likelihood of a one-step path infinite. Consequence: a one-step path gets a likelihood
up to 5.56, above the reference range of slide 68 ([0.05, 2.5]). The reference range of slide 68 for the impact of
a CVSS v3 step, [0.125, 4.5], has the impact of slide 67 as its maximum (1.5 for each High value); the slide offers
it, with [0, 1.98] for v2, as a possible reference for the risk. On that scale every path here
would have impact 4.50 instead of 1.68, and every risk would be 2.68 times ours (the highest, G2 for S2, 25.03
instead of 9.34): since every path ends with a step of High C, I and A in CVSS v3.1, the factor is the same for
all paths, and no ranking of paths or of goals changes (`output/task4/report.tex`, `paths.csv`). The criticality
of the goal hosts (A-05) does not enter the impact, which slide 67 takes from the last step of the path; the three
goal hosts H13, H20 and H21 all have criticality 5, so it would change no ranking either. Task 4, used by Task 5.
Source: slides 66-68, 80; CVSS v3.1 specification, Table 16; CVSS v2 guide, section 3.2.1.

**A-17. How the MultiGraph is read.** Privileges are ordered none < user < root, and a higher privilege on a
host satisfies a lower requirement; the required privilege is checked on the host the attacker is on (slide 45:
"the sources of the edges represent preconditions into a source host"); the external attacker (S1) holds `none`
on the INTERNET node, as `network.json` states; a network step is possible from every host that reaches the
service and from the host itself (A-04). A path is a simple path (no node twice) that ends at the first node
meeting the goal; paths of equal risk are ranked by fewer steps, then alphabetically. Since a node is a privilege on
a host, a path may leave a host and come back to it with another privilege: 28,200 of the 54,016 paths do so,
whereas the count of slide 60 repeats no host. We keep these paths, which the path counts of Tasks 4 and 5
include; over the 25,816 paths that visit each host once (an escalation on the same host aside), the highest risk
of every goal and scenario is the same, because every path that returns to a host is slower than one that does
not and ends with the same step (`output/task4/sensitivity.json`, `paths_visiting_each_host_once`). Needed
because the slides define nodes and edges but not these rules. Why: without the order no path exists (a root
attacker could not use an exploit that needs a user); the slides draw the attacker node in three different ways
(root and user on slide 46, user on slide 49, guest on slide 80), so the file decides; the path is that of the
MultiGraph, whose nodes, not hosts, it does not repeat. Task 4, used by Task 5. Source: slides 45-46, 49, 60, 80;
`network.json`.

**A-18. Mitigation objective, unreachable goals and tie-breaking.** Mitigation selection minimises the unweighted sum
of the six per-(goal, scenario) maximum path risks, with any unreachable pair (`paths == 0`) contributing risk `0.0`.
Among plans of equal total risk, ties are broken by lowest budget spent, then fewest surviving attack paths, then
lexicographical order of mitigation identifiers. The greedy baseline is iterative (recomputing marginal risk
reduction per euro at each step and stopping when no affordable mitigation strictly reduces risk); static one-shot
greedy is reported alongside it as a sensitivity comparison. Needed because the statement specifies budgets of 30%
and 60% and the two methods to compare, but not how the six (goal, scenario) risks are aggregated or how ties are
broken. Why: all three goal hosts (H20, H13, H21) share criticality 5 in `network.json`, so criticality-weighting
goals gives the exact same ranking as the unweighted sum; minimising budget spent before surviving paths prevents
spending extra money for zero goal-risk gain while still preferring plans that close more redundant paths at the same
cost (here, choosing M15 over M01 cuts surviving paths from 84 to 4 at the same EUR 73,000 cost). Because the primary
goal-risk objective saturates already below the 30% cap, we additionally compute a 60% STRIDE-extended optimal plan:
among all subsets within the 60% budget (EUR 148,020) that achieve the minimum goal risk (0.9524), it maximises the
number of Task 2 STRIDE threats structurally eliminated, breaking ties by lowest budget spent, fewest surviving
attack paths, then lexicographical order of mitigation identifiers (yielding EUR 137,000 and 67 eliminated threats,
one short of the whole catalogue's 68, since TH-007 needs M11, for which the cap leaves no room; it omits M13 and
M16, which eliminate no threat or path, and M17, which removes paths but no further threat). Task 5. Source:
statement, p. 10; `output/task1/model.json`; `output/task5/plans.csv`.

**A-19. Scope and step coverage of M14 (EDR time scaling).** M14 (`type: "scale_time"`, `factor: 2.0`) applies to all
hosts and to all step kinds (vulnerabilities, misconfigurations and trust relations), dividing every step's exit rate
$\lambda$ by `2.0` (doubling path MTAO without changing path feasibility). Needed because M14's text name says "all
servers" and "halves exploit success", whereas its machine-readable field states `"scope": "all-hosts"` and the
statement (p. 4) describes it as "an EDR deployment that halves attacker speed". Why: `network.json` has no `server`
attribute on hosts, so honouring `"scope": "all-hosts"` avoids inventing an arbitrary host classification; scaling
all step kinds matches "halves attacker speed" and "x2 mean time to attack". Sensitivity on the optimal plan
(`output/task5/summary.json`): restricting M14 to vulnerability steps alone raises residual risk from 0.9524 to
1.6232 (the unscaled misconfiguration path via MC2 overtakes CVE-2018-15473), and restricting it to vulnerabilities
and misconfigurations (leaving trust relations unscaled) yields 1.5329. Task 5. Source: `assignment/network.json`,
statement p. 4.

**A-20. Flow blocking on the exported reachability table.** `block_flow` mitigations (M10, M11, M13) update
reachability by filtering matching `(source, destination, port)` entries directly from a deep copy of
`output/task1/model.json`, matching endpoints by host ID or zone ID identically to `loader.Reachability`. Needed
because the interface agreed between the tasks gives `output/task1/model.json`, not `data/network.json`, as the model
input of Task 5. Why: direct filtering honours the Task 1–5 interface strictly and is verified by test to yield the
exact same 334 reachability edges as `loader.Reachability(net, blocked=...)`. Task 5. Source: `script/loader.py`,
`test/test_mitigate.py`.

**A-21. Strict machine-readable mapping of mitigations to Task 2 STRIDE threats.** Residual risk against Task 2 is
computed by propagating mitigation removals over `output/task2/threats.csv` and `output/task2/triggers.csv` (removing
patched host-CVE pairs, fixed misconfigurations, removed trusts, and sources cut off by blocked flows, then updating
dependent `logging` and `credentials` triggers via `basis`), strictly following machine-readable mitigation fields.
Needed because some mitigation descriptions mention broader operational effects than their structured fields—notably
M04 ("Retire vsftpd, move to SFTP on H05", whose structured action is only patching `CVE-2011-2523` without altering
data flow F8)—and because M14 slows attacks without removing triggers while M18 is detect-only. Why: trigger
propagation uses only the files that the scripts exchange in `output/`, is cross-verified in `test/test_mitigate.py`
to match re-running `stride.elicit()` on the mitigated model, distinguishes structural partial trigger removal
(`partially_reduced`) from M14-only speed reduction with all triggers intact (`slowed_only`, treated as less covered
alongside `uncovered`), and keeps operational nuances (such as migrating F8 to SFTP) in the governance treatment
table rather than silently altering the data model. A trust trigger is removed only with its trust relation, even
when the plan leaves no threat on the host that holds it (under the 60% STRIDE plan, T5 on H25 and T7 and T8 on H13):
the credential stays where it is, and its threats return as soon as that host falls in a way that the model does not
list. Task 5. Source: `output/task2/triggers.csv`, `test/test_mitigate.py`.

**A-22. Exploitation technique from the network.** MITRE's Center for Threat-Informed Defense (CTID) maps a CVE to
ATT&CK without knowing the network it is in. MAPPER therefore applies one rule, from the attack vector of the CVE's
CVSS vector (A-10) and from whether the internet reaches the host in the Task 1 model
(`output/task1/reachability.csv`): local or physical, T1068 Exploitation for Privilege Escalation; network on a host
that the internet reaches, T1190 Exploit Public-Facing Application; network on any other host, T1210 Exploitation of
Remote Services. It is used three ways. (1) For a CVE that neither CTID mapping covers (the KEV mappings, then the
archived "ATT&CK to CVE" set), it gives the only technique. (2) Where CTID gives T1190 or T1133 External Remote
Services, both of which assume a host reachable from the outside, on a host that the internet does not reach, T1210
replaces it, and on such a host no technique is counted under Initial Access (also among the techniques of the
threats, A-25). (3) Conversely, where CTID gives T1210 and neither T1190 nor T1133 on a host that the internet
reaches, T1190 is added; T1210 stays, since other hosts may reach the service too. Needed because the chain that the
statement suggests, CVE to CWE to CAPEC to ATT&CK, reaches a technique for only 6 of the 22 CVEs and CTID covers 13,
so 9 CVEs would have no technique, and because CTID would place an initial access on 8 internal hosts that, under
A-01, an outside attacker cannot open a connection to, and none on H01, which the internet reaches. Why these three
techniques: in ATT&CK 20.1, nine technique names start with "Exploit". Two of them, T1587.004 and T1588.005
"Exploits", are Resource Development (developing or obtaining an exploit), not exploitation. Of the other seven,
T1190, T1210 and T1068 depend on where the flaw is reached (a public service, a service inside the network, the local
system), which the CVSS vector and the model tell; the other four depend on the attacker's goal (client execution,
credential access, stealth, defense impairment), which they do not. In the KEV mappings of CTID, T1190 and T1068 are
the two most frequent exploitation techniques (154 and 40 of 419 CVEs). The rule gives only how a flaw is exploited,
not its impact, which would need reading each advisory, nor the techniques that depend on the attacker's goal, such
as T1687 Exploitation for Defense Impairment for Log4Shell on the log server H19. For the two CVEs that only disclose
information, CVE-2018-15473 and CVE-2021-43798, T1210 overstates them (Elevation of privilege by the STRIDE rule,
while Task 2 lists them as Information disclosure), and for the MySQL authentication bypass CVE-2012-2122 it gives
Elevation of privilege, while Task 2 lists it under Spoofing, Tampering, Information disclosure and Denial of service
on H20 (TH-106, TH-107, TH-109, TH-110), never under Elevation of privilege; the rule is kept for uniformity and to
match Task 4's steps (sections 5.3 and 5.4 of the report). Result, in `output/task3/mapping.csv` (column `note`): (1)
T1190 for CVE-2011-2523 (H05); T1068 for CVE-2021-3156 (H11, H25) and CVE-2022-0847 (H18); T1210 for CVE-2012-2122
(H20), CVE-2017-0144 (H07), CVE-2017-7494 (H14), CVE-2018-15473 (H26), CVE-2021-34527 (H10) and CVE-2021-43798 (H27);
(2) T1210 instead of T1133 on H08 and H13, and instead of T1190 on H15, H16, H17, H19, H23 and H24; Initial Access
not counted for T1078.001 on H12; (3) T1190 added for CVE-2021-41773 on H01. In the model the internet reaches
exactly the six hosts of the `dmz`. Task 3. Source: ATT&CK Enterprise 20.1; CTID mappings (`data/catalogues.toml`).

**A-23. CWE and CAPEC of the two misconfigurations.** MC1 (default administrator credentials on the web interface
of H12) is CWE-1392 Use of Default Credentials and CAPEC-70 Try Common or Default Usernames and Passwords; MC2 (SSH
password authentication with no lockout on H26) is CWE-307 Improper Restriction of Excessive Authentication
Attempts and CAPEC-49 Password Brute Forcing. The ATT&CK technique is the one that CAPEC itself maps to the pattern:
T1078.001 Default Accounts and T1110.001 Password Guessing. Needed because a misconfiguration has no CVE, so NVD
gives no first hop, and the statement asks for another treatment, such as CAPEC (p. 4). Chosen by hand by reading
the descriptions, because the data do not lead there alone: in CAPEC 3.9 no pattern lists CWE-1392, and seven
patterns list CWE-307, Kerberos attacks among them, which do not apply to an SSH password login. Effect: MC1 gives
T1078.001 on H12, a host that nothing reaches, under Stealth, Persistence and Privilege Escalation but not
Initial Access (A-22), tagged Spoofing as Valid Accounts by the STRIDE rule (section 5.3 of the report); MC2 gives
T1110.001 on H26, under Credential Access, also Spoofing. Task 3. Source: CWE 5.0, CAPEC 3.9.

**A-24. Owners and deadlines of the plan.** Each action of the plan (the table of section 8.3 of the report) has an
owner, a deadline and the evidence that it is done, as the feedback on Homework 1 asks of a recommendation (slides 7
and 9). Needed because the file names no organisation and no schedule. Each action goes to the role that usually runs
the system it changes: the network team for the rule R15 and the VPN gateway H04, the directory's administrators for
H13 and H11, the database administrators for H20, the owners of each service for its patch, security operations for
logging and the log server, the CISO for the transfer and the acceptance. The deadline follows exposure and effort: 7
days for the steps that close the most exposed goal (Zerologon, the phished insider's single step to G2), that close
the insider's way to the jump host (R15) or that face the internet and lead further (H01, H03, H04; the partner FTP
server H05 leads nowhere and has criticality 1); 30 days for the patches that need a maintenance window (M09) or that
the insider can still reach (H10, H14, H16, H19), for the other catalogue actions, for retiring the partner FTP
service (M04 as named), for the signed acceptance of the low-severity threats, then reviewed every 6 months, and for
the checks of the model that need no outside party; 90 days for the deployments (central logging, TLS, the
authentication of the senders), the replacement of the static credentials, the review of the rules without a declared
flow, the transfer, the penetration test, and the catalogue controls that only the 60% budget funds (M05, M11, M17).
Effect: none on the results of the model; the order is a proposal for the company to confirm. Task 5 and final
section. Source: none in the file.

**A-25. CAPEC patterns for the triggers that are no weakness.** Task 3 maps each threat of Task 2 to ATT&CK through
its triggers, the rows of `output/task2/triggers.csv` with status `used` that list it. A weakness gives its
techniques in `output/task3/mapping.csv`: a vulnerability or a misconfiguration on its host, the vulnerability that
exposes stored credentials (`credentials`), and every CVE or misconfiguration in the basis of a `logging` trigger, on
the host that it names. A trigger that is no weakness enters CAPEC through one pattern per kind, chosen by hand from
CAPEC's description: a trust relation (also T1-T9 in a logging basis), CAPEC-560 Use of Known Domain Credentials; an
unencrypted flow, CAPEC-94 Adversary in the Middle (AiTM); exposure to the internet, CAPEC-125 Flooding; a sender
that nothing authenticates, CAPEC-194 Fake the Source of Data; the record that stays on a host (`logging`), CAPEC-268
Audit Log Manipulation. The techniques are CAPEC's own ATT&CK mappings, resolved in ATT&CK 20.1, with every tactic
but Reconnaissance and Resource Development and, as A-22 has it, but Initial Access on a host that the internet does
not reach; a technique for another system than the host's is flagged and kept. Needed because we link the
threats of Task 2 to the libraries too, while the chain of the statement starts from a CVE: a trust relation, a flow,
the internet, a sender or a log has no CVE and no CWE in NVD. Why these patterns: each is the pattern whose
description states the trigger's condition: 560, an adversary "obtains ... legitimate credentials ... to perform
authorized actions under the guise of an authenticated user"; 94, "targets the communication between two components
... in order to alter or obtain data"; 125, "consumes the resources of a target by rapidly engaging in a large number
of interactions"; 194, "takes advantage of improper authentication to provide data or services under a falsified
identity"; 268, "injects, manipulates, deletes, or forges malicious log entries". One pattern per kind keeps the rule
as uniform as A-22, and taking the techniques only from CAPEC's own mappings keeps the statement's hop from CAPEC to
ATT&CK. CAPEC-268 is a Draft pattern of CAPEC 3.9 (the others are Stable), and three of its four techniques are
revoked in ATT&CK 20.1 and followed to their replacements (T1562.002 to T1685.001, T1562.003 to T1690, T1562.008 to
T1685.002); the cloud log technique is flagged on every host with an ATT&CK platform, the Windows log technique on
the Linux hosts. Effect: 127 of the 130 threats reach a technique, 60 only through a weakness, 22 only through a
pattern and 45 through both; the spoofing of the three senders that nothing authenticates (TH-001, TH-007, TH-090)
reaches none, since CAPEC-194 has no ATT&CK mapping, and is kept with this reason. The trust relations reach Valid
Accounts (T1078) under Persistence, Privilege Escalation and Stealth, not Credential Access or Lateral Movement; the
23 Repudiation threats are the only ones under Defense Impairment. Result in `output/task3/threat_mapping.csv` and
`threat_heatmap.png` (section 5.6 of the report). Task 3. Source: CAPEC 3.9, ATT&CK Enterprise 20.1,
`output/task2/triggers.csv`.

**A-26. The step outside the catalogue with which the plan starts.** Rule R15, which lets every corporate host reach
the management zone on SSH, is limited to the administrators' workstation H11: the other corporate hosts lose the
connections that only R15 permitted (10, to H26 and H27 on port 22). MITIGATE models it on a copy of
`output/task1/model.json` (`limit_rule`), prices it at the cost of the catalogue's comparable change, M13 (a rule
narrowed to the traffic it needs, EUR 7,000), and solves both budgets again after it, less that cost, by the method
of the 60% STRIDE-extended plan (A-18): the least goal risk, then the most Task 2 threats eliminated, then the lowest
cost. Needed because the last chain to G3, and a route of the phished insider through T2 to the customer database,
cross the jump host H26, which no catalogue control closes (M14 only slows the chain, for EUR 45,000), and the file
prices no change of a rule outside its catalogue. Why R15 and H11: the jump host is the administrators' way into the
management zone, R15 carries none of the declared flows, and H11, the administrators' workstation, is the only
corporate host whose role needs it; no scenario reaches H11 (Task 4), so the step leaves no attacker a way in.
Replacing T1 or T3 would also break the chain to G3, but not the route through T2; upgrading OpenSSH on H26 together
with M17 would close both, with a patch that the catalogue does not have. Effect: after the step, M07 and M09 alone
bring the risk of every goal to zero, and the 30% plan eliminates 57 Task 2 threats instead of 17, with no path to
the customer data even at user level (`output/task5/summary.json`); it leaves EUR 10 of the cap. The price is our
assumption: priced as M10 (EUR 12,000), the method drops M09 and eliminates 55 threats, still with no goal risk. Task
5 and final section. Source: `network.json` (R15, the roles of H11 and H26); `output/task5/plans.csv`,
`output/task5/summary.json`.
