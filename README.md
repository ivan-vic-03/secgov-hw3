# Automated threat modelling of ACME Retail Ltd

Homework 3 of *Security Governance*, MSc in Cybersecurity, Sapienza University of Rome, academic year 2026-27.

Five scripts turn the company network given in [`assignment/network.json`](assignment/network.json), with one change
(assumption A-09), into a system model, STRIDE threats, a mapping to attack libraries, an attack graph with the risk
of each path, and a selection of mitigations under a budget. The report, delivered as a PDF, discusses the results;
its source is in [`report/`](report/).

## Results

| Task | Script | Main results |
|---|---|---|
| 1. System model | [`loader.py`](script/loader.py) | [`output/task1/`](output/task1/): graph model `model.json`, reachability matrix `reachability.csv`, data flow diagrams `dfd_level1.png` (automated), `dfd_context.png` and `dfd_level0.png` (drawn by hand) |
| 2. Threat elicitation | [`stride.py`](script/stride.py) | [`output/task2/`](output/task2/): threat table `threats.csv`, with `triggers.csv` and `not_listed.csv` |
| 3. Attack libraries | [`mapper.py`](script/mapper.py) | [`output/task3/`](output/task3/): mapping table `mapping.csv`, mapped and unmapped CVEs `coverage.csv`, tactic heat map `heatmap.png`; the threats of Task 2 and their techniques `threat_mapping.csv`, with their heat map `threat_heatmap.png` |
| 4. Attack graph and risk | [`ag.py`](script/ag.py) | [`output/task4/`](output/task4/): graph and results `attack_graph.json`, every path with its risk `paths.csv` (18 MB), path counts and times `timing.json`, per goal the graph with the top three paths of each scenario highlighted `attack_graph_G*.png` and those paths alone `top_paths_G*.png` |
| 5. Mitigation selection | [`mitigate.py`](script/mitigate.py) | [`output/task5/`](output/task5/): mitigation plans `plans.csv`, before-and-after table `before_after.csv`, critical-element analysis `critical_elements.csv`, CVSS rank against paths broken `cvss_comparison.csv`, residual risk and treatments `residual.csv` |

The folders also hold further results, the Graphviz sources of the diagrams and graphs (`.dot`), summaries of the
numbers (`summary.json`) and the numbers and tables that the report includes (`report*.tex`). The scripts read
[`data/`](data/): the network with the A-09 change, the NVD records saved by `script/nvd_snapshot.py`, one CVSS
vector per CVE and the pins of the catalogues. The assumptions are in [`docs/assumptions.md`](docs/assumptions.md).

## Run

Requirements: [uv](https://docs.astral.sh/uv/getting-started/installation/), which installs Python 3.14 and the
locked libraries, and [Graphviz](https://graphviz.org/download/) 14.1.2 for the figures of Tasks 1 and 4 (without
it, run `loader.py` and `ag.py` with `--no-render`).

    git clone https://github.com/ivan-vic-03/secgov-hw3.git
    cd secgov-hw3
    uv sync
    uv run script/loader.py
    uv run script/stride.py
    uv run script/mapper.py
    uv run script/ag.py
    uv run script/mitigate.py
    uv run pytest

The mapper downloads about 60 MB of pinned catalogues; the tests in `test/` are sanity checks and run offline.
Re-running reproduces every committed file except Task 4's timings and some figures: those of Tasks 1 and 4 change
with another version of Graphviz or other fonts, and on Windows Task 3's heat maps are compressed differently, with
the same pixels. `uv run script/loader.py --check FILE` validates any network file and lists every problem;
`uv run script/mitigate.py --apply M03 M07` applies any set of mitigations and prints the risk and paths of each
goal and scenario. The report builds into `build/report.pdf` with `uv run report/build.py` (Docker, pinned TeX Live
image), or with `--local` and an installed TeX Live.

## Authors

Nicole Sperandini (Task 1), Aldo Ristori (Task 2), Valentina Rossi (Task 3), Ivan Viceconti (Task 4, repository and
report assembly), Davide Verrecchia (Task 5). Their roles and contributions are in section 1 of the report.
