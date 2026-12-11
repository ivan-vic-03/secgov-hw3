"""Build build/report.pdf from report/main.tex.

By default the build runs in a pinned TeX Live container, so that every computer produces the same PDF.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORT = ROOT / "report"
BUILD = ROOT / "build"
# texlive/texlive:latest-medium of 29 November 2026 (TeX Live 2026)
IMAGE = "texlive/texlive@sha256:de796af2d5dd5327745f44e6bec0fed888aeddb0b4f855ca4fe1758f02284f75"
LATEXMK = ["latexmk", "-pdf", "-interaction=nonstopmode", "-halt-on-error", "-outdir=../build", "main.tex"]
UNFINISHED = re.compile(r"\\TODO\{|to be assigned", re.IGNORECASE)


def unfinished() -> list[str]:
    found = []
    for path in sorted((REPORT / "sections").glob("*.tex")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if UNFINISHED.search(line):
                found.append(f"{path.relative_to(ROOT)}:{number}: {line.strip()}")
    return found


def commit_time() -> str:
    result = subprocess.run(
        ["git", "log", "-1", "--format=%ct"], cwd=ROOT, capture_output=True, text=True, check=False
    )
    return result.stdout.strip() or "0"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local", action="store_true", help="use the TeX Live of this computer")
    parser.add_argument("--final", action="store_true", help="fail if anything in the report is unfinished")
    options = parser.parse_args()

    if options.final and (lines := unfinished()):
        print("Unfinished:", *lines, sep="\n  ", file=sys.stderr)
        return 1

    shutil.rmtree(BUILD, ignore_errors=True)
    BUILD.mkdir()
    # The commit time makes two builds of the same commit identical.
    reproducible = {"SOURCE_DATE_EPOCH": commit_time(), "FORCE_SOURCE_DATE": "1"}
    if options.local:
        command = LATEXMK
        environment = os.environ | reproducible
    else:
        command = ["docker", "run", "--rm", "-v", f"{ROOT}:/work", "-w", "/work/report", "-e", "HOME=/tmp"]
        if hasattr(os, "getuid"):
            command += ["--user", f"{os.getuid()}:{os.getgid()}"]
        for name, value in reproducible.items():
            command += ["-e", f"{name}={value}"]
        command += [IMAGE, *LATEXMK]
        environment = None
    if subprocess.run(command, cwd=REPORT, env=environment, check=False).returncode:
        print("The build failed: see build/main.log.", file=sys.stderr)
        return 1

    log = (BUILD / "main.log").read_text(encoding="utf-8", errors="replace")
    if problems := sorted(set(re.findall(r"(?:Reference|Citation) [`'][^']*' .*undefined", log))):
        print("Undefined:", *problems, sep="\n  ", file=sys.stderr)
        return 1
    (BUILD / "main.pdf").rename(BUILD / "report.pdf")
    print("Built build/report.pdf")
    return 0


if __name__ == "__main__":
    sys.exit(main())
