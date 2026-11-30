import csv
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXE = ROOT / "bin" / ("bhusign.exe" if sys.platform == "win32" else "bhusign")
OUT = ROOT / "docs" / "forgery_cost.csv"

PLAN = [
    (2, 5, 30_000_000),
    (3, 12, 30_000_000),
    (4, 40, 30_000_000),
    (5, 40, 30_000_000),
    (6, 40, 30_000_000),
    (8, 40, 30_000_000),
    (10, 40, 30_000_000),
    (12, 40, 30_000_000),
    (16, 40, 30_000_000),
]


def run(reuses, cap):
    out = subprocess.run([str(EXE), "experiment", "W8", str(reuses), str(cap)],
                         capture_output=True, text=True, check=True).stdout
    if "forgery found after" in out:
        return int(out.split("after")[1].split()[0]), True
    return cap, False


def main():
    with OUT.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["reuses", "run", "trials", "found", "cap"])
        for reuses, runs, cap in PLAN:
            for i in range(runs):
                trials, found = run(reuses, cap)
                w.writerow([reuses, i + 1, trials, int(found), cap])
                f.flush()
            print("done", reuses, flush=True)


if __name__ == "__main__":
    main()
