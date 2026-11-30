import json
import shutil
import subprocess
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
WORK = HERE / "work"
PORT = 8765
LOCK = threading.Lock()


def find_exe():
    names = ["win/bhusign.exe", "bin/bhusign.exe"] if sys.platform == "win32" else ["bin/bhusign"]
    for n in names:
        p = ROOT / n
        if p.exists():
            return p
    return None


EXE = find_exe()


def run(*args):
    cmd = [str(EXE), *args]
    p = subprocess.run(cmd, cwd=WORK, capture_output=True, text=True)
    shown = "bhusign " + " ".join(args)
    return {"cmd": shown, "out": (p.stdout + p.stderr).strip(), "rc": p.returncode}


def write(name, text):
    (WORK / name).write_bytes(text.encode("utf-8"))


def read_counter(path):
    try:
        return int(path.read_text().strip() or 0)
    except (FileNotFoundError, ValueError):
        return 0


def counters():
    return {"state": read_counter(WORK / "keys" / "state"), "anchor": read_counter(WORK / "anchor"),
            "ready": (WORK / "keys" / "public.key").exists(),
            "signed": (WORK / "sigA.bin").exists(),
            "naive": len(list(WORK.glob("s[0-9]*.bin")))}


def ledger():
    path = WORK / "ledger.txt"
    if not path.exists():
        return []
    rows, seen = [], {}
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        leaf = f"{parts[0][:8]}… / {parts[1]}"
        reuse = parts[0] + parts[1] in seen and seen[parts[0] + parts[1]] != parts[2]
        seen.setdefault(parts[0] + parts[1], parts[2])
        rows.append({"leaf": leaf, "record": parts[2][:16] + "…", "reuse": reuse})
    return rows


def act_reset(_):
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir()
    r = run("keygen", "keys")
    shutil.copy(WORK / "keys" / "state", WORK / "state.backup")
    (WORK / "anchor").write_text("0\n")
    return [r]


def act_sign(body):
    write("pending.txt", body.get("record", ""))
    r = run("sign", "keys", "anchor", "pending.txt", "pending.bin")
    if r["rc"] == 0:
        (WORK / "pending.txt").replace(WORK / "recA.txt")
        (WORK / "pending.bin").replace(WORK / "sigA.bin")
        r["out"] += "\nsaved as recA.txt and sigA.bin"
    return [r]


def act_verify(body):
    write("check.txt", body.get("record", ""))
    return [run("verify", "keys/public.key", "check.txt", "sigA.bin")]


def act_rollback(_):
    shutil.copy(WORK / "state.backup", WORK / "keys" / "state")
    return [{"cmd": "copy state.backup keys\\state", "out": "old backup restored: state counter is back to 0", "rc": 0}]


def act_naive(body):
    n = max(2, min(16, int(body.get("count", 8))))
    for old in WORK.glob("r[0-9]*.txt"):
        old.unlink()
    for old in WORK.glob("s[0-9]*.bin"):
        old.unlink()
    results = []
    for i in range(1, n + 1):
        write(f"r{i}.txt", f"Parcel 4417, Hobli Ramanagara, transfer {i} to Mallory\n")
        shutil.copy(WORK / "state.backup", WORK / "keys" / "state")
        results.append(run("sign-naive", "keys", f"r{i}.txt", f"s{i}.bin"))
    return results


def act_audit(_):
    (WORK / "ledger.txt").unlink(missing_ok=True)
    results = [run("audit", "ledger.txt", "recA.txt", "sigA.bin")]
    i = 1
    while (WORK / f"s{i}.bin").exists():
        results.append(run("audit", "ledger.txt", f"r{i}.txt", f"s{i}.bin"))
        i += 1
    return results


def act_forge(body):
    write("forged.txt", body.get("target", ""))
    pairs = ["recA.txt", "sigA.bin"]
    i = 1
    while (WORK / f"s{i}.bin").exists():
        pairs += [f"r{i}.txt", f"s{i}.bin"]
        i += 1
    return [run("forge", "keys/public.key", "forged.txt", "forged.sig", "500000000", *pairs),
            run("verify", "keys/public.key", "forged.txt", "forged.sig")]


def act_tests(_):
    exe = ROOT / ("win/test_all.exe" if sys.platform == "win32" else "bin/test_all")
    p = subprocess.run([str(exe)], capture_output=True, text=True)
    return [{"cmd": "test_all", "out": p.stdout.strip(), "rc": p.returncode}]


ACTIONS = {"reset": act_reset, "sign": act_sign, "verify": act_verify, "rollback": act_rollback,
           "naive": act_naive, "audit": act_audit, "forge": act_forge, "tests": act_tests}

STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/cost.png": ("../docs/forgery_cost.png", "image/png")}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/status":
            WORK.mkdir(exist_ok=True)
            return self.send(200, json.dumps({**counters(), "ledger": ledger()}).encode(), "application/json")
        if self.path in STATIC:
            name, ctype = STATIC[self.path]
            path = (HERE / name).resolve()
            if path.exists():
                return self.send(200, path.read_bytes(), ctype)
        self.send(404, b"not found", "text/plain")

    def do_POST(self):
        name = self.path.removeprefix("/api/")
        if name not in ACTIONS:
            return self.send(404, b"not found", "text/plain")
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        with LOCK:
            try:
                WORK.mkdir(exist_ok=True)
                steps = ACTIONS[name](body)
                payload = {"steps": steps, **counters(), "ledger": ledger()}
                code = 200
            except Exception as e:
                payload, code = {"error": f"{type(e).__name__}: {e}"}, 500
        self.send(code, json.dumps(payload).encode(), "application/json")


def main():
    if EXE is None:
        print("bhusign executable not found. On Windows put bhusign.exe and test_all.exe in the win folder;"
              " on Linux or macOS run make first.")
        sys.exit(1)
    WORK.mkdir(exist_ok=True)
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    url = f"http://127.0.0.1:{PORT}/"
    print(f"BhuSign-PQ dashboard running at {url}  (close this window to stop)")
    threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    server.serve_forever()


if __name__ == "__main__":
    main()
