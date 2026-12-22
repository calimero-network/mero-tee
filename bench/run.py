"""Runs the real calimero-backup-upload.service against the stand-in: run.py SCENARIO (as root).

The limits were fixed before the first run. A miss is reported as MISS, never dropped.
"""
import hashlib, json, os, random, subprocess, sys, threading, time, urllib.request

LIMITS = {  # metric: (largest allowed, unit)
    "large": {"mb_per_s_min": 100, "rss_mb": 128, "lost": 0, "doubled": 0},
    "quiet": {"cpu_percent": 1, "rss_mb": 128, "wait_p99_s": 75, "uploads_per_min": 1, "lost": 0, "doubled": 0},
    "normal": {"cpu_percent": 5, "rss_mb": 128, "wait_p99_s": 75, "uploads_per_min": 1, "lost": 0, "doubled": 0},
    "busy": {"cpu_percent": 25, "rss_mb": 128, "wait_p99_s": 90, "uploads_per_min": 3, "lost": 0, "doubled": 0},
    "outage": {"catch_up_s": 300, "rss_mb": 128, "lost": 0, "doubled": 0},
    "kill": {"lost": 0, "doubled": 0},
}
KIB, MIB = 1024, 1024 * 1024
UNIT = "calimero-backup-upload"
BLOCK = os.urandom(MIB)
written = {}  # path|sha256 -> when it was finished


def sh(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def ask(path):
    return urllib.request.urlopen(f"http://127.0.0.1:9000/{path}").read()


def write(path, size):
    full = f"/backup/{path}"
    os.makedirs(os.path.dirname(full), exist_ok=True)
    digest, left, first = hashlib.sha256(), size, os.urandom(16)
    with open(full + ".tmp", "wb") as f:
        while left:
            piece = (first + BLOCK)[: min(MIB, left)]
            first = b""
            f.write(piece)
            digest.update(piece)
            left -= len(piece)
    os.replace(full + ".tmp", full)
    written[f"{path}|{digest.hexdigest()}"] = time.time()


def minute(n, apps, size):
    for a in range(apps):
        write(f"app{a}/{n:020}.7.snap", size)
        write(f"app{a}/{n:020}.7.manifest", KIB)


def every_minute(minutes, step):
    start = time.time()
    for n in range(minutes):
        step(n)
        time.sleep(max(0, start + 60 * (n + 1) - time.time()))


def stats():
    return json.loads(ask("stats"))


def confirmed(s):
    return {m for m, at in s["files"].items() if any(at)}


def wait_all(limit):
    end = time.time() + limit
    while time.time() < end and set(written) - confirmed(stats()):
        time.sleep(1)


rss = [0]


def watch():
    while True:
        try:
            pid = sh("systemctl", "show", "-p", "MainPID", "--value", UNIT).strip()
            for line in open(f"/proc/{pid}/status"):
                if line.startswith("VmHWM"):
                    rss[0] = max(rss[0], int(line.split()[1]) / KIB)
        except Exception:
            pass
        time.sleep(0.5)


def cpu():
    return int(sh("systemctl", "show", "-p", "CPUUsageNSec", "--value", UNIT)) / 1e9


name = sys.argv[1]
out = {}
threading.Thread(target=watch, daemon=True).start()
if name == "large":
    write("app/big.snap", 4096 * MIB)
    time.sleep(6)
    began = time.time()
    sh("systemctl", "start", UNIT)
    wait_all(300)
    s = stats()
    took = max(s["files"].popitem()[1]) - began
    out = {"file_mb": 4096 * MIB / 1e6, "upload_s": took, "mb_per_s": 4096 * MIB / 1e6 / took, "cpu_s": cpu()}
elif name in ("quiet", "normal", "busy"):
    apps, size, every = {"quiet": (2, 64 * KIB, 5), "normal": (50, 256 * KIB, 1), "busy": (1000, 512 * KIB, 1)}[name]
    sh("systemctl", "start", UNIT)
    minutes, began = 10, time.time()
    every_minute(minutes, lambda n: n % every or minute(n, apps, size))
    out = {"cpu_percent": 100 * cpu() / (time.time() - began), "mb_per_min": apps * (size + KIB) / every / 1e6}
    out["uploads_per_min"] = len(stats()["puts"]) / minutes
    out["dollars_per_month"] = out["uploads_per_min"] * 43800 * 0.005 / 1000
    wait_all(180)
elif name == "outage":
    sh("systemctl", "start", UNIT)
    began = time.time()
    every_minute(2, lambda n: minute(n, 50, 256 * KIB))
    ask("down")
    before = len(stats()["puts"])
    every_minute(60, lambda n: minute(2 + n, 50, 256 * KIB))
    missing = len(set(written) - confirmed(stats()))
    out = {"waiting_files": missing, "puts_while_down": len(stats()["puts"]) - before, "cpu_percent_down": 100 * cpu() / (time.time() - began)}
    ask("up")
    up = time.time()
    wait_all(900)
    out["catch_up_s"] = time.time() - up
    out["uploads_to_catch_up"] = len(stats()["puts"]) - before - out["puts_while_down"]
elif name == "kill":
    sh("systemctl", "start", UNIT)
    kills, end = 0, time.time() + 300
    n = 0
    while time.time() < end:
        if n < 200 and random.random() < 0.6:
            write(f"app{n % 9}/{n:020}.snap", random.randint(1, 60) * MIB)
            n += 1
        time.sleep(random.uniform(0.05, 1.6))
        if subprocess.run(["systemctl", "kill", "-s", "KILL", UNIT], capture_output=True).returncode == 0:
            kills += 1
    wait_all(240)
    out = {"kills": kills, "uploads_cut_short": stats()["broken"]}

s = stats()
wait = sorted(min(filter(None, at)) - written[m] for m, at in s["files"].items() if any(at) and m in written)
out |= {
    "files": len(written), "objects": s["objects"], "bucket_mb": s["bytes"] / 1e6,
    "lost": len(set(written) - confirmed(s)), "doubled": sum(len(at) > 1 for at in s["files"].values()),
    "wait_p50_s": wait[len(wait) // 2], "wait_p99_s": wait[int(0.99 * (len(wait) - 1))], "wait_max_s": wait[-1],
    "rss_mb": rss[0], "cgroup_peak_mb": int(sh("systemctl", "show", "-p", "MemoryPeak", "--value", UNIT)) / 1e6,
}
lines = [f"### {name}", "", "| measure | value | limit | |", "| --- | --- | --- | --- |"]
for key, value in out.items():
    limit = LIMITS[name].get(key)
    low = LIMITS[name].get(f"{key}_min")
    verdict = "" if limit is None and low is None else ("pass" if (value <= limit if limit is not None else value >= low) else "MISS")
    bound = f"at most {limit}" if limit is not None else f"at least {low}" if low is not None else ""
    lines.append(f"| {key} | {value:.4g} | {bound} | {verdict} |")
print("\n".join(lines))
open(os.environ["GITHUB_STEP_SUMMARY"], "a").write("\n".join(lines) + "\n")
