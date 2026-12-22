"""Runs the real calimero-backup-upload.service against the stand-in: run.py SCENARIO (as root).

The limits were fixed before the first run of this version. A miss is reported as MISS, never dropped.
Changed since the version before: the helper now limits itself to 64 MiB/s and reads each file twice, so a
large file has to leave at about 33.5 MB/s, no faster, instead of at least 100 MB/s.
Changed for the version that merod prunes by: over 250,000 files are uploaded too (they were not before), a
backlog of 700,000 with a stand-in for merod's pruning, and files of 8 to 24 MB in the kill test, as none of
1 to 4 MB was cut in the middle any more at that speed.
Changed for the version that lists at most 200,000 files: 250,000 now stay there until merod's stand-in removes
60,000, and a new case with files that are left out (one of 301 GiB, one with a name that is no UTF-8).
"""
import hashlib, json, os, random, subprocess, sys, threading, time, urllib.request

LIMITS = {  # metric: (largest allowed, unit)
    "large": {"mb_per_s_min": 30, "mb_per_s": 35, "rss_mb": 128, "lost": 0, "doubled": 0},
    "quiet": {"cpu_percent": 1, "rss_mb": 128, "wait_p99_s": 75, "uploads_per_min": 1, "lost": 0, "doubled": 0},
    "normal": {"cpu_percent": 5, "rss_mb": 128, "wait_p99_s": 75, "uploads_per_min": 1, "lost": 0, "doubled": 0},
    "busy": {"cpu_percent": 25, "rss_mb": 128, "wait_p99_s": 90, "uploads_per_min": 3, "lost": 0, "doubled": 0},
    "outage": {"catch_up_s": 300, "rss_mb": 128, "lost": 0, "doubled": 0},
    "long": {"upload_s_min": 1000, "longest_silence_s": 360, "rss_mb": 128, "lost": 0},
    "files100k": {"rss_mb": 256, "restarts": 0, "too_many_reported_min": 0, "too_many_reported": 0, "lost": 0, "doubled": 0},
    "files250k": {"rss_mb": 448, "restarts": 0, "too_many_reported_min": 1, "listed_at_most": 200_000, "state_mib": 64, "went_after_removal_min": 50_000, "lost": 0, "doubled": 0},
    "leftout": {"rss_mb": 128, "good_wait_s": 75, "too_large_reported_min": 1, "after_removal_unreadable_reported_min": 1, "after_both_removed_error": 0, "lost": 0, "doubled": 0},
    "catchup": {"rss_mb": 448, "restarts": 0, "too_many_reported_min": 1, "listed_unconfirmed": 0, "lost": 0, "doubled": 0},
    "kill": {"uploads_cut_short_min": 10, "listed_unconfirmed": 0, "lost": 0, "doubled": 0},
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
        write(f"app{a}/{n:020}.7.snap.manifest", KIB)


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


STATE = "/mnt/data/backup-upload/state.json"
unconfirmed = [0]


def listed():
    """What merod would read, checked: every file in it must be in a confirmed object already."""
    try:
        done = json.load(open(STATE))["done"]
    except FileNotFoundError:
        return {}
    unconfirmed[0] += len(set(done) - {m.split("|")[0] for m in confirmed(stats())})
    return done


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
    write("app/big", 4096 * MIB)
    time.sleep(6)
    began = time.time()
    sh("systemctl", "start", UNIT)
    wait_all(300)
    s = stats()
    took = max(at for v in s["files"].values() for at in v) - began
    out = {"file_mb": 4096 * MIB / 1e6, "upload_s": took, "mb_per_s": 4096 * MIB / 1e6 / took, "cpu_s": cpu()}
elif name == "long":  # a sparse file, over 15 minutes on its way
    size = 32 * 1024 * MIB
    with open("/backup/big", "wb") as f:
        f.truncate(size)
    time.sleep(6)
    began = time.time()
    sh("systemctl", "start", UNIT)
    while not any(any(at) for at in stats()["files"].values()) and time.time() < began + 2400:
        time.sleep(1)
    times = [began] + [r["at"] for r in json.loads(ask("reports"))]
    written[next(iter(stats()["files"]), "big")] = began
    out = {"file_mb": size / 1e6, "upload_s": times[-1] - began, "cpu_s": cpu(), "reports": len(times) - 1,
           "longest_silence_s": max(b - a for a, b in zip(times, times[1:]))}
elif name.startswith("files"):  # small files with names as long as merod's
    count = int(name[5:-1]) * 1000
    folder = "/backup/" + "app-" * 8
    os.makedirs(folder)
    began = time.time()
    for n in range(count):
        body = b"%064d" % n
        path = f"{'app-' * 8}/{n:020}.7.{n:064x}"
        with open(f"/backup/{path}", "wb") as f:
            f.write(body)
        written[f"{path}|{hashlib.sha256(body).hexdigest()}"] = time.time()
    time.sleep(6)
    sh("systemctl", "start", UNIT)
    while len(confirmed(stats())) < min(count, 199_990) and time.time() < began + 900:
        time.sleep(5)
    time.sleep(70)
    before = cpu()
    time.sleep(60)
    idle = 100 * (cpu() - before) / 60
    sh("systemctl", "restart", UNIT)  # reads its whole state back
    time.sleep(75)
    said = [r["error"] for r in json.loads(ask("reports"))]
    out = {"cpu_percent_idle": idle, "too_many_reported": int("too-many-files" in said),
           "state_mb": os.path.getsize("/mnt/data/backup-upload/state.json") / 1e6}
    if count == 250_000:
        done, before = listed(), len(confirmed(stats()))
        out |= {"listed_at_most": len(done), "state_mib": os.path.getsize(STATE) / MIB}
        for path in list(done)[:60_000]:
            os.unlink(f"/backup/{path}")
        wait_all(300)
        out["went_after_removal"] = len(confirmed(stats())) - before
    out["restarts"] = int(sh("systemctl", "show", "-p", "NRestarts", "--value", UNIT))
elif name == "leftout":
    with open("/backup/huge", "wb") as f:  # sparse, and the longest-waiting
        f.truncate(301 * 1024 * MIB)
    os.utime("/backup/huge", (1, 1))
    with open(b"/backup/bad\xff", "wb") as f:
        f.write(b"x")
    write("app/good", 64 * KIB)
    time.sleep(6)
    began = time.time()
    sh("systemctl", "start", UNIT)
    wait_all(300)
    out = {"good_wait_s": time.time() - began}

    def later():
        since = time.time()
        time.sleep(130)
        return {r["error"] for r in json.loads(ask("reports")) if r["at"] > since + 65}

    out["too_large_reported"] = int("file-too-large" in later())
    os.unlink("/backup/huge")
    out["after_removal_unreadable_reported"] = int(later() == {"file-unreadable"})
    os.unlink(b"/backup/bad\xff")
    out["after_both_removed_error"] = int(later() != {None})
    listed()
elif name == "catchup":  # a long outage: far more files than the helper keeps in memory
    count = 700_000
    for n in range(count):
        body = b"%064d" % n
        path = f"app{n % 50}/{n:020}.7.{n:064x}"
        os.makedirs(f"/backup/app{n % 50}", exist_ok=True)
        with open(f"/backup/{path}", "wb") as f:
            f.write(body)
        written[f"{path}|{hashlib.sha256(body).hexdigest()}"] = time.time()
    time.sleep(6)
    began = time.time()
    sh("systemctl", "start", UNIT)
    removed, biggest = 0, 0
    while time.time() < began + 2400 and len(confirmed(stats())) < count:
        time.sleep(20)
        done = listed()
        biggest = max(biggest, len(done))
        for path, (size, mtime_ns, _) in done.items():  # as merod will
            try:
                info = os.stat(f"/backup/{path}")
            except FileNotFoundError:
                continue
            if [info.st_size, info.st_mtime_ns] == [size, mtime_ns]:
                os.unlink(f"/backup/{path}")
                removed += 1
    out = {"catch_up_s": time.time() - began, "most_listed": biggest, "removed": removed, "cpu_s": cpu(),
           "listed_unconfirmed": unconfirmed[0],
           "too_many_reported": int("too-many-files" in [r["error"] for r in json.loads(ask("reports"))]),
           "restarts": int(sh("systemctl", "show", "-p", "NRestarts", "--value", UNIT))}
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
        if random.random() < 0.25:
            write(f"app{n % 9}/{n:020}", random.randint(8, 24) * MIB)
            n += 1
        time.sleep(random.uniform(0.05, 3))
        if subprocess.run(["systemctl", "kill", "-s", "KILL", UNIT], capture_output=True).returncode == 0:
            kills += 1
            listed()
    wait_all(240)
    out = {"kills": kills, "listed_unconfirmed": unconfirmed[0], "uploads_cut_short": stats()["broken"]}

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
    verdict = "" if limit is None and low is None else ("pass" if (limit is None or value <= limit) and (low is None or value >= low) else "MISS")
    bound = " and ".join([f"at least {low}"] * (low is not None) + [f"at most {limit}"] * (limit is not None))
    lines.append(f"| {key} | {value:.4g} | {bound} | {verdict} |")
print("\n".join(lines))
open(os.environ["GITHUB_STEP_SUMMARY"], "a").write("\n".join(lines) + "\n")
