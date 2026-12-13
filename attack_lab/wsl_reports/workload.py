"""A self-contained Linux report service and workers, using only synthetic orders."""
from __future__ import annotations

import ctypes
import hashlib
import http.client
import json
import os
import random
import select
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


TEAMS = ("east", "west", "north", "south")
HOST = "wsl-reports-01"
SOURCE = "wsl-reports"
LOOPBACK = "127.0.0.1"


def event(kind, domain, data, *refs):
    return {
        "event_id": uuid.uuid4().hex, "source_system": SOURCE, "host_id": HOST,
        "event_type": kind, "domain": domain, "subject_refs": list(refs),
        "observed_at": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
        "data": data,
    }


def observe_process(role, parent=None):
    # Linux /proc/<pid>/stat field 22 is the start tick relative to boot.
    proc = Path("/proc/self")
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    ticks = int(fields[19])
    hz = os.sysconf("SC_CLK_TCK")
    boot = next(int(row.split()[1]) for row in Path("/proc/stat").read_text().splitlines()
                if row.startswith("btime "))
    started_ms = boot * 1000 + ticks * 1000 // hz
    ref = f"process:{HOST}:{os.getpid()}:{started_ms}"
    data = {
        "process_ref": ref, "pid": os.getpid(), "ppid": os.getppid(), "role": role,
        "executable": os.readlink(proc / "exe"), "uid": os.getuid(),
        "start_ticks": ticks, "ticks_per_second": hz, "boot_epoch_seconds": boot,
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "basis": "procfs", "cmdline": (proc / "cmdline").read_bytes().replace(b"\0", b" ").decode().strip(),
    }
    if parent:
        if int(parent.split(":")[-2]) != os.getppid():
            raise RuntimeError("unexpected worker parent")
        data["parent_ref"] = parent
    return event("process_snapshot", "process", data, ref)


class ReportHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        team = self.path.removeprefix("/reports/")
        if team not in TEAMS or not self.path.startswith("/reports/"):
            self.send_error(404)
            return
        rows = self.server.db.execute(
            "SELECT id,team,cents FROM orders WHERE team=? ORDER BY id", (team,)
        ).fetchall()
        body = ("order,team,cents\n" + "".join(f"{i},{t},{c}\n" for i, t, c in rows)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/csv")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        server = self.server
        server.access.append(event("http_access", "reports", {
            "job_id": self.headers["X-Job-Id"], "request_id": self.headers["X-Request-Id"],
            "client_port": self.client_address[1], "server_port": server.server_port,
            "process_ref": server.process_ref, "path": self.path, "status": 200,
            "team": team, "rows": len(rows), "body_bytes": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
        }, server.process_ref))


def watch_writes(directory):
    # Watch this worker's private directory only. No system audit rules are changed.
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "inotify_init1")
    if libc.inotify_add_watch(fd, os.fsencode(directory), 0x00000008) < 0:  # IN_CLOSE_WRITE
        os.close(fd)
        raise OSError(ctypes.get_errno(), "inotify_add_watch")
    return fd


def export_file(job, team, path, fd, process):
    request_id = uuid.uuid4().hex
    common = {"job_id": job["job_id"], "request_id": request_id}
    conn = http.client.HTTPConnection(LOOPBACK, job["port"], timeout=3)
    try:
        conn.connect()
        local, remote = conn.sock.getsockname(), conn.sock.getpeername()
        endpoint = f"endpoint:{remote[0]}:{remote[1]}"
        network = event("network_connection", "network", {
            **common, "process_ref": process, "source_endpoint_ref": f"endpoint:{local[0]}:{local[1]}",
            "client_port": local[1], "server_port": remote[1], "protocol": "tcp",
            "outcome": "success", "basis": "connected socket getsockname/getpeername",
        }, process, endpoint)
        conn.request("GET", f"/reports/{team}", headers={
            "X-Job-Id": job["job_id"], "X-Request-Id": request_id,
        })
        response = conn.getresponse()
        body = response.read()
        if response.status != 200 or len(body) != int(response.getheader("Content-Length")):
            raise ValueError("missing report")
    finally:
        conn.close()
    with path.open("xb") as stream:
        stream.write(body)
    if not select.select([fd], [], [], 2)[0]:
        raise RuntimeError("missing close-write notification")
    raw = os.read(fd, 4096)
    wd, mask, cookie, size = struct.unpack_from("iIII", raw)
    name = raw[16:16 + size].split(b"\0", 1)[0].decode()
    if not mask & 8 or name != path.name:
        raise RuntimeError("unexpected filesystem notification")
    stat = path.stat()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    file_ref = f"file:{HOST}:{digest}"
    written = event("file_event", "file", {
        **common, "acting_process_ref": process, "operation": "write", "file_ref": file_ref,
        "path": str(path), "sha256": digest, "bytes": stat.st_size, "inode": stat.st_ino,
        "inotify": {"wd": wd, "mask": mask, "cookie": cookie, "name": name},
        "basis": "worker write + inotify IN_CLOSE_WRITE + stat + sha256",
    }, process, file_ref)
    return network, written


def worker(job):
    snapshot = observe_process("report-worker", job["parent"])
    records = [snapshot]
    with tempfile.TemporaryDirectory(prefix="secagent-orders-") as directory:
        fd = watch_writes(directory)
        try:
            for index, team in enumerate(job["deliveries"]):
                path = Path(directory) / f"orders-{index + 1}.csv"
                records.extend(export_file(job, team, path, fd, snapshot["data"]["process_ref"]))
        finally:
            os.close(fd)
    return records


def run(profile, rounds, interval, seed):
    if os.getuid() == 0 or [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise RuntimeError("the lab needs an unprivileged user and a loopback-only namespace")
    rng = random.Random(seed)
    records = [observe_process("order-service")]
    parent = records[0]["data"]["process_ref"]
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE orders(id INTEGER PRIMARY KEY, team TEXT, cents INTEGER)")
    db.executemany("INSERT INTO orders(team,cents) VALUES (?,?)", [
        (team, rng.randrange(100, 100000)) for team in TEAMS for _ in range(rng.randint(8, 32))
    ])
    with HTTPServer((LOOPBACK, 0), ReportHandler) as server:
        server.db, server.process_ref, server.access = db, parent, []
        thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            for i in range(rounds):
                if i:
                    time.sleep(interval)
                teams = rng.sample(TEAMS, len(TEAMS))
                # A scheduled multi-team batch and a repeated export have equal volume.
                jobs = [([teams[0]], [teams[0]]), (teams, teams)]
                if profile == "mixed":
                    jobs.extend([([teams[1]], [teams[1]] * 4), ([teams[2]], [teams[3]])])
                rng.shuffle(jobs)
                for planned, deliveries in jobs:
                    job_id = uuid.uuid4().hex
                    records.append(event("job_plan", "reports", {
                        "job_id": job_id, "expected_teams": planned, "planned_files": len(planned),
                        "process_ref": parent,
                    }, parent))
                    job = {"job_id": job_id, "port": server.server_port,
                           "parent": parent, "deliveries": deliveries}
                    result = subprocess.run(
                        [sys.executable, "-IB", str(Path(__file__).resolve()), "worker"],
                        input=json.dumps(job), capture_output=True, text=True, timeout=20,
                    )
                    if result.returncode:
                        raise RuntimeError(result.stderr[-1200:])
                    records.extend(json.loads(result.stdout))
        finally:
            server.shutdown()
            thread.join()
            db.close()
    records.extend(server.access)
    return sorted(records, key=lambda row: row["observed_at"])


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:] == ["worker"]:
        print(json.dumps(worker(json.load(sys.stdin))))
    else:
        print(json.dumps(run(**json.load(sys.stdin))))
