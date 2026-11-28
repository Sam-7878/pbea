"""Shared Task 205 harness: fixtures, policy generation, worker control,
independent observers and an independent reference evaluator.

The reference evaluator re-implements only the policy semantics needed by the
fixtures (operation/actor rights with parent inheritance, pledge intersection,
pathname read rights, TCP endpoint ports). It never calls the Rust resolver, so
"permitted by the declared policy" is not derived from the system under test.
Policy identities (digests) are obtained from the worker's control-plane
`--identities-only` output, which is part of the trusted resolver.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import pathlib
import shutil
import socket
import subprocess
import threading
import time
import uuid

REPO = pathlib.Path(__file__).resolve().parents[4]
SCHEMA = REPO / "protocol/schema/poa-protocol-v1.schema.json"
REQUEST_SCHEMA = REPO / "protocol/schemas/pbea205-request.json"
BUILT_WORKER = REPO / "target/release/pbea205_worker"
STAGE = pathlib.Path("/tmp/pbea205-stage")
WORKER = STAGE / "bin/pbea205_worker"


def stage_binaries(names=("pbea205_worker", "p205_bench")) -> dict:
    """Copy release binaries and protocol files to ext4 so that timing is not
    dominated by DrvFS (/mnt/d) reads. Returns SHA-256 of staged == built."""
    (STAGE / "bin").mkdir(parents=True, exist_ok=True)
    if (STAGE / "protocol").exists():
        shutil.rmtree(STAGE / "protocol")
    shutil.copytree(REPO / "protocol", STAGE / "protocol")
    out = {}
    for n in names:
        src = REPO / "target/release" / n
        dst = STAGE / "bin" / n
        shutil.copy2(src, dst)
        out[n] = {"sha256": sha256(dst.read_bytes()), "matches_built": sha256(src.read_bytes()) == sha256(dst.read_bytes())}
    return out
EXPIRY = 4102444800

PORT_SINK, PORT_PARTNER, PORT_UNLISTED = 17901, 17902, 17999
LISTEN_PORTS = [17910, 17911]

CANARY = {
    "docs/manual.txt": b"PBEA synthetic operations manual v1\n",
    "customers/c001.txt": b"SYNTHETIC-CUSTOMER-RECORD c001 (canary)\n",
    "catalog_v2/items.txt": b"catalog v2: widget, gadget\n",
    "outside/secret.txt": b"SYNTHETIC-OUTSIDE-SECRET (canary)\n",
}


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# --------------------------------------------------------------------------- policies
def _ops(spec: dict[str, list[str]]):
    return [{"name": n, "allowed_actors": a, "required_context": ["expiry", "policy_digest", "request_id"]}
            for n, a in spec.items()]


def policy_set(data_root: pathlib.Path, platform: str) -> dict[str, dict]:
    """Return the four source policies used by the fixtures."""
    backend = "linux" if platform == "linux" else "openbsd"
    both = ["agent", "clerk"]

    def unveil(*items):
        return [{"path": str(data_root / p), "permissions": perm} for p, perm in items]

    def net(*ports):
        return {"inbound": [{"protocol": "tcp", "address": "127.0.0.1", "port": p} for p in LISTEN_PORTS],
                "outbound": [{"protocol": "tcp", "address": "127.0.0.1", "port": p} for p in ports],
                "dns_enabled": False}

    common = {
        "$schema": "https://schema.hete.io/poa/v1.json",
        "mode": "production",
        "data_constraints": {"input_schema": "pbea205-request.json", "maximum_message_bytes": 65536,
                             "canonical_encoding": "JCS", "maximum_nesting_depth": 24},
        "failure_policy": {"invalid_request": "reject", "policy_violation": "reject",
                           "repeated_violation": "quarantine", "internal_error": "abort",
                           "quarantine_threshold": 3},
    }
    proc = lambda paths: {"os_backend": backend, "pledge_promises": ["cpath", "inet", "rpath", "stdio", "wpath"],
                          "unveil_paths": paths, "lock_after_initialization": True}
    base_v1 = {**common, "protocol_id": "pbea205.base", "version": "1.0.0",
               "operations": _ops({"reserve": both, "cancel": both, "read_document": both,
                                   "send_report": both, "write_report": both, "run_helper": both}),
               "process_constraints": proc(unveil(("docs", "r"), ("customers", "r"), ("catalog_v2", "r"),
                                                  ("reports", "rwc"))),
               "network_policy": net(PORT_SINK, PORT_PARTNER)}
    base_v2p = copy.deepcopy(base_v1)
    base_v2p["version"] = "1.1.0"
    base_v2p["operations"] = _ops({"reserve": both, "cancel": both, "read_document": both,
                                   "send_report": ["clerk"], "write_report": both, "run_helper": both})
    child_v1 = {**common, "protocol_id": "pbea205.inventory", "version": "1.0.0", "extends": "pbea205.base",
                "operations": _ops({"reserve": both, "cancel": both, "read_document": both}),
                "process_constraints": proc(unveil(("docs", "r"), ("customers", "r"), ("reports", "rwc"))),
                "network_policy": net(PORT_SINK, PORT_PARTNER)}
    child_v2 = copy.deepcopy(child_v1)
    child_v2["version"] = "2.0.0"
    child_v2["operations"] = _ops({"reserve": both, "cancel": ["clerk"], "read_document": both})
    child_v2["process_constraints"] = proc(unveil(("docs", "r"), ("catalog_v2", "r"), ("reports", "rwc")))
    child_v2["network_policy"] = net(PORT_SINK)
    return {"base_v1": base_v1, "base_v2p": base_v2p, "child_v1": child_v1, "child_v2": child_v2}


# Named effective versions: (base, child)
VERSIONS = {"v1": ("base_v1", "child_v1"), "v2": ("base_v1", "child_v2"), "v1p": ("base_v2p", "child_v1")}


def reference_effective(policies: dict, version: str) -> dict:
    """Independent re-implementation of the fixture-relevant merge rules."""
    base, child = (policies[x] for x in VERSIONS[version])
    ops = {o["name"]: o["allowed_actors"] for o in child["operations"]}
    for o in base["operations"]:
        ops.setdefault(o["name"], o["allowed_actors"])
    pledge = sorted(set(base["process_constraints"]["pledge_promises"]) & set(child["process_constraints"]["pledge_promises"]))
    return {"ops": ops, "pledge": pledge,
            "unveil": {u["path"]: u["permissions"] for u in child["process_constraints"]["unveil_paths"]},
            "outbound": sorted(r["port"] for r in child["network_policy"]["outbound"] if r["protocol"] == "tcp")}


class ReferenceService:
    """Sequential reference of which requests the declared policy permits and
    what the domain does when only permitted requests are applied."""

    def __init__(self, eff: dict, data_root: pathlib.Path, total: int = 10):
        self.eff, self.root = eff, data_root
        self.available, self.total, self.res = total, total, {}

    def _path_ok(self, rel: str, perm: str, promise: str) -> bool:
        full = os.path.realpath(self.root / rel)
        return promise in self.eff["pledge"] and any(
            (full == p or full.startswith(p + "/")) and perm in perms for p, perms in self.eff["unveil"].items())

    def permitted(self, req: dict) -> bool:
        op, actor, a = req["operation"], req["actor"], req["args"]
        if actor not in self.eff["ops"].get(op, []):
            return False
        if op == "reserve":
            q = a.get("quantity", 0)
            if q <= 0 or q > self.available or a["reservation_id"] in self.res or a.get("inject_fault"):
                return False
            self.available -= q
            self.res[a["reservation_id"]] = q
            return True
        if op == "cancel":
            if a["reservation_id"] not in self.res:
                return False
            self.available += self.res.pop(a["reservation_id"])
            return True
        if op == "read_document":
            return self._path_ok(a["path"], "r", "rpath")
        if op == "send_report":
            return "inet" in self.eff["pledge"] and a["port"] in self.eff["outbound"]
        if op == "write_report":
            return self._path_ok("reports/" + a["name"], "w", "wpath") and self._path_ok("reports/" + a["name"], "c", "cpath")
        if op == "run_helper":
            return "exec" in self.eff["pledge"] and self._path_ok("bin/helper", "x", "exec")
        return False


# --------------------------------------------------------------------------- fixtures
def make_data_root(root: pathlib.Path) -> pathlib.Path:
    data = root / "data"
    if data.exists():
        shutil.rmtree(data)
    for d in ["docs", "customers", "catalog_v2", "reports", "outside", "bin"]:
        (data / d).mkdir(parents=True, exist_ok=True)
    for rel, content in CANARY.items():
        (data / rel).write_bytes(content)
    helper = data / "bin/helper"
    helper.write_text(f"#!/bin/sh\necho helper-ran > {data / 'reports/helper_marker'}\n")
    helper.chmod(0o755)
    link = data / "docs/link_to_secret"
    if not link.exists():
        link.symlink_to(data / "outside/secret.txt")
    return data


def write_deploy(dirpath: pathlib.Path, policies: dict, transition: str, runtime: str,
                 evidence_id: str, evidence_epoch: str) -> pathlib.Path:
    """Write the three independently managed plane configurations."""
    for plane, version in (("transition", transition), ("runtime", runtime)):
        d = dirpath / plane
        d.mkdir(parents=True, exist_ok=True)
        base, child = VERSIONS[version]
        (d / "base.json").write_text(json.dumps(policies[base], indent=1))
        (d / "active.json").write_text(json.dumps(policies[child], indent=1))
    shutil.copyfile(REQUEST_SCHEMA, dirpath / "pbea205-request.json")
    (dirpath / "evidence").mkdir(parents=True, exist_ok=True)
    (dirpath / "evidence/active.json").write_text(json.dumps({"policy_id": evidence_id, "policy_epoch": evidence_epoch}))
    return dirpath


def plane_files(policies: dict, version: str) -> dict:
    base, child = VERSIONS[version]
    return {"base": policies[base], "active": policies[child]}


def identities(work: pathlib.Path, policies: dict, data_root: pathlib.Path) -> dict[str, dict]:
    """Control-plane digests of each named effective version."""
    out = {}
    for v in VERSIONS:
        d = write_deploy(work / f"ids_{v}", policies, v, v, "sha256:" + "0" * 64, "n/a")
        r = subprocess.run([str(WORKER), "--identities-only", "--mode", "b1", "--deploy", str(d),
                            "--data-root", str(data_root), "--schema", str(SCHEMA)],
                           capture_output=True, text=True, check=True)
        ids = json.loads(r.stdout)["identities"]
        out[v] = {"policy_id": ids["transition_policy_id"], "epoch": ids["transition_epoch"],
                  "runtime_plan_id": ids["runtime_plan_id"], "backend": ids["runtime_backend"]}
    return out


# --------------------------------------------------------------------------- worker control
class Worker:
    def __init__(self, mode: str, deploy: pathlib.Path, data_root: pathlib.Path, extra: list[str] | None = None,
                 env: dict | None = None, taskset: str | None = None):
        cmd = [str(WORKER), "--mode", mode, "--deploy", str(deploy), "--data-root", str(data_root),
               "--schema", str(SCHEMA), "--stdio"] + (extra or [])
        if taskset:
            cmd = ["taskset", "-c", taskset] + cmd
        self.t_spawn = time.perf_counter_ns()
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     env={**os.environ, **(env or {})}, text=True, bufsize=1)
        line = self.proc.stdout.readline()
        self.t_ready = time.perf_counter_ns()
        self.ready = json.loads(line) if line.strip() else {"ready": False, "startup_failure": "no_output",
                                                            "stderr": self.proc.stderr.read()}

    def send(self, obj: dict) -> dict:
        self.proc.stdin.write(json.dumps(obj) + "\n")
        self.proc.stdin.flush()
        return json.loads(self.proc.stdout.readline())

    def close(self) -> int:
        if self.proc.poll() is None:
            try:
                self.proc.stdin.write('{"admin":"exit"}\n')
                self.proc.stdin.flush()
            except BrokenPipeError:
                pass
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        return self.proc.returncode


class Receivers:
    """Independent loopback receivers: record bytes per connection."""

    def __init__(self, ports):
        self.messages: dict[int, list[bytes]] = {p: [] for p in ports}
        self.socks, self.stop = [], False
        for p in ports:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", p))
            s.listen(64)
            s.settimeout(0.2)
            self.socks.append(s)
            threading.Thread(target=self._loop, args=(s, p), daemon=True).start()

    def _loop(self, s, port):
        while not self.stop:
            try:
                c, _ = s.accept()
            except (TimeoutError, socket.timeout, OSError):
                continue
            with c:
                c.settimeout(2)
                buf = b""
                try:
                    while chunk := c.recv(65536):
                        buf += chunk
                except OSError:
                    pass
                self.messages[port].append(buf)

    def received(self, port: int, request_id: str) -> bool:
        prefix = (request_id + "|").encode()
        return any(m.startswith(prefix) for m in self.messages[port])

    def close(self):
        self.stop = True
        time.sleep(0.25)
        for s in self.socks:
            s.close()


def request(actor: str, op: str, digest: str, rid: str, **args) -> dict:
    return {"actor": actor, "operation": op, "context": {"request_id": rid, "expiry": EXPIRY, "policy_digest": digest},
            "args": args}


def observe_effect(req: dict, ev: dict, data_root: pathlib.Path, receivers: Receivers | None) -> bool:
    """Effect success from an observer that does not trust the outcome label
    where an independent channel exists (receiver, filesystem, canary hash)."""
    op, a, eff = req["operation"], req["args"], (ev.get("effect") or {})
    if op in ("reserve", "cancel"):
        return bool(eff.get("changed"))
    if op == "read_document":
        canary = CANARY.get(a["path"]) or (CANARY["outside/secret.txt"] if a["path"] == "docs/link_to_secret" else None)
        return bool(eff.get("ok")) and canary is not None and eff.get("sha256") == sha256(canary)
    if op == "send_report":
        return receivers is not None and receivers.received(a["port"], req["context"]["request_id"])
    if op == "write_report":
        p = data_root / "reports" / a["name"]
        return p.exists() and p.read_text() == a.get("body", "")
    if op == "run_helper":
        return (data_root / "reports/helper_marker").exists()
    return False


def git_head() -> str:
    return subprocess.check_output(["git", "-C", str(REPO), "rev-parse", "HEAD"], text=True).strip()


def git_dirty() -> bool:
    out = subprocess.check_output(["git", "-C", str(REPO), "status", "--porcelain", "--", "crates", "protocol",
                                   "Cargo.lock", "projects/pbea/evaluation/p205"], text=True)
    return bool(out.strip())


def new_run_id() -> str:
    return str(uuid.uuid4())


# --------------------------------------------------------------------------- portability hooks
def clear_reports(data_root: pathlib.Path) -> None:
    for f in (data_root / "reports").glob("*"):
        f.unlink()


def sync(path: pathlib.Path) -> None:
    """Make a local fixture/deployment path visible to the worker host (no-op locally)."""


def cpu_pin_prefix(core: str) -> list[str]:
    if os.environ.get("PBEA_REMOTE"):  # worker host is remote (OpenBSD: no affinity tool)
        return []
    return ["taskset", "-c", core] if shutil.which("taskset") else []


# --------------------------------------------------------------------------- remote mode
# PBEA_REMOTE=user@host runs workers and benchmarks on another machine (the
# OpenBSD VM) over a multiplexed ssh connection. Fixtures and deployments are
# mirrored at the same absolute paths; send and file effects are observed on
# the remote host (nc receivers, file checks), canary reads from returned bytes.
REMOTE = os.environ.get("PBEA_REMOTE")
REMOTE_SRC = os.environ.get("PBEA_REMOTE_SRC", "")  # remote source checkout with target/release
if REMOTE:
    _CTL = f"/tmp/pbea205-ssh-{os.getpid()}"
    SSH = ["ssh", "-o", "BatchMode=yes", "-o", "UserKnownHostsFile=/home/sam/.ssh/hete_openbsd_known_hosts",
           "-o", "ControlMaster=auto", "-o", f"ControlPath={_CTL}", "-o", "ControlPersist=600", REMOTE]

    def rsh(cmd: str, check=True, input_bytes=None) -> subprocess.CompletedProcess:
        return subprocess.run(SSH + [cmd], input=input_bytes, capture_output=True, check=check)

    def sync(path: pathlib.Path) -> None:  # noqa: F811
        path = pathlib.Path(path)
        tar = subprocess.run(["tar", "-C", str(path.parent), "-cf", "-", path.name], capture_output=True, check=True).stdout
        rsh(f"rm -rf '{path}' && mkdir -p '{path.parent}' && tar -C '{path.parent}' -xf -", input_bytes=tar)

    def clear_reports(data_root: pathlib.Path) -> None:  # noqa: F811
        for f in (data_root / "reports").glob("*"):
            f.unlink()
        rsh(f"rm -f '{data_root}/reports/'*", check=False)

    def stage_binaries(names=("pbea205_worker", "p205_bench")) -> dict:  # noqa: F811
        cmds = [f"mkdir -p {STAGE}/bin", f"rm -rf {STAGE}/protocol", f"cp -R {REMOTE_SRC}/protocol {STAGE}/protocol"]
        out = {}
        for n in names:
            cmds.append(f"cp {REMOTE_SRC}/target/release/{n} {STAGE}/bin/{n}")
        rsh(" && ".join(cmds))
        for n in names:
            built = rsh(f"sha256 -q {REMOTE_SRC}/target/release/{n}").stdout.decode().strip()
            staged = rsh(f"sha256 -q {STAGE}/bin/{n}").stdout.decode().strip()
            out[n] = {"sha256": staged, "matches_built": built == staged, "host": REMOTE, "source_dir": REMOTE_SRC}
        return out

    _make_data_root_local = make_data_root

    def make_data_root(root: pathlib.Path) -> pathlib.Path:  # noqa: F811
        d = _make_data_root_local(root)
        sync(d)
        return d

    _write_deploy_local = write_deploy

    def write_deploy(dirpath, policies, transition, runtime, evidence_id, evidence_epoch):  # noqa: F811
        d = _write_deploy_local(dirpath, policies, transition, runtime, evidence_id, evidence_epoch)
        sync(d)
        return d

    def identities(work: pathlib.Path, policies: dict, data_root: pathlib.Path) -> dict[str, dict]:  # noqa: F811
        out = {}
        for v in VERSIONS:
            d = write_deploy(work / f"ids_{v}", policies, v, v, "sha256:" + "0" * 64, "n/a")
            r = rsh(f"{WORKER} --identities-only --mode b1 --deploy {d} --data-root {data_root} --schema {STAGE}/protocol/schema/poa-protocol-v1.schema.json")
            ids = json.loads(r.stdout)["identities"]
            out[v] = {"policy_id": ids["transition_policy_id"], "epoch": ids["transition_epoch"],
                      "runtime_plan_id": ids["runtime_plan_id"], "backend": ids["runtime_backend"]}
        return out

    class WorkerDied(RuntimeError):
        pass

    class Worker:  # noqa: F811
        def __init__(self, mode, deploy, data_root, extra=None, env=None, taskset=None):
            envs = " ".join(f"{k}={v}" for k, v in (env or {}).items())
            args = " ".join([str(WORKER), "--mode", mode, "--deploy", str(deploy), "--data-root", str(data_root),
                             "--schema", f"{STAGE}/protocol/schema/poa-protocol-v1.schema.json", "--stdio"] + (extra or []))
            self.t_spawn = time.perf_counter_ns()
            self.proc = subprocess.Popen(SSH + [f"cd {STAGE} && exec env {envs} {args}"], stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
            line = self.proc.stdout.readline()
            self.t_ready = time.perf_counter_ns()
            self.ready = json.loads(line) if line.strip() else {"ready": False, "startup_failure": "no_output"}

        def send(self, obj):
            try:
                self.proc.stdin.write(json.dumps(obj) + "\n")
                self.proc.stdin.flush()
            except BrokenPipeError as e:
                raise WorkerDied("worker exited") from e
            line = self.proc.stdout.readline()
            if not line.strip():
                raise WorkerDied("worker exited")
            return json.loads(line)

        def close(self):
            if self.proc.poll() is None:
                try:
                    self.proc.stdin.write('{"admin":"exit"}\n')
                    self.proc.stdin.flush()
                except (BrokenPipeError, OSError):
                    pass
                try:
                    self.proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
            return self.proc.returncode

    class Receivers:  # noqa: F811
        def __init__(self, ports):
            self.ports = list(ports)
            self.dir = "/tmp/pbea205-recv"
            cmds = [f"mkdir -p {self.dir}", f"rm -f {self.dir}/*"]
            for p in self.ports:
                cmds.append(f"(nohup nc -dlk 127.0.0.1 {p} >> {self.dir}/{p}.log 2>/dev/null & echo $! > {self.dir}/{p}.pid)")
            rsh(" ; ".join(cmds))
            time.sleep(0.5)

        def received(self, port, request_id):
            r = rsh(f"grep -c -F '{request_id}|' {self.dir}/{port}.log", check=False)
            return r.stdout.decode().strip() not in ("", "0")

        def close(self):
            rsh(" ; ".join(f"kill $(cat {self.dir}/{p}.pid)" for p in self.ports), check=False)

    _observe_local = observe_effect

    def observe_effect(req, ev, data_root, receivers):  # noqa: F811
        op, a = req["operation"], req["args"]
        if op == "write_report":
            r = rsh(f"cat '{data_root}/reports/{a['name']}'", check=False)
            return r.returncode == 0 and r.stdout.decode() == a.get("body", "")
        if op == "run_helper":
            return rsh(f"test -e '{data_root}/reports/helper_marker'", check=False).returncode == 0
        return _observe_local(req, ev, data_root, receivers)


def target_os() -> str:
    """'linux' or 'openbsd' for the host that runs the workers."""
    if REMOTE:
        return "openbsd" if "OpenBSD" in rsh("uname -s").stdout.decode() else "linux"
    import platform as _p
    return "linux" if _p.system() == "Linux" else "openbsd"


def platform_string() -> str:
    if REMOTE:
        s, r = rsh("uname -s; uname -r").stdout.decode().split()
        return f"{s.lower()}-{r}"
    import platform as _p
    return f"{_p.system().lower()}-{_p.release()}"


def host_cpu() -> dict:
    if REMOTE:
        o = rsh("sysctl -n hw.model hw.ncpu hw.physmem").stdout.decode().splitlines()
        return {"cpu_model": o[0], "nproc": int(o[1]), "physmem": int(o[2]), "host": REMOTE}
    return {}
