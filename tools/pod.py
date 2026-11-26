"""Docker sandbox for S2 smoke tests. Same API as the k8s helper it replaces (syn-task-pipeline/tools/pod.py),
so tools/s2_run.py, s2_registry.py and s2_families.py use it unchanged. "pod" here = one Docker container.

Library:

    from tools.pod import pod_session, Pod, PodError

    with pod_session("smoke", image="python:3.12-slim-bookworm", cpu=1, memory="2Gi",
                     labels={"syn-job": "s2"}) as pod:            # always removed on exit
        r = pod.exec("pip install -q numpy", timeout=600)         # network on
        r.rc, r.stdout, r.stderr, r.sec, r.truncated, r.ok, r.timed_out      # rc 124 = timeout
        pod.put("local_dir_or_file", "/work/x")                   # tar over `docker exec -i`
        pod.put_bytes(b"hello", "/work/a.txt")
        r = pod.exec("python t.py", offline=True)                 # network off (see below)
        pod.get("/work/out", "local_out")

CLI:
    python tools/pod.py setup                 create the sandbox network, print the egress-guard hint
    python tools/pod.py selftest [--concurrency N]
    python tools/pod.py create|exec|put|get|delete|list|cleanup|slots   (same as before)

Offline = the container has NO network interface, not just proxy variables:
    exec(offline=True) runs `docker network disconnect` first, then checks with `docker inspect` that the container
    is attached to no network. If that cannot be confirmed it raises PodError (it never falls back to env-only, so
    an offline result is never recorded for a container that could still reach the internet). Loopback stays up.
    A later exec(offline=False) reconnects. The switch is per container: calls of the other mode wait until the
    running ones end, so use one skill per container (s2_run.py default) to avoid waiting.

Limits (all processes on this host, under a file lock): at most MAX_PODS live containers of ours and a CPU sum
<= MAX_CPU. Environment:
    SPX_DOCKER=docker            docker CLI (rootful podman also works; rootless podman cannot disconnect networks)
    SPX_NETWORK=spx-net          user-defined bridge used while online (created by `setup`)
    SPX_MAX_CONTAINERS, SPX_MAX_CPU   defaults: min(16, cores/2), 0.75 * cores
    SPX_DOCKER_RUNTIME=runsc     optional `--runtime` (gVisor) for stronger isolation
    SPX_HTTP_PROXY / SPX_HTTPS_PROXY / SPX_NO_PROXY   proxy for the ONLINE steps, if this server needs one
    SPX_DOCKER_RUN_ARGS          extra `docker run` arguments (shell-split)
"""
from __future__ import annotations

import argparse
import atexit
import contextlib
import fcntl
import io
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

DOCKER = os.environ.get("SPX_DOCKER", "docker")
NETWORK = os.environ.get("SPX_NETWORK", "spx-net")
POD_PREFIX = os.environ.get("SPX_PREFIX", "spx")        # every container made here is named spx-<middle>-<hex>
SYN_PREFIX = POD_PREFIX
MANAGED_BY_KEY = "spx.managed-by"
MANAGED_BY_VALUE = "skill-preprocessing-export"
JOB_LABEL = "syn-job"
CPU_LABEL = "spx.cpu"
_NCPU = os.cpu_count() or 4
MAX_PODS = int(os.environ.get("SPX_MAX_CONTAINERS") or max(1, min(16, _NCPU // 2)))
MAX_CPU = float(os.environ.get("SPX_MAX_CPU") or max(2.0, _NCPU * 0.75))
DEFAULT_DEADLINE = 7200
MAX_DEADLINE = 10800
DEFAULT_IMAGE = os.environ.get("SPX_BASE_IMAGE", "python:3.12-slim-bookworm")
RUNTIME = os.environ.get("SPX_DOCKER_RUNTIME", "")
TOOLS = Path(__file__).resolve().parent
LOCK_FILE = TOOLS / ".pod_lock"
RES_FILE = TOOLS / ".pod_reservations.json"
RESERVATION_TTL = 600
# With no interface these make package tools fail at once instead of waiting for DNS timeouts.
OFFLINE_ENV = {
    "HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9",
    "http_proxy": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9",
    "ALL_PROXY": "http://127.0.0.1:9", "all_proxy": "http://127.0.0.1:9",
    "NO_PROXY": "localhost,127.0.0.1", "no_proxy": "localhost,127.0.0.1",
    "PIP_NO_INDEX": "1", "npm_config_offline": "true", "YARN_ENABLE_OFFLINE_MODE": "1",
    "UV_OFFLINE": "1", "HF_HUB_OFFLINE": "1",
}


def _online_env() -> dict:
    out = {}
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
        v = os.environ.get("SPX_" + k)
        if v:
            out[k] = out[k.lower()] = v
    return out


class PodError(RuntimeError):
    pass


class SlotTimeout(PodError):
    pass


# --------------------------------------------------------------------------- docker plumbing
def _docker() -> str:
    d = shutil.which(DOCKER)
    if not d:
        raise PodError(f"{DOCKER!r} not found on PATH (set SPX_DOCKER)")
    return d


def _d(*args: str, timeout: float = 120, check: bool = True, stdin: bytes | None = None) -> str:
    """Run one docker CLI command, return stdout. PodError with stderr on failure."""
    try:
        p = subprocess.run([_docker(), *args], capture_output=True, timeout=timeout, input=stdin)
    except subprocess.TimeoutExpired as e:
        raise PodError(f"docker {' '.join(args[:3])} timed out after {timeout:.0f}s") from e
    if check and p.returncode != 0:
        raise PodError(f"docker {' '.join(args[:4])} failed rc={p.returncode}: "
                       f"{p.stderr.decode('utf-8', 'replace').strip()[-1500:]}")
    return p.stdout.decode("utf-8", "replace")


def _mem(v: str) -> str:
    """k8s style (2Gi, 512Mi) -> docker style (2g, 512m)."""
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([KMGT])i?[bB]?\s*", str(v))
    return f"{m.group(1)}{m.group(2).lower()}" if m else str(v)


def _live() -> list[dict]:
    """Our running containers: [{name, cpu, job, image, status}]."""
    out = _d("ps", "--filter", f"label={MANAGED_BY_KEY}={MANAGED_BY_VALUE}", "--format",
             '{{.Names}}\t{{.Label "' + CPU_LABEL + '"}}\t{{.Label "' + JOB_LABEL + '"}}\t{{.Image}}\t{{.Status}}')
    rows = []
    for ln in out.splitlines():
        f = (ln.split("\t") + [""] * 5)[:5]
        try:
            cpu = float(f[1] or 0)
        except ValueError:
            cpu = 0.0
        rows.append({"name": f[0], "cpu": cpu, "job": f[2], "image": f[3], "status": f[4]})
    return rows


def usage() -> dict:
    pods = _live()
    res = _load_reservations({p["name"] for p in pods})
    return {"pods": len(pods), "cpu": round(sum(p["cpu"] for p in pods), 3),
            "reserved_pods": len(res), "reserved_cpu": round(sum(r["cpu"] for r in res.values()), 3),
            "names": sorted(p["name"] for p in pods)}


# --------------------------------------------------------------------------- slot accounting
@contextlib.contextmanager
def _locked():
    with open(LOCK_FILE, "a+") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _load_reservations(live_names: set[str]) -> dict:
    try:
        res = json.loads(RES_FILE.read_text())
    except (OSError, ValueError):
        res = {}
    now = time.time()
    return {n: r for n, r in res.items()
            if n not in live_names and _pid_alive(int(r["pid"])) and now - float(r["ts"]) < RESERVATION_TTL}


def _save_reservations(res: dict) -> None:
    tmp = RES_FILE.with_suffix(f".tmp{os.getpid()}")
    tmp.write_text(json.dumps(res))
    os.replace(tmp, RES_FILE)


def _reserve(name: str, cpu: float, timeout: float, log=None) -> None:
    """Block until one container with `cpu` fits under MAX_PODS / MAX_CPU, then reserve it."""
    if cpu > MAX_CPU:
        raise PodError(f"cpu {cpu} > MAX_CPU {MAX_CPU} (set SPX_MAX_CPU)")
    deadline = time.monotonic() + timeout
    delay, last_msg = 0.5, 0.0
    while True:
        with _locked():
            pods = _live()
            res = _load_reservations({p["name"] for p in pods})
            n = len(pods) + len(res)
            c = sum(p["cpu"] for p in pods) + sum(r["cpu"] for r in res.values())
            if n + 1 <= MAX_PODS and c + cpu <= MAX_CPU + 1e-9:
                res[name] = {"pid": os.getpid(), "cpu": cpu, "ts": time.time()}
                _save_reservations(res)
                return
        if time.monotonic() > deadline:
            raise SlotTimeout(f"no container slot within {timeout:.0f}s (live+reserved={n}/{MAX_PODS}, "
                              f"cpu={c:.2f}+{cpu}/{MAX_CPU})")
        if log and time.monotonic() - last_msg > 60:
            log(f"[pod] waiting for a slot: containers={n}/{MAX_PODS} cpu={c:.2f}/{MAX_CPU}")
            last_msg = time.monotonic()
        time.sleep(delay + secrets.randbelow(500) / 1000)
        delay = min(delay * 1.5, 3.0)


def _unreserve(name: str) -> None:
    with _locked():
        try:
            res = json.loads(RES_FILE.read_text())
        except (OSError, ValueError):
            return
        if res.pop(name, None) is not None:
            _save_reservations(res)


# --------------------------------------------------------------------------- process cleanup
_created: set[str] = set()
_created_lock = threading.Lock()
_handlers_installed = False


def _cleanup_own() -> None:
    with _created_lock:
        names = list(_created)
    for n in names:
        try:
            _delete_raw(n)
        except Exception as e:  # noqa: BLE001
            print(f"[pod] cleanup of {n} failed: {e}", file=sys.stderr)
    with _created_lock:
        _created.difference_update(names)


def _install_handlers() -> None:
    """atexit + SIGTERM/SIGHUP remove this process's containers. `kill -9` leaves them: the keep-alive command
    ends at the deadline and `--rm` removes the container then; `cleanup` removes them at once."""
    global _handlers_installed
    if _handlers_installed:
        return
    _handlers_installed = True
    atexit.register(_cleanup_own)
    if threading.current_thread() is not threading.main_thread():
        return
    for sig in (signal.SIGTERM, signal.SIGHUP):
        prev = signal.getsignal(sig)

        def handler(signum, frame, _prev=prev):
            _cleanup_own()
            if callable(_prev) and _prev not in (signal.SIG_DFL, signal.SIG_IGN):
                _prev(signum, frame)
            else:
                signal.signal(signum, signal.SIG_DFL)
                os.kill(os.getpid(), signum)

        if prev is not signal.SIG_IGN:
            signal.signal(sig, handler)


def _slug(v: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", v.lower()).strip("-")


def make_name(middle: str | None = None) -> str:
    suffix = secrets.token_hex(3)
    mid = _slug(middle or "")[: 63 - len(POD_PREFIX) - len(suffix) - 2].strip("-")
    return "-".join(x for x in (POD_PREFIX, mid, suffix) if x)


def _inspect(name: str) -> dict | None:
    """Container info, or None when it does not exist. Other docker errors raise (so a failed lookup is never
    mistaken for 'already gone')."""
    p = subprocess.run([_docker(), "inspect", "--type", "container", name], capture_output=True, timeout=120)
    if p.returncode != 0:
        err = p.stderr.decode("utf-8", "replace")
        if "No such" in err or "no such" in err:
            return None
        raise PodError(f"docker inspect {name} failed: {err.strip()[-500:]}")
    arr = json.loads(p.stdout.decode("utf-8", "replace") or "[]")
    return arr[0] if arr else None


def _is_ours(info: dict | None) -> bool:
    if not info:
        return False
    labels = (info.get("Config") or {}).get("Labels") or {}
    return info.get("Name", "").lstrip("/").startswith(POD_PREFIX) and labels.get(MANAGED_BY_KEY) == MANAGED_BY_VALUE


def _delete_raw(name: str) -> None:
    if not name.startswith(POD_PREFIX):
        raise PodError(f"refusing to delete {name!r}: not a {POD_PREFIX}* container")
    info = _inspect(name)
    if info is None:
        return
    if not _is_ours(info):
        raise PodError(f"refusing to delete {name!r}: missing label {MANAGED_BY_KEY}={MANAGED_BY_VALUE}")
    _d("rm", "-f", name, check=False, timeout=120)


def wait_gone(names, timeout: float = 120) -> list[str]:
    left = set(names)
    deadline = time.monotonic() + timeout
    while left and time.monotonic() < deadline:
        for n in list(left):
            if _inspect(n) is None:
                left.discard(n)
        if left:
            time.sleep(0.5)
    return sorted(left)


def ensure_network() -> bool:
    """Create the sandbox bridge if missing. Containers on it cannot talk to each other (icc off)."""
    if _d("network", "ls", "--filter", f"name=^{NETWORK}$", "--format", "{{.Name}}").strip() == NETWORK:
        return False
    try:
        _d("network", "create", "--driver", "bridge", "--opt", "com.docker.network.bridge.enable_icc=false",
           "--label", f"{MANAGED_BY_KEY}={MANAGED_BY_VALUE}", NETWORK)
    except PodError:
        if _d("network", "ls", "--filter", f"name=^{NETWORK}$", "--format", "{{.Name}}").strip() != NETWORK:
            raise                      # not a creation race: report it
    return True


# --------------------------------------------------------------------------- the container
@dataclass
class ExecResult:
    rc: int
    stdout: str
    stderr: str
    sec: float = 0.0
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return self.rc == 0

    @property
    def timed_out(self) -> bool:
        return self.rc == 124


@dataclass
class Pod:
    name: str
    image: str = DEFAULT_IMAGE
    cpu: float = 1.0
    memory: str = "2Gi"
    labels: dict = field(default_factory=dict)
    deadline: int = DEFAULT_DEADLINE
    env: dict = field(default_factory=dict)
    start_sec: float | None = None
    OFFLINE_ENV = OFFLINE_ENV
    _cv: threading.Condition = field(default_factory=threading.Condition, repr=False, compare=False)
    _online: bool | None = field(default=True, repr=False, compare=False)   # None = unknown, forces a switch
    _active: int = field(default=0, repr=False, compare=False)

    # ---- lifecycle
    @classmethod
    def create(cls, middle: str | None = None, *, image: str = DEFAULT_IMAGE, cpu: float = 1.0,
               memory: str = "2Gi", labels: dict | None = None, deadline: int = DEFAULT_DEADLINE,
               env: dict | None = None, slot_timeout: float = 3600, start_timeout: float = 600,
               log=None) -> "Pod":
        """Reserve a slot (blocking), start the container (pulls the image if missing). On failure the container
        is removed and PodError raised with docker's message."""
        if deadline > MAX_DEADLINE or deadline <= 0:
            raise PodError(f"deadline must be in (0, {MAX_DEADLINE}] s, got {deadline}")
        if cpu <= 0:
            raise PodError("cpu must be > 0")
        labels = {k: _slug(str(v))[:63] or "x" for k, v in (labels or {}).items()}
        if MANAGED_BY_KEY in labels or CPU_LABEL in labels:
            raise PodError(f"labels {MANAGED_BY_KEY} / {CPU_LABEL} are fixed")
        pod = cls(name=make_name(middle), image=image, cpu=float(cpu), memory=memory, labels=labels,
                  deadline=int(deadline), env=dict(env or {}))
        _install_handlers()
        ensure_network()
        _reserve(pod.name, pod.cpu, slot_timeout, log=log)
        t0 = time.monotonic()
        try:
            with _created_lock:
                _created.add(pod.name)
            _d(*pod.run_args(), timeout=start_timeout)
        except BaseException as e:
            _unreserve(pod.name)
            pod.delete()
            if isinstance(e, PodError):
                raise PodError(f"create {pod.name} ({image}) failed: {e}") from e
            raise
        _unreserve(pod.name)            # `docker ps` lists it now, so it is counted from there
        info = _inspect(pod.name)
        if not info or not (info.get("State") or {}).get("Running"):
            st = (info or {}).get("State") or {}
            pod.delete()
            raise PodError(f"container {pod.name} is not running: {st.get('Status')} exit={st.get('ExitCode')} "
                           f"{st.get('Error') or ''}")
        pod.start_sec = round(time.monotonic() - t0, 1)
        return pod

    def run_args(self) -> list[str]:
        mem = _mem(self.memory)
        a = ["run", "-d", "--rm", "--init", "--name", self.name, "--network", NETWORK,
             "--cpus", f"{self.cpu:g}", "--memory", mem, "--memory-swap", mem, "--pids-limit", "1024",
             "--security-opt", "no-new-privileges", "--cap-drop", "NET_RAW",
             "--label", f"{MANAGED_BY_KEY}={MANAGED_BY_VALUE}", "--label", f"{CPU_LABEL}={self.cpu:g}"]
        for k, v in self.labels.items():
            a += ["--label", f"{k}={v}"]
        for k, v in self.env.items():
            a += ["-e", f"{k}={v}"]
        if RUNTIME:
            a += ["--runtime", RUNTIME]
        a += shlex.split(os.environ.get("SPX_DOCKER_RUN_ARGS", ""))
        # keep-alive that ends by itself at the deadline (then --rm removes the container)
        return a + [self.image, "sh", "-c", f"trap 'exit 0' TERM INT; sleep {self.deadline} & wait"]

    def delete(self, wait: bool = False) -> None:
        try:
            _delete_raw(self.name)
        finally:
            with _created_lock:
                _created.discard(self.name)
        if wait:
            wait_gone([self.name])

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.delete()

    # ---- network switch
    def networks(self) -> list[str]:
        info = _inspect(self.name)
        if info is None:
            raise PodError(f"container {self.name} is gone")
        return sorted(((info.get("NetworkSettings") or {}).get("Networks") or {}).keys())

    def _set_online(self, on: bool) -> None:
        if on:
            if NETWORK not in self.networks():
                _d("network", "connect", NETWORK, self.name)
            return
        for net in self.networks():
            _d("network", "disconnect", net, self.name, check=False)
        left = self.networks()
        if left:
            raise PodError(f"[{self.name}] could not go offline: still attached to {left}")

    @contextlib.contextmanager
    def _mode(self, offline: bool):
        want_online = not offline
        with self._cv:
            while self._online != want_online and self._active > 0:
                self._cv.wait()
            if self._online != want_online:
                self._online = None                # unknown until the switch is confirmed
                self._set_online(want_online)      # raises -> the command is not run
                self._online = want_online
            elif offline and self.networks():      # re-check every time: another process may have reconnected it
                self._online = None
                raise PodError(f"[{self.name}] expected to be offline but a network is attached")
            self._active += 1
        try:
            yield
        finally:
            with self._cv:
                self._active -= 1
                self._cv.notify_all()

    # ---- exec
    def _argv(self, inner: list[str], stdin: bool, user: str | None = None) -> list[str]:
        argv = [_docker(), "exec"]
        if stdin:
            argv.append("-i")
        if user:
            argv += ["-u", user]
        return argv + [self.name, *inner]

    def exec(self, cmd: str, *, timeout: float = 600, env: dict | None = None, cwd: str | None = None,
             stdin: bytes | None = None, max_output: int = 8 << 20, user: str | None = None,
             attempts: int = 1, offline: bool = False) -> ExecResult:
        """Run `bash -lc cmd` in the container. rc 124 = timeout (the in-container process is killed too).
        stdout/stderr keep the last `max_output` bytes each. `attempts` > 1 retries docker-level failures
        (idempotent commands only). offline=True: the container is detached from every network first (verified,
        PodError if not) and OFFLINE_ENV is set."""
        env = {**(OFFLINE_ENV if offline else _online_env()), **(env or {})}
        pre = "".join(f"export {k}={shlex.quote(str(v))}; " for k, v in env.items())
        if cwd:
            pre += f"cd {shlex.quote(cwd)} && "
        inner = ["timeout", "-k", "10", str(max(1, int(timeout))), "bash", "-lc", pre + cmd]
        res = ExecResult(1, "", "")
        with self._mode(offline):
            for attempt in range(1, attempts + 1):
                res = self._run(self._argv(inner, stdin is not None, user), stdin, timeout + 30, max_output)
                transient = res.rc != 0 and not res.stdout and (
                    "Error response from daemon" in res.stderr[:500] or "docker timed out" in res.stderr)
                if not transient or attempt == attempts:
                    break
                time.sleep(2)
        return res

    @staticmethod
    def _run(argv, stdin: bytes | None, timeout: float, max_output: int) -> ExecResult:
        t0 = time.monotonic()
        with tempfile.TemporaryFile() as fo, tempfile.TemporaryFile() as fe:
            proc = subprocess.Popen(argv, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                                    stdout=fo, stderr=fe, start_new_session=True)
            if stdin is not None:      # feed stdin from a thread so a stuck container cannot block us
                def feed():
                    try:
                        proc.stdin.write(stdin)
                        proc.stdin.close()
                    except (BrokenPipeError, OSError, ValueError):
                        pass
                threading.Thread(target=feed, daemon=True).start()
            try:
                rc = proc.wait(timeout=timeout)
                extra = ""
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                rc, extra = 124, f"\n[pod] docker timed out after {timeout:.0f}s"
            truncated = False
            outs = []
            for f in (fo, fe):
                size = f.seek(0, 2)
                if size > max_output:
                    truncated = True
                    f.seek(size - max_output)
                else:
                    f.seek(0)
                outs.append(f.read().decode("utf-8", "replace"))
        return ExecResult(rc, outs[0], outs[1] + extra, round(time.monotonic() - t0, 2), truncated)

    def check(self, cmd: str, **kw) -> str:
        r = self.exec(cmd, **kw)
        if r.rc != 0:
            raise PodError(f"[{self.name}] rc={r.rc}: {cmd[:200]!r}\n{r.stderr[-2000:]}\n{r.stdout[-2000:]}")
        return r.stdout

    # ---- files (tar over the exec stream; works with the network off)
    def put_tar(self, archive: bytes, remote_dir: str, timeout: float = 900) -> None:
        q = shlex.quote(remote_dir)
        argv = self._argv(["sh", "-c", f"mkdir -p {q} && tar -xf - --no-same-owner -C {q}"], True)
        r = self._run(argv, archive, timeout, 1 << 20)
        if r.rc != 0:
            raise PodError(f"[{self.name}] put into {remote_dir} failed rc={r.rc}: {r.stderr[-2000:]}")

    def put(self, local: str | Path, remote: str) -> None:
        """Copy a local file to the remote path, or a local directory's contents into the remote dir."""
        local = Path(local)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            if local.is_dir():
                for child in sorted(local.iterdir()):
                    tar.add(child, arcname=child.name)
                target = remote
            elif local.is_file():
                tar.add(local, arcname=PurePosixPath(remote).name)
                target = str(PurePosixPath(remote).parent)
            else:
                raise FileNotFoundError(local)
        self.put_tar(buf.getvalue(), target)

    def put_bytes(self, data: bytes | str, remote: str, mode: int = 0o644) -> None:
        if isinstance(data, str):
            data = data.encode()
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            info = tarfile.TarInfo(PurePosixPath(remote).name)
            info.size, info.mode, info.mtime = len(data), mode, int(time.time())
            tar.addfile(info, io.BytesIO(data))
        self.put_tar(buf.getvalue(), str(PurePosixPath(remote).parent))

    def get(self, remote: str, local: str | Path, timeout: float = 1800) -> list[str]:
        """Copy a remote file to `local` (a file path), or a remote dir's contents into `local` (dir).
        Members the safe 'data' filter rejects are skipped and returned."""
        local = Path(local)
        q = shlex.quote(remote)
        script = (f"if [ -d {q} ]; then echo D >&2; tar -cf - -C {q} .; "
                  f"elif [ -f {q} ]; then echo F >&2; tar -cf - -C $(dirname {q}) $(basename {q}); "
                  f"else echo 'no such path: '{q} >&2; exit 2; fi")
        argv = self._argv(["sh", "-c", script], False)
        with tempfile.TemporaryFile() as fo:
            proc = subprocess.Popen(argv, stdout=fo, stderr=subprocess.PIPE, start_new_session=True)
            try:
                _, err = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise PodError(f"[{self.name}] get {remote} timed out")
            err = err.decode("utf-8", "replace")
            if proc.returncode != 0:
                raise PodError(f"[{self.name}] get {remote} failed rc={proc.returncode}: {err[-2000:]}")
            kind = err.lstrip()[:1]
            fo.seek(0)
            skipped = []
            with tarfile.open(fileobj=fo, mode="r") as tar:
                if kind == "F":
                    m = tar.next()
                    f = tar.extractfile(m) if m else None
                    if f is None:
                        raise PodError(f"[{self.name}] {remote} is not a regular file")
                    local.parent.mkdir(parents=True, exist_ok=True)
                    with open(local, "wb") as out:
                        shutil.copyfileobj(f, out)
                    return []
                local.mkdir(parents=True, exist_ok=True)
                for m in tar:
                    try:
                        tar.extract(m, local, filter="data")
                    except (tarfile.FilterError, OSError) as e:
                        skipped.append(f"{m.name}: {e}")
            return skipped

    def get_bytes(self, remote: str, timeout: float = 600) -> bytes:
        p = subprocess.run(self._argv(["cat", remote], False), capture_output=True, timeout=timeout)
        if p.returncode != 0:
            raise PodError(f"[{self.name}] cat {remote} failed: {p.stderr[-1000:]!r}")
        return p.stdout


@contextlib.contextmanager
def pod_session(middle: str | None = None, **kw):
    """`with pod_session("name", image=..., cpu=..., labels={"syn-job": ...}) as pod:` — always removed."""
    pod = Pod.create(middle, **kw)
    try:
        yield pod
    finally:
        pod.delete()


def attach(name: str) -> Pod:
    """A Pod handle for an existing container of ours (CLI / other processes)."""
    info = _inspect(name)
    if not _is_ours(info):
        raise PodError(f"{name} is not one of our containers")
    labels = (info.get("Config") or {}).get("Labels") or {}
    pod = Pod(name=name, image=(info.get("Config") or {}).get("Image", ""), cpu=float(labels.get(CPU_LABEL) or 0),
              labels={k: v for k, v in labels.items() if k not in (MANAGED_BY_KEY, CPU_LABEL)})
    pod._online = bool((info.get("NetworkSettings") or {}).get("Networks"))
    return pod


def list_ours(job: str | None = None, all_states: bool = True) -> list[dict]:
    args = ["ps", "--filter", f"label={MANAGED_BY_KEY}={MANAGED_BY_VALUE}"]
    if all_states:
        args.insert(1, "-a")
    if job:
        args += ["--filter", f"label={JOB_LABEL}={_slug(job)}"]
    out = _d(*args, "--format", '{{.Names}}\t{{.Status}}\t{{.Label "' + CPU_LABEL + '"}}\t{{.Label "' + JOB_LABEL
             + '"}}\t{{.Image}}')
    rows = []
    for ln in out.splitlines():
        f = (ln.split("\t") + [""] * 5)[:5]
        if f[0].startswith(POD_PREFIX):
            rows.append({"name": f[0], "status": f[1], "cpu": f[2], "job": f[3], "image": f[4]})
    return rows


def cleanup(job: str | None = None, wait: bool = True) -> list[str]:
    """Remove ONLY containers with our label AND our name prefix (optionally one job)."""
    names = [p["name"] for p in list_ours(job)]
    for n in names:
        _delete_raw(n)
    if wait and names:
        wait_gone(names)
    return names


# --------------------------------------------------------------------------- self tests
_PROBE = ("python3 -c 'import socket,sys\n"
          "ok=[]\n"
          "try:\n"
          "    socket.getaddrinfo(\"pypi.org\", 443); ok.append(\"dns\")\n"
          "except OSError as e:\n"
          "    print(\"blocked dns\", type(e).__name__, file=sys.stderr)\n"
          "for host in ((\"1.1.1.1\",443),(\"pypi.org\",443)):\n"
          "    try:\n"
          "        socket.create_connection(host, timeout=5).close(); ok.append(host[0])\n"
          "    except OSError as e:\n"
          "        print(\"blocked\", host[0], type(e).__name__, file=sys.stderr)\n"
          "print(\"NET \" + \",\".join(ok) if ok else \"NONET\")'")


def _selftest_basic(image: str) -> dict:
    t0 = time.monotonic()
    with pod_session("selftest", image=image, cpu=0.5, memory="512Mi", labels={JOB_LABEL: "selftest"}) as pod:
        out = {"container": pod.name, "image": image, "start_sec": pod.start_sec}
        r = pod.exec("python3 -c 'print(1+1)'", timeout=60)
        assert r.rc == 0 and r.stdout.strip() == "2", r
        r = pod.exec("echo err >&2; exit 3", timeout=30)
        assert r.rc == 3 and "err" in r.stderr, r
        r = pod.exec("sleep 30", timeout=3)
        assert r.rc == 124, r
        r = pod.exec("head -c 20000000 /dev/zero | tr '\\0' a", timeout=120, max_output=1 << 20)
        assert r.truncated and len(r.stdout) == 1 << 20, (r.rc, len(r.stdout))
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "src").mkdir()
            (d / "src" / "a.txt").write_text("hello pod\n")
            (d / "src" / "sub").mkdir()
            (d / "src" / "sub" / "b.bin").write_bytes(os.urandom(300_000))
            pod.put(d / "src" / "a.txt", "/work/one/a.txt")
            pod.put(d / "src", "/work/tree")
            pod.put_bytes("x=1\n", "/work/one/x.py")
            assert pod.exec("cat /work/one/a.txt").stdout == "hello pod\n"
            pod.get("/work/one/a.txt", d / "back_a.txt")
            assert (d / "back_a.txt").read_text() == "hello pod\n"
            pod.get("/work/tree", d / "back_tree")
            assert (d / "back_tree" / "sub" / "b.bin").read_bytes() == (d / "src" / "sub" / "b.bin").read_bytes()
            assert pod.get_bytes("/work/one/x.py") == b"x=1\n"
        out["exec_put_get"] = "ok"
        r = pod.exec(_PROBE, timeout=40)
        out["net_online"] = r.stdout.strip()
        r = pod.exec("pip install -q --no-cache-dir six && python3 -c 'import six; print(six.__version__)'", timeout=300)
        out["pip_install_online"] = r.rc == 0
        # offline: no interface. Raw sockets, DNS and pip must fail; what was installed must still import;
        # loopback must still work; files can still be copied in.
        r = pod.exec(_PROBE, timeout=40, offline=True)
        out["networks_offline"] = pod.networks()
        out["net_offline"] = r.stdout.strip()
        r2 = pod.exec("python3 -c 'import six; print(\"IMPORT_OK\")'; pip download -q --no-deps -d /tmp/dl idna; "
                      "echo pip_rc=$?", timeout=120, offline=True)
        out["import_offline"] = "IMPORT_OK" in r2.stdout
        out["pip_offline_blocked"] = "pip_rc=0" not in r2.stdout
        r3 = pod.exec("python3 -m http.server 8765 --bind 127.0.0.1 >/dev/null 2>&1 & sleep 1; python3 -c "
                      "'import urllib.request as u; print(u.urlopen(\"http://127.0.0.1:8765\", timeout=5).status)'",
                      timeout=60, offline=True, env={"NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"})
        out["loopback_offline"] = r3.stdout.strip() == "200"
        pod.put_bytes("y=2\n", "/work/one/y.py")
        out["put_offline"] = pod.get_bytes("/work/one/y.py") == b"y=2\n"
        r = pod.exec(_PROBE, timeout=40)
        out["net_back_online"] = r.stdout.strip()
        assert out["net_offline"] == "NONET" and not out["networks_offline"], out     # no TCP and no DNS
        assert out["net_back_online"].startswith("NET") or not out["net_online"].startswith("NET"), out
        assert out["import_offline"] and out["pip_offline_blocked"] and out["loopback_offline"], out
    out["online_ok"] = out["net_online"].startswith("NET") and out["pip_install_online"]
    out["total_sec"] = round(time.monotonic() - t0, 1)
    out["left_after"] = [p["name"] for p in list_ours("selftest")]
    return out


def _stress_worker(n: int, cpu: float, hold: float, job: str) -> None:
    def one(i):
        t0 = time.time()
        try:
            with pod_session(f"stress-{i}", image=DEFAULT_IMAGE, cpu=cpu, memory="256Mi",
                             labels={JOB_LABEL: job}, slot_timeout=900) as pod:
                t1, start = time.time(), pod.start_sec
                pod.exec("true", timeout=30)
                time.sleep(hold)
            print(json.dumps({"i": i, "pid": os.getpid(), "ok": True, "wait_sec": round(t1 - t0, 1),
                              "start_sec": start}), flush=True)
        except Exception as e:  # noqa: BLE001
            print(json.dumps({"i": i, "pid": os.getpid(), "ok": False, "err": str(e)[:300]}), flush=True)
    ts = [threading.Thread(target=one, args=(i,)) for i in range(n)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()


def _selftest_concurrency(total: int, procs: int, cpu: float, hold: float) -> dict:
    job = f"stress-{secrets.token_hex(2)}"
    per = [total // procs + (1 if i < total % procs else 0) for i in range(procs)]
    ps = [subprocess.Popen([sys.executable, __file__, "_stress", str(k), str(cpu), str(hold), job],
                           stdout=subprocess.PIPE, text=True) for k in per]
    peak_n, peak_cpu, samples = 0, 0.0, 0
    t0 = time.monotonic()
    while any(p.poll() is None for p in ps):
        pods = _live()
        n, c = len(pods), sum(p["cpu"] for p in pods)
        peak_n, peak_cpu, samples = max(peak_n, n), max(peak_cpu, c), samples + 1
        time.sleep(0.3)
    results = [json.loads(line) for p in ps for line in p.stdout.read().splitlines() if line.startswith("{")]
    left = [p["name"] for p in list_ours(job)]
    return {"job": job, "requests": total, "procs": procs, "cpu_each": cpu, "hold_sec": hold,
            "ok": sum(r["ok"] for r in results), "failed": [r for r in results if not r["ok"]],
            "max_wait_sec": max((r.get("wait_sec", 0) for r in results), default=0),
            "max_start_sec": max((r.get("start_sec") or 0 for r in results), default=0),
            "peak_live": peak_n, "peak_cpu_sum": round(peak_cpu, 2), "samples": samples,
            "wall_sec": round(time.monotonic() - t0, 1), "leftover": left,
            "limits_ok": peak_n <= MAX_PODS and peak_cpu <= MAX_CPU + 1e-9}


EGRESS_HINT = """Sandbox network '{net}' is ready (containers on it cannot reach each other).

While ONLINE (package install), a container can still reach whatever this host can route to: the LAN, services
that listen on 0.0.0.0 of this host, and a cloud metadata address. Skill code is untrusted, so:
  1. Bind the LLM server to 127.0.0.1 (containers cannot reach the host's loopback).
  2. Optionally block private ranges for the sandbox subnet (root): `sudo docker/egress_guard.sh {net}`
The smoke checks themselves always run with the network detached.
"""


# --------------------------------------------------------------------------- CLI
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("setup")
    c = sub.add_parser("create")
    c.add_argument("--name", default=None, help="middle part of the container name")
    c.add_argument("--image", default=DEFAULT_IMAGE)
    c.add_argument("--cpu", type=float, default=1.0)
    c.add_argument("--memory", default="2Gi")
    c.add_argument("--label", action="append", default=[], help="k=v (e.g. syn-job=s2)")
    c.add_argument("--deadline", type=int, default=DEFAULT_DEADLINE)
    e = sub.add_parser("exec")
    e.add_argument("name")
    e.add_argument("command")
    e.add_argument("--timeout", type=float, default=600)
    e.add_argument("--offline", action="store_true", help="detach the network first (stays detached)")
    for nm in ("put", "get"):
        x = sub.add_parser(nm)
        x.add_argument("name")
        x.add_argument("src")
        x.add_argument("dst")
    d = sub.add_parser("delete")
    d.add_argument("names", nargs="+")
    lst = sub.add_parser("list")
    lst.add_argument("--job", default=None)
    cl = sub.add_parser("cleanup")
    cl.add_argument("--job", default=None)
    cl.add_argument("--yes", action="store_true")
    sub.add_parser("slots")
    st = sub.add_parser("selftest")
    st.add_argument("--image", default=DEFAULT_IMAGE)
    st.add_argument("--concurrency", type=int, default=0, help="also run N parallel creates")
    st.add_argument("--procs", type=int, default=2)
    st.add_argument("--cpu", type=float, default=0.5)
    st.add_argument("--hold", type=float, default=10)
    w = sub.add_parser("_stress")
    w.add_argument("n", type=int)
    w.add_argument("cpu", type=float)
    w.add_argument("hold", type=float)
    w.add_argument("job")
    a = ap.parse_args(argv)

    if a.cmd == "setup":
        print(_d("version", "--format", "client {{.Client.Version}} / server {{.Server.Version}}").strip())
        made = ensure_network()
        print(("created" if made else "exists") + f": network {NETWORK}")
        print(EGRESS_HINT.format(net=NETWORK))
        print(json.dumps({"max_containers": MAX_PODS, "max_cpu": MAX_CPU, "runtime": RUNTIME or "default"}))
    elif a.cmd == "create":
        labels = dict(kv.split("=", 1) for kv in a.label)
        pod = Pod.create(a.name, image=a.image, cpu=a.cpu, memory=a.memory, labels=labels, deadline=a.deadline,
                         log=lambda m: print(m, file=sys.stderr))
        with _created_lock:
            _created.discard(pod.name)       # CLI-created containers outlive the CLI process
        print(pod.name)
        print(f"start_sec={pod.start_sec}", file=sys.stderr)
    elif a.cmd == "exec":
        r = attach(a.name).exec(a.command, timeout=a.timeout, offline=a.offline)
        sys.stdout.write(r.stdout)
        sys.stderr.write(r.stderr)
        return r.rc
    elif a.cmd == "put":
        attach(a.name).put(a.src, a.dst)
    elif a.cmd == "get":
        for s in attach(a.name).get(a.src, a.dst):
            print("skipped:", s, file=sys.stderr)
    elif a.cmd == "delete":
        for n in a.names:
            _delete_raw(n)
            print("deleted", n)
    elif a.cmd == "list":
        pods = list_ours(a.job)
        for p in pods:
            print(f"{p['name']:50s} {p['status']:22s} cpu={p['cpu']:<5s} job={p['job'] or '-'} {p['image']}")
        print(f"{len(pods)} containers")
    elif a.cmd == "cleanup":
        pods = list_ours(a.job)
        for p in pods:
            print(p["name"], p["status"])
        if not a.yes:
            print(f"{len(pods)} containers would be removed (add --yes)")
        else:
            print(f"removed {len(cleanup(a.job))} containers")
    elif a.cmd == "slots":
        print(json.dumps({**usage(), "max_pods": MAX_PODS, "max_cpu": MAX_CPU}, indent=1))
    elif a.cmd == "selftest":
        rep = _selftest_basic(a.image)
        print(json.dumps(rep), flush=True)
        if not rep["online_ok"]:
            print("WARNING: the container could not reach the internet while online (proxy needed? "
                  "see SPX_HTTP_PROXY). Package installs will fail.", file=sys.stderr)
        if rep["left_after"]:
            return 1
        if a.concurrency:
            rep = _selftest_concurrency(a.concurrency, a.procs, a.cpu, a.hold)
            print(json.dumps(rep), flush=True)
            if not rep["limits_ok"] or rep["leftover"] or rep["failed"]:
                return 1
    elif a.cmd == "_stress":
        _stress_worker(a.n, a.cpu, a.hold, a.job)
    return 0


if __name__ == "__main__":
    sys.exit(main())
