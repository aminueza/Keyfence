from __future__ import annotations

import contextlib
import fnmatch
import http.client
import json
import os
import re
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from .config import Config
from .hooks import find_executable, find_script, missing_script, resolve_command
from .ignore import IgnoreList
from .importer import env_values
from .vault import DEFAULT_DIR, Vault

ADDON_PATH = Path(__file__).parent / "addon.py"
PROBE_HOST = "keyfence.invalid"
PROBE_URL = f"http://{PROBE_HOST}/"
CONFDIR = Path(os.environ["MITMPROXY_CONFDIR"]) if os.environ.get("MITMPROXY_CONFDIR") else None
CA_CERT = (CONFDIR or Path.home() / ".mitmproxy") / "mitmproxy-ca-cert.pem"
ENV_VAULT_VAR = "KEYFENCE_ENV_VAULT"
PROXY_ENV_VARS = ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy")
NO_PROXY_ENV_VARS = ("NO_PROXY", "no_proxy")
LOOPBACK_BYPASS = ("localhost", "127.0.0.1", "::1")
BUNDLE_ENV_VARS = ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "CARGO_HTTP_CAINFO")
CA_ENV_VARS = ("NODE_EXTRA_CA_CERTS", *BUNDLE_ENV_VARS)
BUNDLE_NAME = "ca-bundle.pem"
BUNDLE_MODE = 0o644
CERT_MARK = "-----BEGIN CERTIFICATE-----"
SYSTEM_CA_PATHS = (
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/ssl/cert.pem",
    "/usr/local/share/certs/ca-root-nss.crt",
    "/etc/ssl/certs/ca-bundle.crt",
)
LOG_ARGS = ("--set", "termlog_verbosity=warn", "--set", "flow_detail=0")
DEFAULT_PORT = 8888


def mitmdump_path() -> str:
    return find_script("mitmdump", find_executable) or "mitmdump"


def listen_args(port: int, local: str | None) -> list[str]:
    if local is None:
        return ["--listen-host", "127.0.0.1", "--listen-port", str(port)]
    spec = "local" if local in ("", "*") else f"local:{local}"
    return ["--mode", f"regular@127.0.0.1:{port}", "--mode", spec]


def host_regex(pattern: str) -> str:
    body = "".join(".*" if ch in "*?[]" else re.escape(ch) for ch in pattern)
    return f"^(?:.*\\.)?{body}(?::[0-9]+)?\\Z"


def allow_hosts_args(config: Config) -> list[str]:
    if config.intercept_all_hosts:
        return []
    args: list[str] = []
    for pattern in dict.fromkeys([*config.hosts, PROBE_HOST]):
        args += ["--allow-hosts", host_regex(pattern)]
    return args


def tcp_timeout_args(config: Config) -> list[str]:
    return ["--set", f"tcp_timeout={config.proxy_tcp_timeout}"]


def proxy_command(port: int, addon: Path = ADDON_PATH, extra: Sequence[str] = (),
                  local: str | None = None, confdir: Path | None = CONFDIR) -> list[str]:
    return [
        mitmdump_path(), *LOG_ARGS,
        "-s", str(addon),
        *listen_args(port, local),
        "--set", "block_global=false",
        *(["--set", f"confdir={confdir}"] if confdir else []),
        *extra,
    ]


def port_open(port: int, host: str = "127.0.0.1") -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def pick_port(preferred: int = DEFAULT_PORT) -> int:
    return free_port() if port_open(preferred) else preferred


def probe(port: int, host: str = "127.0.0.1", timeout: float = 1.0) -> dict | None:
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", PROBE_URL, headers={"Host": PROBE_HOST})
        resp = conn.getresponse()
        try:
            body = json.loads(resp.read().decode("utf-8", "replace"))
        finally:
            resp.close()
        if resp.status == 200 and isinstance(body, dict) and "keyfence" in body:
            return body
        return None
    except (OSError, ValueError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def addon_live(port: int, host: str = "127.0.0.1", timeout: float = 1.0) -> bool:
    return probe(port, host, timeout) is not None


MISSING, NOT_UP, NOT_LIVE = "missing", "not-up", "not-live"


class ProxyError(RuntimeError):
    def __init__(self, stage: str, message: str):
        super().__init__(message)
        self.stage = stage
        self.message = message


def stop_proxy(proxy: subprocess.Popen) -> None:
    if proxy.poll() is None:
        proxy.terminate()
        try:
            proxy.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proxy.kill()


def start_proxy(port: int, env: Mapping[str, str], log, timeout: float = 20.0,
                ca_cert: Path = CA_CERT, local: str | None = None,
                extra: Sequence[str] = ()) -> subprocess.Popen:
    group = ({"start_new_session": True} if os.name == "posix"
             else {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP})
    try:
        proxy = subprocess.Popen(resolve_command(proxy_command(port, local=local, extra=extra)), env=env,
                                 stdout=log, stderr=subprocess.STDOUT, **group)
    except FileNotFoundError:
        raise ProxyError(MISSING, missing_script("mitmdump")) from None
    try:
        if not wait_for(lambda: proxy.poll() is None and port_open(port) and ca_cert.exists(), timeout):
            raise ProxyError(NOT_UP, f"keyfence proxy did not come up on port {port} within {timeout:.0f}s")
        if not wait_for(lambda: proxy.poll() is None and addon_live(port), timeout):
            raise ProxyError(NOT_LIVE, f"mitmdump is listening on port {port} but the keyfence addon is not answering")
    except BaseException:
        stop_proxy(proxy)
        raise
    return proxy


def wait_for(predicate: Callable[[], bool], timeout: float, interval: float = 0.1) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


GIT_SCHANNEL_KEY = "http.schannelUseSSLCAInfo"


def with_git_config(env: dict[str, str], key: str, value: str) -> dict[str, str]:
    try:
        count = max(int(env.get("GIT_CONFIG_COUNT", "0")), 0)
    except ValueError:
        count = 0
    env[f"GIT_CONFIG_KEY_{count}"] = key
    env[f"GIT_CONFIG_VALUE_{count}"] = value
    env["GIT_CONFIG_COUNT"] = str(count + 1)
    return env


class BundleError(RuntimeError):
    pass


def bundle_path(home: Path | None = None) -> Path:
    return (home or DEFAULT_DIR) / BUNDLE_NAME


def _holds_cert(path: Path) -> bool:
    try:
        return path.is_file() and CERT_MARK in path.read_text(errors="replace")
    except OSError:
        return False


def root_sources(exclude: Sequence[Path] = ()) -> list[tuple[Path, str]]:
    candidates: list[tuple[Path, str]] = []
    try:
        import certifi
        candidates.append((Path(certifi.where()), "certifi"))
    except Exception:
        pass
    cafile = ssl.get_default_verify_paths().cafile
    if cafile:
        candidates.append((Path(cafile), "the OpenSSL default"))
    candidates.extend((Path(name), "a system path") for name in SYSTEM_CA_PATHS)
    return [(path, kind) for path, kind in candidates if path not in exclude and _holds_cert(path)]


def system_roots(exclude: Sequence[Path] = ()) -> tuple[Path, str]:
    found = root_sources(exclude)
    if found:
        return found[0]
    raise BundleError(
        f"no system trust store to put in the bundle: certifi is not importable, OpenSSL points at no cafile, "
        f"and none of {', '.join(SYSTEM_CA_PATHS)} holds a certificate. A bundle with only the mitmproxy CA would "
        "reject every public certificate, so the bundle was not written and the command was not started"
    )


def _same_file(path: Path, content: str) -> bool:
    try:
        return path.read_text(errors="replace") == content
    except OSError:
        return False


def ensure_bundle(ca_cert: Path, home: Path | None = None) -> tuple[Path, str]:
    path = bundle_path(home)
    roots, kind = system_roots((ca_cert, path))
    try:
        system = roots.read_text(errors="replace")
        ca = ca_cert.read_text(errors="replace")
    except OSError as exc:
        raise BundleError(f"the bundle could not be read ({exc}); {ca_cert} and {roots} must both exist") from None
    if CERT_MARK not in ca:
        raise BundleError(f"{ca_cert} holds no certificate, so the bundle would add nothing to the system roots")
    content = f"{system.rstrip()}\n{ca.rstrip()}\n"
    if _same_file(path, content):
        return path, f"{roots} ({kind}) plus {ca_cert}"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, BUNDLE_MODE)
    with os.fdopen(fd, "w") as handle:
        handle.write(content)
        if hasattr(os, "fchmod"):
            os.fchmod(handle.fileno(), BUNDLE_MODE)
        else:
            os.chmod(path, BUNDLE_MODE)
    return path, f"{roots} ({kind}) plus {ca_cert}"


def with_loopback(value: str) -> str:
    entries = [entry.strip() for entry in value.split(",") if entry.strip()]
    listed = {entry.lower() for entry in entries}
    entries += [name for name in LOOPBACK_BYPASS if name not in listed]
    return ",".join(entries)


def loopback_monitored(config: Config) -> bool:
    if config.intercept_all_hosts:
        return True
    if any(config.host_matches(name) for name in LOOPBACK_BYPASS):
        return True
    spellings = (*LOOPBACK_BYPASS, "[::1]")
    for pattern in config.hosts:
        text = pattern.strip().lower()
        if any(text == name or text.endswith("." + name) or fnmatch.fnmatch(name, text)
               for name in spellings):
            return True
    return False


def child_env(base: Mapping[str, str], port: int, ca_cert: Path, bundle: Path,
              windows: bool = os.name == "nt", bypass_loopback: bool = True) -> dict[str, str]:
    env = dict(base)
    proxy_url = f"http://127.0.0.1:{port}"
    for name in PROXY_ENV_VARS:
        env[name] = proxy_url
    for name in BUNDLE_ENV_VARS:
        env[name] = str(bundle)
    env["NODE_EXTRA_CA_CERTS"] = str(ca_cert)
    if bypass_loopback:
        upper = (base.get("NO_PROXY") or "").strip()
        lower = (base.get("no_proxy") or "").strip()
        if upper and lower:
            env["NO_PROXY"] = with_loopback(upper)
            env["no_proxy"] = with_loopback(lower)
        else:
            merged = with_loopback(upper or lower)
            env["NO_PROXY"] = merged
            env["no_proxy"] = merged
    if windows:
        with_git_config(env, GIT_SCHANNEL_KEY, "true")
    return env


ENV_VAULT_DIR = "env"
STALE_AFTER = 60.0
RECORD_NOTICES = {
    "audit": "every request in full, secrets included, in clear text",
    "block": "every blocked request as the command sent it, secrets included, in clear text",
}


def record_notice(record: Path) -> str | None:
    try:
        mode = Config.load().mode
    except Exception:
        return None
    holds = RECORD_NOTICES.get(mode)
    if holds is None:
        return None
    return f"keyfence: mode is {mode}, so {record} will hold {holds} (file mode 0600)"


def sweep_stale_env_vaults(directory: Path, max_age: float = STALE_AFTER) -> int:
    if not directory.is_dir():
        return 0
    cutoff = time.time() - max_age
    removed = 0
    for path in directory.glob("keyfence-env-*"):
        try:
            if path.stat().st_mtime < cutoff:
                path.unlink()
                removed += 1
        except OSError:
            continue
    return removed


def build_env_vault(environ: Mapping[str, str], everything: bool = False,
                    config: Config | None = None) -> Vault:
    main = Vault()
    main.ensure_saved()
    ignore = config.ignore_list(main) if config else IgnoreList()
    directory = DEFAULT_DIR / ENV_VAULT_DIR
    directory.mkdir(parents=True, exist_ok=True)
    sweep_stale_env_vaults(directory)
    fd, name = tempfile.mkstemp(prefix="keyfence-env-", suffix=".json", dir=directory)
    os.close(fd)
    path = Path(name)
    path.unlink()
    env_vault = Vault(path=path, salt=main.salt)
    env_vault.add_many(env_values(environ, main.min_length, everything, ignore))
    return env_vault


def _run_foreground(command: Sequence[str], env: Mapping[str, str]) -> int:
    def defer(_signum, _frame):
        pass

    previous = None
    try:
        if signal.getsignal(signal.SIGINT) != signal.SIG_IGN:
            previous = signal.signal(signal.SIGINT, defer)
    except (ValueError, OSError):
        previous = None
    try:
        return subprocess.call(command, env=env)
    finally:
        if previous is not None:
            signal.signal(signal.SIGINT, previous)


class _Termination(SystemExit):
    pass


SENTINEL_CODE = (
    "import os, signal\n"
    "def seen(signum, frame):\n"
    "    os.write(1, bytes([signum]))\n"
    "for signum in (signal.SIGTERM, signal.SIGHUP):\n"
    "    signal.signal(signum, seen)\n"
    "signal.signal(signal.SIGINT, signal.SIG_IGN)\n"
    "os.write(1, b'\\0')\n"
    "while os.read(0, 1):\n"
    "    pass\n"
)
SENTINEL_START_TIMEOUT = 5.0
GROUP_SIGNAL_WINDOW = 0.25


class _Sentinel:
    def __init__(self, proc: subprocess.Popen):
        self.proc = proc
        self.fd = proc.stdout.fileno()
        self.reported = bytearray()

    @classmethod
    def start(cls) -> _Sentinel | None:
        if os.name != "posix":
            return None
        try:
            proc = subprocess.Popen([sys.executable, "-I", "-S", "-c", SENTINEL_CODE], bufsize=0,
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        except Exception:
            return None
        sentinel = cls(proc)
        if sentinel.read(SENTINEL_START_TIMEOUT) != b"\0":
            sentinel.stop()
            return None
        return sentinel

    def read(self, timeout: float) -> bytes:
        try:
            if not select.select([self.fd], [], [], timeout)[0]:
                return b""
            return os.read(self.fd, 64)
        except (OSError, ValueError):
            return b""

    def saw(self, signum: int) -> bool:
        deadline = time.monotonic() + GROUP_SIGNAL_WINDOW
        mark = bytes([signum])
        while mark not in self.reported:
            chunk = self.read(max(deadline - time.monotonic(), 0))
            if not chunk:
                return False
            self.reported += chunk
        del self.reported[self.reported.index(mark)]
        return True

    def stop(self) -> None:
        with contextlib.suppress(OSError):
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        with contextlib.suppress(OSError):
            self.proc.stdout.close()


class _TerminationWatch:
    def __init__(self) -> None:
        self.received: list[int] = []
        self.late: list[int] = []
        self.child: subprocess.Popen | None = None
        self.sentinel: _Sentinel | None = None
        self.spawning = False

    def check(self) -> None:
        if self.received:
            raise _Termination(self.received[0])

    def handle(self, signum: int, _frame) -> None:
        first = not self.received
        if first:
            self.received.append(128 + signum)
        if self.spawning:
            self.late.append(signum)
        elif self.child is None:
            if first:
                raise _Termination(self.received[0])
        else:
            self.deliver(signum, self.child)

    def deliver(self, signum: int, child: subprocess.Popen) -> None:
        if self.sentinel is not None and self.sentinel.saw(signum):
            return
        with contextlib.suppress(OSError):
            child.send_signal(signum)

    def run_command(self, command: Sequence[str], env: Mapping[str, str]) -> int:
        self.sentinel = _Sentinel.start()
        try:
            self.spawning = True
            try:
                child = subprocess.Popen(command, env=env)
            finally:
                self.spawning = False
            try:
                self.child = child
                for signum in self.late:
                    with contextlib.suppress(OSError):
                        child.send_signal(signum)
                    if self.sentinel is not None:
                        self.sentinel.saw(signum)
                self.late.clear()
                return child.wait()
            except BaseException:
                child.kill()
                child.wait()
                raise
        finally:
            self.child = None
            if self.sentinel is not None:
                self.sentinel.stop()
                self.sentinel = None


_active_watch: _TerminationWatch | None = None


def _run_foreground(command: Sequence[str], env: Mapping[str, str]) -> int:
    def defer(_signum, _frame):
        pass

    previous = None
    try:
        if signal.getsignal(signal.SIGINT) != signal.SIG_IGN:
            previous = signal.signal(signal.SIGINT, defer)
    except (ValueError, OSError):
        previous = None
    try:
        if _active_watch is None:
            return subprocess.call(command, env=env)
        return _active_watch.run_command(command, env)
    finally:
        if previous is not None:
            signal.signal(signal.SIGINT, previous)


@contextlib.contextmanager
def _stop_on_termination_signals():
    global _active_watch
    numbers = (signal.SIGTERM, signal.SIGHUP) if os.name == "posix" else ()
    watch = _TerminationWatch()
    previous: dict[signal.Signals, object] = {}
    for signum in numbers:
        if signal.getsignal(signum) == signal.SIG_IGN:
            continue
        with contextlib.suppress(ValueError, OSError):
            previous[signum] = signal.signal(signum, watch.handle)
    _active_watch = watch
    try:
        yield watch
    finally:
        _active_watch = None
        for signum, handler in previous.items():
            with contextlib.suppress(ValueError, OSError):
                signal.signal(signum, handler)


def run(command: Sequence[str], port: int | None = None, everything: bool = False,
        timeout: float = 20.0, ca_cert: Path = CA_CERT, local: str | None = None,
        record: Path | None = None, linger: float = 0.0) -> int:
    if port is None:
        port = pick_port()
        if port != DEFAULT_PORT:
            print(f"keyfence: port {DEFAULT_PORT} is busy, using {port}", file=sys.stderr, flush=True)
    elif port_open(port):
        print(f"Port {port} is already in use. Pick another one with -p.")
        return 1
    try:
        config = Config.load()
    except ValueError as exc:
        print(f"error: {exc}")
        return 1
    if record:
        notice = record_notice(record)
        if notice:
            print(notice, file=sys.stderr, flush=True)
        try:
            record.parent.mkdir(parents=True, exist_ok=True)
            record_fd = os.open(record, os.O_CREAT | os.O_WRONLY, 0o600)
        except OSError as exc:
            print(f"error: cannot write the record file {record}: {exc.strerror or exc}")
            return 1
        try:
            with contextlib.suppress(OSError):
                if hasattr(os, "fchmod"):
                    os.fchmod(record_fd, 0o600)
                else:
                    os.chmod(record, 0o600)
        finally:
            os.close(record_fd)
        extra_record = ["-w", str(record)]
    else:
        extra_record = []
    env_vault = build_env_vault(os.environ, everything, config)
    proxy_env = dict(os.environ, **{ENV_VAULT_VAR: str(env_vault.path)})
    DEFAULT_DIR.mkdir(parents=True, exist_ok=True)
    proxy_log_path = DEFAULT_DIR / "proxy.log"
    proxy_fd = os.open(proxy_log_path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
    proxy_log = os.fdopen(proxy_fd, "a")
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(proxy_log.fileno(), 0o600)
        else:
            os.chmod(proxy_log_path, 0o600)
    except OSError as exc:
        print(f"keyfence: could not make {proxy_log_path} private: {exc}", file=sys.stderr, flush=True)
    if local == "":
        local = Path(command[0]).name
    extra = allow_hosts_args(config) + tcp_timeout_args(config)
    extra += extra_record
    proxy = None
    try:
        with _stop_on_termination_signals() as termination:
            try:
                proxy = start_proxy(port, proxy_env, proxy_log, timeout, ca_cert, local, extra)
                termination.check()
                try:
                    bundle, _ = ensure_bundle(ca_cert)
                except BundleError as exc:
                    print(exc)
                    return 1
                try:
                    resolved = resolve_command(command)
                except FileNotFoundError as exc:
                    print(f"keyfence: {exc}", file=sys.stderr)
                    return 127
                termination.check()
                code = _run_foreground(resolved, child_env(os.environ, port, ca_cert, bundle,
                                                           bypass_loopback=not loopback_monitored(config)))
                if code < 0 and os.name == "posix":
                    code = 128 - code
                if linger > 0 and not termination.received and proxy.poll() is None:
                    print(f"keyfence: command exited, keeping the proxy up for {linger:.0f}s", flush=True)
                    try:
                        time.sleep(linger)
                    except KeyboardInterrupt:
                        pass
                return code
            finally:
                if proxy is not None:
                    stop_proxy(proxy)
                proxy_log.close()
                env_vault.remove_files()
    except ProxyError as exc:
        if exc.stage == MISSING:
            print(exc.message)
        else:
            print(f"{exc.message}, so the command was not started; see {DEFAULT_DIR / 'proxy.log'}")
        return 1
    except _Termination as exc:
        return int(exc.code)
