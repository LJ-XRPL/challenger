"""Validator process lifecycle, race-safe ephemeral port allocation, config generation, and ClusterManager."""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence, TypeVar

from .crypto import (
    KeyType,
    Keypair,
    derive_node_keypair,
    encode_seed,
    generate_seed,
    sha512_half,
)
from .rpc import RpcClient

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BIN_PATH = REPO_ROOT / "target" / "debug" / "challenger"
LOCAL_XRPLD_CFG = REPO_ROOT / "fixtures" / "xrpld.cfg"
LOCAL_MAINNET_FEATURES = REPO_ROOT / "fixtures" / "mainnet-features.txt"
AMENDMENT_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]{64})\s+(\S+)\s*$")

_PORT_LOCK = threading.Lock()
_RESERVED_PORTS: set[int] = set()

_F = TypeVar("_F", bound=type[unittest.TestCase])
_T = TypeVar("_T")


class ValidatorBinaryMissingError(FileNotFoundError):
    """Raised when xrpl-validator binary is missing or not executable in live mode."""


class ValidatorStartError(RuntimeError):
    """Raised when xrpl-validator exits prematurely or fails to become RPC-ready."""


def load_mainnet_amendments(
    cfg_path: Path = LOCAL_XRPLD_CFG,
    features_path: Path = LOCAL_MAINNET_FEATURES,
) -> list[tuple[str, str]]:
    """Load and cross-validate the 96 mainnet amendments from xrpld.cfg / mainnet-features.txt."""
    expected_names: list[str] | None = None
    if features_path.exists():
        lines = [
            ln.strip()
            for ln in features_path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        if len(lines) != 96:
            raise ValueError(
                f"Expected 96 features in {features_path}, found {len(lines)}"
            )
        expected_names = lines

    entries: list[tuple[str, str]] = []
    if cfg_path.exists():
        in_amendments = False
        for raw_line in cfg_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                in_amendments = line.lower() == "[amendments]"
                continue
            if not in_amendments:
                continue
            m = AMENDMENT_LINE_RE.match(line)
            if not m:
                raise ValueError(f"Malformed [amendments] line in {cfg_path}: {raw_line!r}")
            hex_id = m.group(1).upper()
            name = m.group(2)
            calc_hex = sha512_half(name.encode("ascii")).hex().upper()
            if hex_id != calc_hex:
                raise ValueError(
                    f"Amendment hash mismatch for {name!r}: cfg={hex_id}, computed={calc_hex}"
                )
            entries.append((hex_id, name))
    elif expected_names is not None:
        entries = [
            (sha512_half(name.encode("ascii")).hex().upper(), name)
            for name in expected_names
        ]
    else:
        raise FileNotFoundError(
            f"Neither {cfg_path} nor {features_path} exists to load amendments"
        )

    if expected_names is not None:
        cfg_names = {name for _, name in entries}
        exp_set = set(expected_names)
        if len(entries) != 96 or cfg_names != exp_set:
            missing = sorted(exp_set - cfg_names)
            extra = sorted(cfg_names - exp_set)
            raise ValueError(
                f"Amendment set mismatch (count={len(entries)}, missing={missing}, extra={extra})"
            )

    return entries


def allocate_free_ports(count: int, host: str = "127.0.0.1") -> list[int]:
    """Allocate `count` distinct ephemeral localhost TCP ports safely without TIME_WAIT."""
    if count < 0:
        raise ValueError(f"count must be >= 0, got {count}")
    if count == 0:
        return []

    sockets: list[socket.socket] = []
    ports: list[int] = []
    with _PORT_LOCK:
        try:
            for _ in range(count):
                picked: int | None = None
                for _attempt in range(64):
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    try:
                        s.bind((host, 0))
                        port = int(s.getsockname()[1])
                    except Exception:
                        s.close()
                        raise
                    if port in _RESERVED_PORTS or port in ports:
                        s.close()
                        continue
                    sockets.append(s)
                    ports.append(port)
                    picked = port
                    break
                if picked is None:
                    raise RuntimeError("Exhausted retries allocating distinct free ports")
            _RESERVED_PORTS.update(ports)
            return list(ports)
        finally:
            for s in sockets:
                try:
                    s.close()
                except OSError:
                    pass


def release_ports(ports: Iterable[int]) -> None:
    """Release previously allocated ports from the in-process reservation set."""
    with _PORT_LOCK:
        for p in ports:
            _RESERVED_PORTS.discard(int(p))


@dataclass
class ValidatorNodeConfig:
    name: str
    work_dir: Path
    rpc_port: int
    peer_port: int
    ws_port: int | None = None
    rpc_ip: str = "127.0.0.1"
    peer_ip: str = "127.0.0.1"
    validation_seed: str | None = None
    validator_token: str | None = None
    validators: list[str] = field(default_factory=list)
    ips_fixed: list[tuple[str, int]] = field(default_factory=list)
    ips: list[tuple[str, int]] = field(default_factory=list)
    amendments: list[tuple[str, str]] = field(default_factory=list)
    node_db_type: str = "bonneville"
    online_delete: int = 512
    advisory_delete: int = 0
    ssl_verify: int = 0
    peer_tls: str = "plain"
    standalone: bool = False
    start_fresh: bool = True
    quorum: int | None = None
    extra_sections: dict[str, list[str]] = field(default_factory=dict)
    raw_cfg_override: str | None = None

    @property
    def cfg_path(self) -> Path:
        return self.work_dir / "xrpld.cfg"

    @property
    def db_path(self) -> Path:
        return self.work_dir / "db"

    @property
    def node_db_path(self) -> Path:
        return self.work_dir / "db" / "nudb"

    @property
    def debug_logfile(self) -> Path:
        return self.work_dir / "debug.log"

    @property
    def rpc_url(self) -> str:
        return f"http://{self.rpc_ip}:{self.rpc_port}/"

    @property
    def peer_addr(self) -> tuple[str, int]:
        return (self.peer_ip, self.peer_port)

    def render_cfg(self) -> str:
        if self.raw_cfg_override is not None:
            return self.raw_cfg_override
        if self.validation_seed and self.validator_token:
            raise ValueError("Cannot specify both validation_seed and validator_token")

        server_entries = ["port_rpc_admin_local", "port_peer"]
        if self.ws_port is not None:
            server_entries.append("port_ws_admin_local")

        lines: list[str] = ["[server]"]
        lines.extend(server_entries)
        lines.append("")

        lines.extend(
            [
                "[port_rpc_admin_local]",
                f"port = {self.rpc_port}",
                f"ip = {self.rpc_ip}",
                f"admin = {self.rpc_ip}",
                "protocol = http",
                "",
                "[port_peer]",
                f"port = {self.peer_port}",
                f"ip = {self.peer_ip}",
                "protocol = peer",
                "",
            ]
        )

        if self.ws_port is not None:
            lines.extend(
                [
                    "[port_ws_admin_local]",
                    f"port = {self.ws_port}",
                    f"ip = {self.rpc_ip}",
                    f"admin = {self.rpc_ip}",
                    "protocol = ws",
                    "",
                ]
            )

        lines.extend(
            [
                "[node_db]",
                f"type={self.node_db_type}",
                f"path={self.node_db_path}",
                f"online_delete={self.online_delete}",
                f"advisory_delete={self.advisory_delete}",
                "",
                "[database_path]",
                str(self.db_path),
                "",
                "[debug_logfile]",
                str(self.debug_logfile),
                "",
                "[ssl_verify]",
                str(self.ssl_verify),
                "",
            ]
        )

        if "peer_tls" not in self.extra_sections:
            lines.extend(["[peer_tls]", self.peer_tls, ""])

        if self.validation_seed:
            lines.extend(["[validation_seed]", self.validation_seed, ""])
        elif self.validator_token:
            lines.extend(["[validator_token]", self.validator_token, ""])

        if self.validators:
            lines.append("[validators]")
            lines.extend(self.validators)
            lines.append("")

        if self.ips_fixed:
            lines.append("[ips_fixed]")
            for host, port in self.ips_fixed:
                lines.append(f"{host} {port}")
            lines.append("")

        if self.ips:
            lines.append("[ips]")
            for host, port in self.ips:
                lines.append(f"{host} {port}")
            lines.append("")

        if self.amendments:
            lines.append("[amendments]")
            for hex_id, name in self.amendments:
                lines.append(f"{hex_id} {name}")
            lines.append("")

        for section, body_lines in self.extra_sections.items():
            lines.append(f"[{section}]")
            lines.extend(body_lines)
            lines.append("")

        return "\n".join(lines)

    def write_cfg(self) -> Path:
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.db_path.mkdir(parents=True, exist_ok=True)
        self.node_db_path.mkdir(parents=True, exist_ok=True)
        self.cfg_path.write_text(self.render_cfg(), encoding="utf-8")
        return self.cfg_path


class ValidatorProcess:
    """Managed subprocess wrapper for a single xrpl-validator instance."""

    def __init__(
        self,
        bin_path: Path,
        config: ValidatorNodeConfig,
        *,
        keep_tmp: bool = False,
        keypair: Keypair | None = None,
        seed_b58: str | None = None,
    ) -> None:
        self.bin_path = Path(bin_path)
        self.config = config
        self.keep_tmp = keep_tmp
        self.keypair = keypair
        self.seed_b58 = seed_b58
        self.proc: subprocess.Popen[str] | None = None
        self._stdout_fh: Any = None
        self._stderr_fh: Any = None
        self._allocated_ports: list[int] = [
            p for p in (config.rpc_port, config.peer_port, config.ws_port) if p is not None
        ]
        self._cleaned = False

    @property
    def rpc(self) -> RpcClient:
        return RpcClient(self.config.rpc_url)

    def build_argv(self, extra_args: Sequence[str] = ()) -> list[str]:
        argv = [str(self.bin_path), "--conf", str(self.config.cfg_path)]
        if self.config.standalone:
            argv.append("--standalone")
        if self.config.start_fresh:
            argv.append("--start")
        if self.config.quorum is not None:
            argv.extend(["--quorum", str(self.config.quorum)])
        argv.extend(extra_args)
        return argv

    def start(
        self,
        *,
        extra_args: Sequence[str] = (),
        wait_ready: bool = True,
        timeout: float = 15.0,
    ) -> RpcClient:
        if self.proc is not None and self.proc.poll() is None:
            raise RuntimeError(f"ValidatorProcess {self.config.name} is already running")
        if not self.bin_path.is_file() or not os.access(self.bin_path, os.X_OK):
            raise ValidatorBinaryMissingError(
                f"xrpl-validator binary not found or not executable: {self.bin_path}"
            )

        self.config.write_cfg()
        stdout_path = self.config.work_dir / "stdout.log"
        stderr_path = self.config.work_dir / "stderr.log"
        self._stdout_fh = open(stdout_path, "a", encoding="utf-8", buffering=1)
        self._stderr_fh = open(stderr_path, "a", encoding="utf-8", buffering=1)
        argv = self.build_argv(extra_args)
        try:
            self.proc = subprocess.Popen(
                argv,
                cwd=str(self.config.work_dir),
                stdout=self._stdout_fh,
                stderr=self._stderr_fh,
                text=True,
                start_new_session=True,
            )
        except Exception:
            self._close_log_handles()
            raise

        client = RpcClient(self.config.rpc_url)
        if not wait_ready:
            return client

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            rc = self.proc.poll()
            if rc is not None:
                logs = self.read_logs()
                self._close_log_handles()
                raise ValidatorStartError(
                    f"Validator {self.config.name} exited early with rc={rc}.\n"
                    f"--- stderr ---\n{logs.get('stderr.log', '')}\n"
                    f"--- stdout ---\n{logs.get('stdout.log', '')}"
                )
            if RpcClient(self.config.rpc_url, timeout=1.0).is_alive(timeout=1.0):
                return client
            time.sleep(0.1)

        self.stop()
        logs = self.read_logs()
        raise ValidatorStartError(
            f"Validator {self.config.name} did not become RPC-ready within {timeout}s.\n"
            f"--- stderr ---\n{logs.get('stderr.log', '')}\n"
            f"--- stdout ---\n{logs.get('stdout.log', '')}"
        )

    def _close_log_handles(self) -> None:
        for fh_attr in ("_stdout_fh", "_stderr_fh"):
            fh = getattr(self, fh_attr, None)
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass
                setattr(self, fh_attr, None)

    def stop(self, timeout: float = 10.0) -> int | None:
        rc: int | None = None
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    rc = self.proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    rc = self.proc.wait(timeout=5.0)
            else:
                rc = self.proc.returncode
        self._close_log_handles()
        return rc

    def restart(
        self,
        *,
        start_fresh: bool = False,
        wait_ready: bool = True,
        timeout: float = 15.0,
    ) -> RpcClient:
        self.stop()
        self.config.start_fresh = start_fresh
        return self.start(wait_ready=wait_ready, timeout=timeout)

    def read_logs(self, tail_lines: int = 80) -> dict[str, str]:
        out: dict[str, str] = {}
        for fname in ("stdout.log", "stderr.log", "debug.log"):
            p = self.config.work_dir / fname
            if p.exists():
                lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
                out[fname] = "\n".join(lines[-tail_lines:])
        return out

    def cleanup(self, *, failed: bool = False) -> None:
        if self._cleaned:
            return
        self._cleaned = True
        try:
            self.stop()
        finally:
            release_ports(self._allocated_ports)
        if failed or self.keep_tmp:
            print(f"[e2e] Preserved node dir ({self.config.name}): {self.config.work_dir}")
        else:
            shutil.rmtree(self.config.work_dir, ignore_errors=True)


class ClusterManager:
    """Manages one or more xrpl-validator processes, configs, ports, and teardown."""

    def __init__(
        self,
        bin_path: Path | str | None = None,
        *,
        keep_tmp: bool | None = None,
        base_dir: Path | None = None,
        amendments_cfg: Path = LOCAL_XRPLD_CFG,
        features_txt: Path = LOCAL_MAINNET_FEATURES,
    ) -> None:
        resolved_bin = (
            bin_path
            if bin_path is not None
            else os.environ.get("XRPL_VALIDATOR_BIN") or DEFAULT_BIN_PATH
        )
        self.bin_path = Path(resolved_bin)
        if keep_tmp is None:
            self.keep_tmp = os.environ.get("XRPL_E2E_KEEP_TMP", "0") == "1"
        else:
            self.keep_tmp = keep_tmp
        self._owns_base_dir = base_dir is None
        self._base_dir: Path | None = Path(base_dir) if base_dir is not None else None
        self.amendments_cfg = Path(amendments_cfg)
        self.features_txt = Path(features_txt)
        self.nodes: list[ValidatorProcess] = []
        self._marked_failed = False

    def ensure_base_dir(self) -> Path:
        if self._base_dir is None:
            self._base_dir = Path(tempfile.mkdtemp(prefix="xrpl_e2e_"))
        else:
            self._base_dir.mkdir(parents=True, exist_ok=True)
        return self._base_dir

    @property
    def base_dir(self) -> Path:
        return self.ensure_base_dir()

    @base_dir.setter
    def base_dir(self, value: Path) -> None:
        self._base_dir = Path(value)

    def require_binary(self) -> Path:
        if os.environ.get("XRPL_E2E_DRY_RUN") == "1":
            raise unittest.SkipTest("dry-run mode")
        if not self.bin_path.is_file() or not os.access(self.bin_path, os.X_OK):
            raise ValidatorBinaryMissingError(
                f"xrpl-validator binary not found or not executable at {self.bin_path}"
            )
        return self.bin_path

    def mark_failed(self) -> None:
        self._marked_failed = True

    def _load_amendments_if_enabled(self, load_amendments: bool) -> list[tuple[str, str]]:
        if not load_amendments:
            return []
        return load_mainnet_amendments(self.amendments_cfg, self.features_txt)

    def create_node(
        self,
        name: str = "node0",
        *,
        standalone: bool = True,
        start_fresh: bool = True,
        load_amendments: bool = True,
        key_type: str | KeyType = KeyType.SECP256K1,
        validation_seed: str | None = None,
        validators: list[str] | None = None,
        ips_fixed: list[tuple[str, int]] | None = None,
        quorum: int | None = None,
        with_ws: bool = False,
        extra_sections: dict[str, list[str]] | None = None,
        raw_cfg_override: str | None = None,
    ) -> ValidatorProcess:
        kt = KeyType(key_type)
        if validation_seed is None:
            seed16 = generate_seed()
            seed_b58 = encode_seed(seed16)
        else:
            seed_b58 = validation_seed
        kp = derive_node_keypair(seed_b58, kt)

        port_count = 3 if with_ws else 2
        ports = allocate_free_ports(port_count)
        rpc_port, peer_port = ports[0], ports[1]
        ws_port = ports[2] if with_ws else None

        cfg = ValidatorNodeConfig(
            name=name,
            work_dir=self.base_dir / name,
            rpc_port=rpc_port,
            peer_port=peer_port,
            ws_port=ws_port,
            validation_seed=seed_b58,
            validators=list(validators) if validators is not None else [kp.node_public_b58],
            ips_fixed=list(ips_fixed) if ips_fixed is not None else [],
            amendments=self._load_amendments_if_enabled(load_amendments),
            standalone=standalone,
            start_fresh=start_fresh,
            quorum=quorum,
            extra_sections=dict(extra_sections) if extra_sections else {},
            raw_cfg_override=raw_cfg_override,
        )
        proc = ValidatorProcess(
            self.bin_path,
            cfg,
            keep_tmp=self.keep_tmp,
            keypair=kp,
            seed_b58=seed_b58,
        )
        self.nodes.append(proc)
        return proc

    def create_cluster(
        self,
        num_nodes: int = 5,
        *,
        unl_indices: list[int] | None = None,
        quorum: int | None = None,
        full_mesh: bool = True,
        load_amendments: bool = True,
        key_type: str | KeyType = KeyType.SECP256K1,
        extra_validators: Sequence[str] = (),
    ) -> list[ValidatorProcess]:
        if num_nodes < 1:
            raise ValueError(f"num_nodes must be >= 1, got {num_nodes}")
        kt = KeyType(key_type)
        seeds: list[str] = []
        kps: list[Keypair] = []
        for _ in range(num_nodes):
            sb58 = encode_seed(generate_seed())
            seeds.append(sb58)
            kps.append(derive_node_keypair(sb58, kt))

        indices = list(unl_indices) if unl_indices is not None else list(range(num_nodes))
        unl = [kps[i].node_public_b58 for i in indices] + list(extra_validators)

        ports = allocate_free_ports(2 * num_nodes)
        rpc_ports = [ports[2 * i] for i in range(num_nodes)]
        peer_ports = [ports[2 * i + 1] for i in range(num_nodes)]
        amendments = self._load_amendments_if_enabled(load_amendments)

        created: list[ValidatorProcess] = []
        for i in range(num_nodes):
            peers = (
                [("127.0.0.1", peer_ports[j]) for j in range(num_nodes) if j != i]
                if full_mesh
                else []
            )
            cfg = ValidatorNodeConfig(
                name=f"node{i}",
                work_dir=self.base_dir / f"node{i}",
                rpc_port=rpc_ports[i],
                peer_port=peer_ports[i],
                validation_seed=seeds[i],
                validators=list(unl),
                ips_fixed=peers,
                amendments=list(amendments),
                standalone=False,
                start_fresh=True,
                quorum=quorum,
            )
            proc = ValidatorProcess(
                self.bin_path,
                cfg,
                keep_tmp=self.keep_tmp,
                keypair=kps[i],
                seed_b58=seeds[i],
            )
            self.nodes.append(proc)
            created.append(proc)
        return created

    def start_all(self, *, wait_ready: bool = True, timeout: float = 15.0) -> list[RpcClient]:
        clients: list[RpcClient] = []
        for node in self.nodes:
            clients.append(node.start(wait_ready=wait_ready, timeout=timeout))
        return clients

    def stop_all(self, timeout: float = 10.0) -> None:
        for node in self.nodes:
            node.stop(timeout=timeout)

    def rpc(self, index: int = 0) -> RpcClient:
        return self.nodes[index].rpc

    def rpcs(self) -> list[RpcClient]:
        return [n.rpc for n in self.nodes]

    def cleanup(self, *, failed: bool = False) -> None:
        eff_failed = failed or self._marked_failed
        for node in self.nodes:
            node.cleanup(failed=eff_failed)
        if (
            not eff_failed
            and not self.keep_tmp
            and self._owns_base_dir
            and self._base_dir is not None
        ):
            shutil.rmtree(self._base_dir, ignore_errors=True)

    def __enter__(self) -> ClusterManager:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.cleanup(failed=exc_type is not None)


def e2e_test(
    *,
    tier: int,
    area: str | None = None,
    areas: Sequence[str] | None = None,
) -> Callable[[_T], _T]:
    """Decorator tagging a TestCase subclass or test method with Tier and Feature Area metadata."""
    if area is not None and areas is not None:
        raise ValueError("Specify either 'area' or 'areas', not both")
    if isinstance(areas, str):
        raise TypeError("'areas' must be a sequence of area strings, not str")

    norm_areas: tuple[str, ...] = ()
    if area is not None:
        norm_areas = (area.strip().upper(),)
    elif areas is not None:
        norm_areas = tuple(str(a).strip().upper() for a in areas if str(a).strip())

    def _decorator(obj: _T) -> _T:
        obj.TIER = tier  # type: ignore[attr-defined]
        if norm_areas:
            obj.AREAS = norm_areas  # type: ignore[attr-defined]
            obj.FEATURE_AREAS = norm_areas  # type: ignore[attr-defined]
            if area is not None:
                obj.FEATURE_AREA = area.strip().upper()  # type: ignore[attr-defined]
            elif len(norm_areas) == 1:
                obj.FEATURE_AREA = norm_areas[0]  # type: ignore[attr-defined]
        return obj

    return _decorator


class E2ELiveTestCase(unittest.TestCase):
    """Shared base class for live validator E2E tests (checks binary / dry-run, manages cleanup)."""

    def setUp(self) -> None:
        super().setUp()
        self._clusters: list[ClusterManager] = []
        ClusterManager().require_binary()

    def make_cluster(self, **kwargs: Any) -> ClusterManager:
        cm = ClusterManager(**kwargs)
        self._clusters.append(cm)
        return cm

    def _did_test_fail(self) -> bool:
        outcome = getattr(self, "_outcome", None)
        res = getattr(outcome, "result", None) if outcome is not None else None
        if res is None:
            return False
        for attr in ("errors", "failures"):
            for tc, _ in getattr(res, attr, ()):
                if tc is self or getattr(tc, "id", lambda: None)() == self.id():
                    return True
        return False

    def tearDown(self) -> None:
        failed = self._did_test_fail()
        for cm in reversed(self._clusters):
            cm.cleanup(failed=failed)
        super().tearDown()
