#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
scan.py - Điều phối quét YARA tự động từ Kali (self-hosted runner) tới các endpoint qua SSH.

Luồng cho mỗi endpoint:
  kiểm tra kết nối + YARA -> gửi file rule (gộp thành MỘT file) -> quét lần lượt từng vị trí
  -> ghi kết quả vào log -> xóa file rule tạm trên endpoint (kể cả khi lỗi).

Cách dùng:
  python3 scan.py [-e all|ten1,ten2] [-r ten_ruleset] [-l ten_profile_vi_tri] [--check]

Thư mục cấu hình (tính từ vị trí script):  ../endpoints  ../scan-config  ../scan-log

Mã thoát:
  0   xong (có match vẫn là 0)
  1   có ít nhất một endpoint lỗi
  2   lỗi cấu hình / tham số (chưa kết nối tới endpoint nào)
  130 bị ngắt (job bị hủy hoặc hết thời gian)
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath

try:
    import yaml
except ImportError:
    sys.exit("Thiếu PyYAML. Cài bằng: sudo apt install python3-yaml")

# --------------------------------------------------------------------------- hằng số
BASE = Path(__file__).resolve().parent.parent
ENDPOINTS_DIR = BASE / "endpoints"
CONFIG_DIR = BASE / "scan-config"
LOG_DIR = BASE / "scan-log"
KNOWN_HOSTS = ENDPOINTS_DIR / "known_hosts"

TZ = timezone(timedelta(hours=7))        # giờ Việt Nam (không có giờ mùa hè)
SKIP_LARGER = 50 * 1024 * 1024           # bỏ qua file lớn hơn 50 MB khi quét thư mục
MAX_RULES_BYTES = 32 * 1024 * 1024       # giới hạn tổng dung lượng rule gửi đi
MAX_PRINT_MATCHES = 2000                 # số dòng match tối đa in ra log cho mỗi vị trí
RULE_EXT = {".yar", ".yara"}

CONNECT_TIMEOUT = 10                     # giây
PROBE_TIMEOUT = 60
SFTP_TIMEOUT = 300
SCAN_TIMEOUT = 30 * 60                   # tối đa cho MỘT vị trí quét

EXIT_NOTFOUND = 3                        # quy ước: vị trí quét không tồn tại trên endpoint
EXIT_CANNOT_RUN = 9                      # quy ước (Windows): không chạy được yara

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,254}$")
USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")
LINUX_BIN_RE = re.compile(r"^/[A-Za-z0-9_./+-]+$")
WIN_BIN_RE = re.compile(r"^[A-Za-z]:\\[\w .()+,\\-]+$")
LINUX_LOC_RE = re.compile(r"^/[^\x00-\x1f\x7f]*$")
WIN_LOC_RE = re.compile(r'^[A-Za-z]:\\[^\x00-\x1f\x7f<>:"/|?*\u2018\u2019\u201a\u201b]*$')
CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
INCLUDE_RE = re.compile(rb'(?m)^[ \t]*include[ \t]+"')
COMPILE_ERR_RE = re.compile(r"yar\(\d+\)|syntax error", re.I)       # lỗi nạp rule (file tạm luôn kết thúc bằng .yar)
RULE_LINE_RE = re.compile(r"yar\((\d+)\)")
MATCH_LINE_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*) (.+)$")      # dòng kết quả của yara: "tên_rule đường_dẫn"

EP_REQUIRED = ("os", "host", "user", "key", "yara_bin")
EP_OPTIONAL = ("port", "description")
OS_NAMES = ("linux", "windows")


class ConfigError(Exception):
    """Lỗi cấu hình hoặc tham số: dừng trước khi kết nối tới bất kỳ endpoint nào."""


class EndpointError(Exception):
    """Lỗi làm hỏng cả lượt quét của một endpoint (kết nối, YARA, rule...)."""


class RemoteTimeout(Exception):
    pass


# --------------------------------------------------------------------------- kiểu dữ liệu
@dataclass
class Endpoint:
    name: str
    os_name: str
    host: str
    port: int
    user: str
    key: Path
    yara_bin: str
    description: str = ""


@dataclass
class LocResult:
    path: str
    status: str                      # CLEAN | MATCH | NOTFOUND | ERROR
    matches: list = field(default_factory=list)   # [(rule, path)]
    unreadable: int = 0
    samples: list = field(default_factory=list)
    note: str = ""


@dataclass
class EpResult:
    name: str
    status: str = "ERROR"            # CLEAN | MATCH | ERROR | SKIPPED
    matches: int = 0


@dataclass
class Plan:
    endpoints: list
    locations: dict
    profile: str
    ruleset: str
    rules_dir: Path
    rule_files: list                 # [(đường dẫn tương đối, Path)]
    commit: str


@dataclass
class Bundle:
    path: Path
    files: int
    size: int
    sha12: str
    starts: list = field(default_factory=list)     # [(dòng bắt đầu trong file gộp, đường dẫn rule gốc)]

    def locate(self, line_no: int) -> str:
        best = None
        for start, rel in self.starts:
            if start <= line_no:
                best = (start, rel)
        return f"{best[1]}: dòng {line_no - best[0]}" if best else f"dòng {line_no}"


# --------------------------------------------------------------------------- tiện ích
def clean(text, limit: int = 500) -> str:
    """Thay ký tự điều khiển (dữ liệu từ endpoint không đáng tin) và cắt ngắn."""
    s = CTRL_RE.sub("?", str(text))
    return s if len(s) <= limit else s[:limit] + "…"


def now() -> datetime:
    return datetime.now(TZ)


def fmt_time(dt_: datetime) -> str:
    return dt_.strftime("%d/%m/%Y %H:%M:%S") + " (UTC+07:00)"


def fmt_size(n: int) -> str:
    return f"{n / 1024:.1f} KB" if n < 1024 * 1024 else f"{n / 1024 / 1024:.1f} MB"


def msg_lines(text: str) -> list:
    """Các dòng có nội dung của stderr/stdout, bỏ phần CLIXML do PowerShell sinh ra."""
    out = []
    for line in text.splitlines():
        s = line.strip()
        if s and not s.startswith(("#< CLIXML", "<Objs")):
            out.append(clean(s, 300))
    return out


def first_line(*texts: str) -> str:
    for t in texts:
        lines = msg_lines(t)
        if lines:
            return lines[0]
    return ""


def ps_quote(s: str) -> str:
    """Chuỗi PowerShell nháy đơn (nháy đơn bên trong được nhân đôi)."""
    return "'" + s.replace("'", "''") + "'"


class Log:
    def __init__(self, fh):
        self.fh = fh

    def w(self, text: str = "") -> None:
        self.fh.write(text + "\n")
        self.fh.flush()                    # ghi ngay để job chết giữa chừng vẫn còn kết quả

    def close(self) -> None:
        self.fh.close()


def create_log(started: datetime, n: int):
    """Tên: ngày_tháng_năm_giờ_phút_giây_yara_scaned_số-endpoint.log, quyền 640."""
    if not os.access(LOG_DIR, os.W_OK):
        raise ConfigError("thư mục scan-log không tồn tại hoặc không ghi được")
    base = started.strftime("%d_%m_%Y_%H_%M_%S") + f"_yara_scaned_{n}"
    for i in range(1, 100):
        path = LOG_DIR / (base + ("" if i == 1 else f"_{i}") + ".log")
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        except FileExistsError:
            continue
        return Log(os.fdopen(fd, "w", encoding="utf-8")), path
    raise ConfigError("không tạo được file log")


# --------------------------------------------------------------------------- đọc cấu hình
def load_yaml(path: Path):
    if not path.is_file():
        raise ConfigError(f"không tìm thấy file cấu hình {path.name}")
    try:
        with path.open("r", encoding="utf-8") as f:
            return yaml.safe_load(f)
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        where = f" (dòng {mark.line + 1})" if mark else ""
        raise ConfigError(f"{path.name}: lỗi cú pháp YAML{where}") from e


def load_endpoints() -> dict:
    data = load_yaml(ENDPOINTS_DIR / "endpoints.yml")
    if not isinstance(data, dict) or not data:
        raise ConfigError("endpoints.yml: phải là danh sách endpoint, không được để trống")
    result = {}
    for raw_name, cfg in data.items():
        name = str(raw_name)
        where = f"endpoints.yml [{clean(name, 40)}]"
        if not NAME_RE.match(name):
            raise ConfigError(f"{where}: tên endpoint chỉ gồm chữ, số, '.', '_', '-'")
        if not isinstance(cfg, dict):
            raise ConfigError(f"{where}: nội dung phải là các cặp 'khóa: giá trị'")
        unknown = set(cfg) - set(EP_REQUIRED) - set(EP_OPTIONAL)
        if unknown:
            raise ConfigError(f"{where}: trường không hợp lệ: {', '.join(sorted(map(str, unknown)))}")
        missing = [k for k in EP_REQUIRED if k not in cfg]
        if missing:
            raise ConfigError(f"{where}: thiếu trường: {', '.join(missing)}")

        os_name = str(cfg["os"]).lower()
        if os_name not in OS_NAMES:
            raise ConfigError(f"{where}: 'os' phải là linux hoặc windows")
        host = str(cfg["host"])
        if not HOST_RE.match(host):
            raise ConfigError(f"{where}: 'host' không hợp lệ")
        port = cfg.get("port", 22)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ConfigError(f"{where}: 'port' phải là số từ 1 đến 65535")
        user = str(cfg["user"])
        if not USER_RE.match(user):
            raise ConfigError(f"{where}: 'user' không hợp lệ")
        yara_bin = str(cfg["yara_bin"])
        if os_name == "linux" and not LINUX_BIN_RE.match(yara_bin):
            raise ConfigError(f"{where}: 'yara_bin' phải là đường dẫn tuyệt đối kiểu Linux")
        if os_name == "windows" and not WIN_BIN_RE.match(yara_bin):
            raise ConfigError(f"{where}: 'yara_bin' phải là đường dẫn kiểu C:\\...\\yara64.exe")

        key = Path(str(cfg["key"]))
        if not key.is_absolute():
            key = ENDPOINTS_DIR / key
        result[name] = Endpoint(
            name=name, os_name=os_name, host=host, port=port, user=user, key=key,
            yara_bin=yara_bin, description=clean(cfg.get("description") or "", 200).strip(),
        )
    return result


def check_key_file(ep: Endpoint) -> None:
    """Chỉ kiểm tra khóa của các endpoint được chọn."""
    where = f"endpoint [{ep.name}]"
    try:
        key = ep.key.resolve(strict=True)
        st = key.stat()
    except OSError:
        raise ConfigError(f"{where}: không tìm thấy file khóa SSH") from None
    if not key.is_file():
        raise ConfigError(f"{where}: 'key' không phải là file")
    if st.st_uid != os.getuid():
        raise ConfigError(f"{where}: file khóa phải thuộc về user đang chạy script")
    if st.st_mode & 0o077:
        raise ConfigError(f"{where}: quyền file khóa quá rộng (cần chmod 600)")
    ep.key = key


def validate_location(os_name: str, profile: str, value) -> str:
    where = f"locations.yml [{os_name}/{profile}]"
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where}: mỗi vị trí phải là một chuỗi đường dẫn")
    p = value.strip()
    if os_name == "linux":
        if not LINUX_LOC_RE.match(p):
            raise ConfigError(f"{where}: đường dẫn Linux phải tuyệt đối (bắt đầu bằng '/')")
        return p.rstrip("/") or "/"
    if not WIN_LOC_RE.match(p):
        raise ConfigError(f"{where}: đường dẫn Windows phải dạng C:\\... (không chứa < > : \" / | ? *)")
    return p.rstrip("\\") if len(p) > 3 else p


def load_locations(os_in_use: set) -> dict:
    data = load_yaml(CONFIG_DIR / "locations.yml")
    if not isinstance(data, dict):
        raise ConfigError("locations.yml: phải có các mục 'linux' và 'windows'")
    unknown = set(map(str, data)) - set(OS_NAMES)
    if unknown:
        raise ConfigError(f"locations.yml: mục không hợp lệ: {', '.join(sorted(unknown))}")
    result = {}
    for os_name in OS_NAMES:
        section = data.get(os_name)
        if section is None:
            if os_name in os_in_use:
                raise ConfigError(f"locations.yml: thiếu mục '{os_name}' (đang có endpoint dùng OS này)")
            result[os_name] = {}
            continue
        if not isinstance(section, dict) or "default" not in section:
            raise ConfigError(f"locations.yml [{os_name}]: phải gồm các profile và có profile 'default'")
        profiles = {}
        for pname, paths in section.items():
            pname = str(pname)
            if not NAME_RE.match(pname):
                raise ConfigError(f"locations.yml [{os_name}]: tên profile '{clean(pname, 40)}' không hợp lệ")
            if not isinstance(paths, list) or not paths:
                raise ConfigError(f"locations.yml [{os_name}/{pname}]: phải là danh sách vị trí, không được trống")
            profiles[pname] = [validate_location(os_name, pname, p) for p in paths]
        result[os_name] = profiles
    return result


def load_rulesets() -> tuple:
    data = load_yaml(CONFIG_DIR / "rulesets.yml")
    if not isinstance(data, dict):
        raise ConfigError("rulesets.yml: sai cấu trúc")
    unknown = set(map(str, data)) - {"rules_dir", "rulesets"}
    if unknown:
        raise ConfigError(f"rulesets.yml: trường không hợp lệ: {', '.join(sorted(unknown))}")
    rules_dir = data.get("rules_dir")
    if not isinstance(rules_dir, str) or not os.path.isabs(rules_dir):
        raise ConfigError("rulesets.yml: 'rules_dir' phải là đường dẫn tuyệt đối")
    rd = Path(rules_dir)
    if not rd.is_dir():
        raise ConfigError("rulesets.yml: thư mục 'rules_dir' không tồn tại")
    rulesets = data.get("rulesets")
    if not isinstance(rulesets, dict) or not rulesets:
        raise ConfigError("rulesets.yml: thiếu mục 'rulesets'")
    clean_sets = {}
    for name, entries in rulesets.items():
        name = str(name)
        if not NAME_RE.match(name):
            raise ConfigError(f"rulesets.yml: tên ruleset '{clean(name, 40)}' không hợp lệ")
        if not isinstance(entries, list) or not entries or not all(isinstance(e, str) and e.strip() for e in entries):
            raise ConfigError(f"rulesets.yml [{name}]: phải là danh sách đường dẫn file/thư mục rule")
        clean_sets[name] = [e.strip() for e in entries]
    return rd, clean_sets


def collect_rules(rules_dir: Path, entries: list, ruleset: str) -> list:
    """Đường dẫn file -> lấy file đó; thư mục -> lấy mọi .yar/.yara bên trong (đệ quy)."""
    root = rules_dir.resolve()
    found = {}

    def inside(p: Path) -> bool:
        return p == root or root in p.parents

    def add(path: Path) -> None:
        real = path.resolve()
        if not inside(real):
            raise ConfigError(f"ruleset '{ruleset}': có file rule trỏ ra ngoài rules_dir (symlink)")
        if not real.is_file():
            return
        rel = real.relative_to(root).as_posix()
        if CTRL_RE.search(rel):
            raise ConfigError(f"ruleset '{ruleset}': tên file rule chứa ký tự điều khiển")
        found.setdefault(real, rel)

    for entry in entries:
        rel = PurePosixPath(entry)
        if rel.is_absolute() or ".." in rel.parts:
            raise ConfigError(f"ruleset '{ruleset}': '{clean(entry, 80)}' phải là đường dẫn tương đối, không chứa '..'")
        target = root / rel.as_posix()
        if not target.exists():
            raise ConfigError(f"ruleset '{ruleset}': không tìm thấy '{clean(entry, 80)}' trong rules_dir")
        if not inside(target.resolve()):
            raise ConfigError(f"ruleset '{ruleset}': '{clean(entry, 80)}' trỏ ra ngoài rules_dir")
        if target.is_dir():
            for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
                dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))   # bỏ .git, .github...
                for fn in sorted(filenames):
                    if Path(fn).suffix.lower() in RULE_EXT:
                        add(Path(dirpath) / fn)
        else:
            add(target)
    if not found:
        raise ConfigError(f"ruleset '{ruleset}': không có file rule (.yar/.yara) nào")
    return sorted(((rel, real) for real, rel in found.items()))


def git_commit(rules_dir: Path) -> str:
    try:
        r = subprocess.run(["git", "-C", str(rules_dir), "rev-parse", "--short=7", "HEAD"],
                           capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
        c = r.stdout.strip()
        return c if r.returncode == 0 and c else "không rõ"
    except (OSError, subprocess.SubprocessError):
        return "không rõ"


def build_bundle(rule_files: list, tmpdir: Path) -> Bundle:
    """Gộp mọi file rule thành MỘT file duy nhất để gửi sang endpoint."""
    parts, total, starts, line_no = [], 0, [], 1
    for rel, path in rule_files:
        data = path.read_bytes()
        if INCLUDE_RE.search(data):
            raise ConfigError(f"file rule '{clean(rel, 80)}' dùng 'include': chưa hỗ trợ vì rule được gộp thành một file")
        parts.append(f"// ===== {rel} =====\n".encode() + data.rstrip(b"\r\n") + b"\n\n")
        starts.append((line_no, rel))
        line_no += parts[-1].count(b"\n")
        total += len(parts[-1])
        if total > MAX_RULES_BYTES:
            raise ConfigError(f"tổng dung lượng rule vượt quá {fmt_size(MAX_RULES_BYTES)}")
    blob = b"".join(parts)
    path = tmpdir / "rules.yar"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(blob)
    if any(c in str(path) for c in '"\\\n'):
        raise ConfigError("đường dẫn thư mục tạm chứa ký tự không hợp lệ")
    return Bundle(path, len(rule_files), len(blob), hashlib.sha256(blob).hexdigest()[:12], starts)


# --------------------------------------------------------------------------- chọn đối tượng quét
def select_endpoints(arg: str, all_eps: dict) -> list:
    arg = arg.strip()
    if arg == "all":
        return list(all_eps.values())
    names = []
    for tok in arg.split(","):
        tok = tok.strip()
        if not tok:
            continue
        if tok == "all":
            raise ConfigError("'all' không dùng chung với tên endpoint khác")
        if not NAME_RE.match(tok):
            raise ConfigError(f"tên endpoint '{clean(tok, 40)}' không hợp lệ")
        if tok not in all_eps:
            raise ConfigError(f"endpoint '{tok}' không có trong endpoints.yml")
        if tok not in names:
            names.append(tok)
    if not names:
        raise ConfigError("chưa chọn endpoint nào")
    return [all_eps[n] for n in names]


def prepare(args) -> Plan:
    for tool in ("ssh", "sftp"):
        if not shutil.which(tool):
            raise ConfigError(f"không tìm thấy lệnh '{tool}' trên Kali (sudo apt install openssh-client)")
    if not KNOWN_HOSTS.is_file():
        raise ConfigError("không tìm thấy endpoints/known_hosts")
    for label, value in (("ruleset", args.ruleset), ("locations", args.locations)):
        if not NAME_RE.match(value):
            raise ConfigError(f"tên {label} '{clean(value, 40)}' không hợp lệ")

    all_eps = load_endpoints()
    locations = load_locations({e.os_name for e in all_eps.values()})
    rules_dir, rulesets = load_rulesets()
    selected = select_endpoints(args.endpoints, all_eps)
    for ep in selected:
        check_key_file(ep)

    if args.ruleset not in rulesets:
        raise ConfigError(f"ruleset '{args.ruleset}' không có trong rulesets.yml")
    if not any(args.locations in locations[o] for o in OS_NAMES):
        raise ConfigError(f"profile vị trí '{args.locations}' không có trong locations.yml")

    rule_files = collect_rules(rules_dir, rulesets[args.ruleset], args.ruleset)
    return Plan(selected, locations, args.locations, args.ruleset, rules_dir, rule_files, git_commit(rules_dir))


# --------------------------------------------------------------------------- SSH / SFTP
def ssh_opts(ep: Endpoint) -> list:
    return [
        "-i", str(ep.key),
        "-o", f"UserKnownHostsFile={KNOWN_HOSTS}",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "BatchMode=yes",
        "-o", "PreferredAuthentications=publickey",
        "-o", "PasswordAuthentication=no",
        "-o", "IdentitiesOnly=yes",
        "-o", f"ConnectTimeout={CONNECT_TIMEOUT}",
        "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=4",
        "-o", "LogLevel=ERROR",
    ]


def run_cmd(cmd: list, timeout: int, stdin_text: str | None = None):
    kwargs = {"input": stdin_text.encode("utf-8")} if stdin_text is not None else {"stdin": subprocess.DEVNULL}
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, **kwargs)
    except subprocess.TimeoutExpired as e:
        raise RemoteTimeout(f"quá {timeout} giây") from e
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def ssh_exec(ep: Endpoint, remote_cmd: str, timeout: int):
    cmd = ["ssh", "-T", "-p", str(ep.port), *ssh_opts(ep), f"{ep.user}@{ep.host}", remote_cmd]
    return run_cmd(cmd, timeout)


def sftp_batch(ep: Endpoint, commands: list, timeout: int):
    cmd = ["sftp", "-q", "-b", "-", "-P", str(ep.port), *ssh_opts(ep), f"{ep.user}@{ep.host}"]
    return run_cmd(cmd, timeout, stdin_text="\n".join(commands) + "\n")


# --------------------------------------------------------------------------- dựng lệnh chạy trên endpoint
def build_remote(ep: Endpoint, yara_args: list, check_path: str | None = None) -> str:
    """Lệnh chạy YARA trên endpoint. Nếu có check_path: thoát mã 3 khi đường dẫn không tồn tại."""
    if ep.os_name == "linux":
        prefix = f"test -e {shlex.quote(check_path)} || exit {EXIT_NOTFOUND}; " if check_path else ""
        sudo = [] if ep.user == "root" else ["sudo", "-n"]
        return prefix + shlex.join(sudo + [ep.yara_bin] + yara_args)

    # Windows: PowerShell -EncodedCommand để không phụ thuộc shell mặc định (cmd hay PowerShell)
    lines = ["Set-Location -LiteralPath $HOME"]
    if check_path:
        lines.append(f"if (-not (Test-Path -LiteralPath {ps_quote(check_path)})) {{ exit {EXIT_NOTFOUND} }}")
    lines.append("& " + ps_quote(ep.yara_bin) + " " + " ".join(ps_quote(a) for a in yara_args))
    lines.append(f"if ($null -eq $LASTEXITCODE) {{ exit {EXIT_CANNOT_RUN} }}")
    lines.append("exit $LASTEXITCODE")
    script = ("$ErrorActionPreference='Stop'\n$ProgressPreference='SilentlyContinue'\ntry {\n"
              + "\n".join(lines) + f"\n}} catch {{ exit {EXIT_CANNOT_RUN} }}\n")
    enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return f"powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand {enc}"


YARA_FLAGS = ["-N", "-z", str(SKIP_LARGER)]    # cần YARA >= 4.2; probe dùng đúng các cờ này để kiểm tra


def probe(ep: Endpoint) -> str:
    rc, out, err = ssh_exec(ep, build_remote(ep, YARA_FLAGS + ["--version"]), PROBE_TIMEOUT)
    if rc == 255:
        raise EndpointError("không kết nối được SSH: " + (first_line(err) or "không rõ lý do"))
    if rc != 0:
        raise EndpointError(f"không chạy được YARA (mã {rc}): " + (first_line(err, out) or "không có thông báo")
                            + " | kiểm tra yara_bin, sudoers và phiên bản YARA (cần hỗ trợ -N và -z)")
    return clean(first_line(out) or "không rõ phiên bản", 40)


def upload(ep: Endpoint, bundle: Bundle, remote_name: str) -> None:
    rc, _, err = sftp_batch(ep, [f'put "{bundle.path}" "{remote_name}"'], SFTP_TIMEOUT)
    if rc != 0:
        raise EndpointError("không gửi được file rule: " + (first_line(err) or f"mã {rc}"))


def scan_location(ep: Endpoint, remote_name: str, loc: str, bundle: Bundle) -> LocResult:
    args = ["-r", "-N", "-w", "-z", str(SKIP_LARGER), remote_name, loc]
    try:
        rc, out, err = ssh_exec(ep, build_remote(ep, args, check_path=loc), SCAN_TIMEOUT)
    except RemoteTimeout:
        return LocResult(loc, "ERROR", note=f"quá {SCAN_TIMEOUT // 60} phút, đã dừng")
    if rc == 255:
        raise EndpointError("mất kết nối SSH: " + (first_line(err) or "không rõ lý do"))
    if rc == EXIT_NOTFOUND:
        return LocResult(loc, "NOTFOUND")

    errs = msg_lines(err)
    if COMPILE_ERR_RE.search(err):
        shown = [RULE_LINE_RE.sub(lambda m: f"{m.group(0)} [= {bundle.locate(int(m.group(1)))}]", e) for e in errs[:3]]
        raise EndpointError("rule không nạp được trên endpoint: " + " | ".join(shown))

    res = LocResult(loc, "CLEAN")
    for line in out.split("\n"):
        line = line.rstrip("\r")
        if not line.strip():
            continue
        m = MATCH_LINE_RE.match(line)
        if m:
            res.matches.append((m.group(1), clean(m.group(2), 500)))
        elif res.matches:
            # Dòng không có dạng "tên_rule đường_dẫn": thường là phần tiếp theo của một tên file
            # có chứa ký tự xuống dòng -> gộp vào kết quả trước, không tạo thêm match giả.
            rule, path = res.matches[-1]
            res.matches[-1] = (rule, clean(path + "?" + line, 500))
        else:
            res.matches.append(("?", clean(line, 500)))
    for e in errs:
        if e.lower().startswith("error scanning"):
            res.unreadable += 1
            if len(res.samples) < 3:
                res.samples.append(e[:200])

    if rc != 0:
        other = [e for e in errs if not e.lower().startswith("error scanning")]
        res.status = "ERROR"
        res.note = f"yara thoát với mã {rc}" + (f": {other[0]}" if other else "")
    elif res.matches:
        res.status = "MATCH"
    return res


def cleanup(ep: Endpoint, remote_name: str, log: Log, expected: bool) -> None:
    try:
        rc, _, err = sftp_batch(ep, [f'rm "{remote_name}"'], SFTP_TIMEOUT)
        failed = rc != 0
    except (RemoteTimeout, OSError):
        failed = True
    if failed and expected:
        log.w(f"  ! Không xóa được file tạm '{remote_name}' trên endpoint, cần xóa thủ công trong thư mục home của '{ep.user}'")


# --------------------------------------------------------------------------- quét một endpoint
def write_location(log: Log, lr: LocResult) -> None:
    label = f"  {clean(lr.path, 60):<34}"
    if lr.status == "CLEAN":
        log.w(f"{label} CLEAN")
    elif lr.status == "MATCH":
        log.w(f"{label} MATCH ({len(lr.matches)})")
    elif lr.status == "NOTFOUND":
        log.w(f"{label} KHÔNG TỒN TẠI (bỏ qua)")
    else:
        log.w(f"{label} ERROR: {lr.note}")
    for rule, path in lr.matches[:MAX_PRINT_MATCHES]:
        log.w(f"      {rule}  {path}")
    if len(lr.matches) > MAX_PRINT_MATCHES:
        log.w(f"      ... còn {len(lr.matches) - MAX_PRINT_MATCHES} kết quả khác không in ra đây")
    if lr.unreadable:
        log.w(f"      ! {lr.unreadable} file không đọc được (vd: {' ; '.join(lr.samples)})")


def scan_endpoint(ep: Endpoint, plan: Plan, bundle: Bundle, remote_name: str, log: Log) -> EpResult:
    res = EpResult(ep.name)
    t0 = time.monotonic()
    log.w(f"[{ep.name}]" + (f" {ep.description}" if ep.description else ""))
    log.w(f"  Kết nối : {ep.user}@{ep.host}:{ep.port} ({ep.os_name})")

    paths = plan.locations[ep.os_name].get(plan.profile)
    if paths is None:
        res.status = "SKIPPED"
        log.w(f"  Kết quả : SKIPPED - profile '{plan.profile}' không có cho {ep.os_name}")
        log.w()
        return res

    upload_tried = upload_ok = False
    errors = 0
    try:
        log.w(f"  YARA    : {probe(ep)}")
        upload_tried = True
        upload(ep, bundle, remote_name)
        upload_ok = True
        for loc in paths:
            lr = scan_location(ep, remote_name, loc, bundle)
            write_location(log, lr)
            res.matches += len(lr.matches)
            errors += lr.status == "ERROR"
        res.status = "ERROR" if errors else ("MATCH" if res.matches else "CLEAN")
    except EndpointError as e:
        res.status = "ERROR"
        log.w(f"  ERROR   : {e}")
    except RemoteTimeout as e:
        res.status = "ERROR"
        log.w(f"  ERROR   : thao tác SSH bị quá thời gian ({e})")
    except OSError as e:
        res.status = "ERROR"
        log.w(f"  ERROR   : lỗi chạy ssh/sftp trên Kali: {clean(e, 200)}")
    finally:
        if upload_tried:
            cleanup(ep, remote_name, log, expected=upload_ok)

    detail = {"CLEAN": "CLEAN", "MATCH": f"MATCH ({res.matches} kết quả khớp)",
              "ERROR": "ERROR (không hoàn tất" + (f"; đã thấy {res.matches} kết quả khớp" if res.matches else "") + ")"}
    log.w(f"  Kết quả : {detail[res.status]} | {time.monotonic() - t0:.1f}s")
    log.w()
    return res


# --------------------------------------------------------------------------- điều phối
class _Terminated(KeyboardInterrupt):
    pass


def _on_term(signum, frame):
    raise _Terminated()


def trigger_text() -> str:
    event = os.environ.get("GITHUB_EVENT_NAME")
    if not event:
        return "chạy tay trên Kali"
    text = f"GitHub Actions - {event}"
    if event == "workflow_dispatch" and os.environ.get("GITHUB_ACTOR"):
        text += f" bởi {os.environ['GITHUB_ACTOR']}"
    if os.environ.get("GITHUB_RUN_ID"):
        text += f" (run {os.environ['GITHUB_RUN_ID']})"
    return clean(text, 200)


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description="Quét YARA tự động tới các endpoint qua SSH")
    ap.add_argument("-e", "--endpoints", default="all", help="all hoặc danh sách tên cách nhau bằng dấu phẩy")
    ap.add_argument("-r", "--ruleset", default="all", help="tên ruleset trong rulesets.yml")
    ap.add_argument("-l", "--locations", default="default", help="tên profile vị trí trong locations.yml")
    ap.add_argument("--check", action="store_true", help="chỉ kiểm tra cấu hình và rule, không kết nối")
    return ap.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    signal.signal(signal.SIGTERM, _on_term)

    with tempfile.TemporaryDirectory(prefix="yara-scan-") as tmp:
        try:
            plan = prepare(args)
            bundle = build_bundle(plan.rule_files, Path(tmp))
            if args.check:
                print(f"Cấu hình hợp lệ: {len(plan.endpoints)} endpoint | ruleset '{plan.ruleset}': "
                      f"{bundle.files} file rule, {fmt_size(bundle.size)}, sha256 {bundle.sha12} | "
                      f"profile vị trí '{plan.profile}' | commit rule {plan.commit}")
                return 0
            started = now()
            log, log_path = create_log(started, len(plan.endpoints))
        except ConfigError as e:
            print(f"LỖI CẤU HÌNH: {e}", file=sys.stderr)
            return 2

        print(f"Bắt đầu quét YARA: {len(plan.endpoints)} endpoint", flush=True)
        bar = "=" * 64
        log.w(bar)
        log.w("YARA AUTO SCAN")
        log.w(bar)
        log.w(f"Bắt đầu     : {fmt_time(started)}")
        log.w(f"Kích hoạt   : {trigger_text()}")
        log.w(f"Ruleset     : {plan.ruleset} - {bundle.files} file, {fmt_size(bundle.size)}, sha256 {bundle.sha12}")
        log.w(f"Commit rule : {plan.commit}")
        log.w(f"Vị trí      : profile '{plan.profile}'")
        log.w(f"Endpoint    : {len(plan.endpoints)} ({', '.join(e.name for e in plan.endpoints)})")
        log.w(bar)
        log.w()

        run_id = started.strftime("%Y%m%d%H%M%S") + "-" + secrets.token_hex(4)
        remote_name = f"yara-scan-{run_id}.yar"
        results, interrupted = [], False
        try:
            for ep in plan.endpoints:
                results.append(scan_endpoint(ep, plan, bundle, remote_name, log))
        except KeyboardInterrupt:
            interrupted = True
            log.w("!!! BỊ NGẮT (job bị hủy hoặc hết thời gian): các endpoint còn lại chưa được quét")
            log.w()

        ended = now()
        count = {s: sum(r.status == s for r in results) for s in ("CLEAN", "MATCH", "ERROR", "SKIPPED")}
        total_matches = sum(r.matches for r in results)
        done = count["CLEAN"] + count["MATCH"]
        log.w(bar)
        log.w("TỔNG KẾT")
        log.w(bar)
        log.w(f"Endpoint được chọn : {len(plan.endpoints)}")
        log.w(f"Hoàn tất           : {done} (CLEAN {count['CLEAN']}, MATCH {count['MATCH']})")
        log.w(f"Lỗi                : {count['ERROR']}")
        log.w(f"Bỏ qua             : {count['SKIPPED']}")
        log.w(f"Chưa quét          : {len(plan.endpoints) - len(results)}")
        log.w(f"Tổng kết quả khớp  : {total_matches}")
        log.w(f"Kết thúc           : {fmt_time(ended)} | {int((ended - started).total_seconds())}s")
        log.close()

        # Log của GitHub là công khai: chỉ in số liệu tổng, không in tên máy / đường dẫn / kết quả khớp.
        print(f"Xong: chọn {len(plan.endpoints)} | hoàn tất {done} | lỗi {count['ERROR']} | "
              f"bỏ qua {count['SKIPPED']} | kết quả khớp {total_matches} | log: {log_path.name}", flush=True)
        if interrupted:
            return 130
        return 1 if count["ERROR"] else 0


if __name__ == "__main__":
    sys.exit(main())
