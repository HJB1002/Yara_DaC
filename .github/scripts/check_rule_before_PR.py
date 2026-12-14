#!/usr/bin/env python3
"""Kiểm tra file rule YARA thay đổi trong pull request: cú pháp, metadata, trùng tên."""
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

RULES_DIR = Path("rules")
DATE_FIELDS = ("created", "date", "modified")
REQUIRED_FIELDS = ("description",)
SEVERITIES = ("low", "medium", "high", "critical")
DATE_FORMAT = re.compile(r"[0-9]{2}/[0-9]{2}/[0-9]{4}")

TOKEN = re.compile(r'(?s:/\*.*?\*/)|//[^\n]*|"(?:\\.|[^"\\\n])*"|/(?:\\.|[^/\\\n])+/')
RULE = re.compile(r"(?<![\w$#@!.])rule\s+([A-Za-z_]\w*)")
META = re.compile(r"\bmeta\s*:(.*?)(?=\bstrings\s*:|\bcondition\s*:|\Z)", re.S)
FIELD = re.compile(r'([A-Za-z_]\w*)\s*=\s*("[^"\n]*"|-?\w+)')
YARAC_ERROR = re.compile(
    r'^error: (?:rule "(?P<rule>[^"]*)" in )?(?P<file>.+?)\((?P<line>\d+)\): (?P<msg>.*)$'
)

errors = []  # (file, dòng, loại, nội dung)


def mask(match):
    """Che comment, chuỗi, regex nhưng giữ nguyên độ dài và số dòng."""
    token = match[0]
    if token.startswith(("//", "/*")):
        return re.sub(r"[^\n]", " ", token)
    return token[0] + re.sub(r"\S", "x", token[1:-1]) + token[-1]


def parse_rules(path):
    """Đọc rule từ văn bản, nên vẫn chạy được khi file lỗi cú pháp."""
    original = path.read_text(encoding="utf-8", errors="replace")
    text = TOKEN.sub(mask, original)  # cùng độ dài với original, dùng để định vị

    def line_at(position):
        return text.count("\n", 0, position) + 1

    headers = list(RULE.finditer(text))
    ends = [h.start() for h in headers[1:]] + [len(text)]
    rules = []
    for header, end in zip(headers, ends):
        fields = {}
        meta = META.search(text, header.end(), end)
        if meta:
            for field in FIELD.finditer(text, meta.start(1), meta.end(1)):
                value = original[field.start(2):field.end(2)]  # giá trị thật
                if value.startswith('"'):
                    value = value[1:-1]
                fields[field[1]] = (value, line_at(field.start()))
        rules.append((header[1], line_at(header.start(1)), fields))
    return rules


def check_metadata(path, rules):
    for name, line, fields in rules:
        def report(message, at=line):
            errors.append((path, at, "Metadata", f"Rule '{name}': {message}"))

        for required in REQUIRED_FIELDS:
            if required not in fields:
                report(f"thiếu trường {required}")
            elif not fields[required][0].strip():
                report(f"trường {required} đang để trống", fields[required][1])

        dates = [f for f in DATE_FIELDS if f in fields]
        if not dates:
            report("thiếu trường ngày (cần ít nhất một trong: created, date, modified)")
        for field in dates:
            value, at = fields[field]
            if not value.strip():
                report(f"trường {field} đang để trống", at)
            elif not DATE_FORMAT.fullmatch(value):
                report(f"trường {field} = '{value}' sai định dạng, cần DD/MM/YYYY", at)
            else:
                try:
                    datetime.strptime(value, "%d/%m/%Y")
                except ValueError:
                    report(f"trường {field} = '{value}' không phải ngày có thật", at)

        if "severity" in fields:  # không bắt buộc, nhưng nếu có thì phải đúng thang đo
            value, at = fields["severity"]
            scale = ", ".join(SEVERITIES)
            if not value.strip():
                report(f"trường severity đang để trống (chỉ nhận: {scale})", at)
            elif value not in SEVERITIES:
                report(f"trường severity = '{value}' không hợp lệ (chỉ nhận: {scale})", at)


def check_duplicates(parsed, targets):
    """So tên rule của file thay đổi với toàn bộ thư mục rules/."""
    places = defaultdict(list)
    for path, rules in parsed.items():
        for name, line, _ in rules:
            places[name].append((path, line))

    duplicated = set()
    for name, found in places.items():
        changed = [i for i, (path, _) in enumerate(found) if path in targets]
        if len(found) > 1 and changed:
            path, line = found[changed[-1]]
            others = ", ".join(
                f"{p} dòng {n}" for i, (p, n) in enumerate(found) if i != changed[-1]
            )
            errors.append((path, line, "Trùng tên", f"Rule '{name}': trùng tên với rule tại {others}"))
            duplicated.add(name)
    return duplicated


def check_syntax(path, duplicated):
    result = subprocess.run(
        ["yarac", str(path), os.devnull], capture_output=True, text=True, errors="replace"
    )
    parsed_any = False
    for output in (result.stdout + result.stderr).splitlines():
        match = YARAC_ERROR.match(output)
        if not match:
            continue
        parsed_any = True
        same_name = re.fullmatch(r'duplicated identifier "(.+)"', match["msg"])
        if same_name and same_name[1] in duplicated:
            continue  # đã báo ở mục trùng tên
        prefix = f"Rule '{match['rule']}': " if match["rule"] else ""
        errors.append((Path(match["file"]), int(match["line"]), "Cú pháp", prefix + match["msg"]))

    if result.returncode != 0 and not parsed_any:
        message = " ".join(result.stderr.split()) or f"yarac thoát với mã {result.returncode}"
        errors.append((path, None, "Cú pháp", message))


def changed_files():
    # Với pull_request, HEAD là commit merge thử và HEAD^1 là nhánh main
    diff = subprocess.run(
        ["git", "diff", "--name-only", "-z", "--diff-filter=d", "HEAD^1", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout
    return {Path(name) for name in diff.split("\0") if name}


def escape(text, is_property=False):
    text = str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    if is_property:
        text = text.replace(":", "%3A").replace(",", "%2C")
    return text


def write_report(targets):
    results = sorted(set(errors), key=lambda e: (str(e[0]), e[1] or 0, e[2], e[3]))
    per_file = Counter(path for path, *_ in results)

    for path, line, kind, message in results:
        props = f"file={escape(path, True)},title={escape(kind, True)}"
        if line:
            props += f",line={line}"
        where = f"{path}, dòng {line}" if line else str(path)
        print(f"::error {props}::{escape(f'{where} [{kind}] {message}')}")

    lines = [f"Đã kiểm tra {len(targets)} file:"]
    lines += [
        f"- {path}: {f'{per_file[path]} lỗi' if per_file[path] else 'đạt'}" for path in targets
    ]

    if results:
        lines += ["", "| File | Dòng | Loại | Lỗi |", "|---|---|---|---|"]
        for path, line, kind, message in results:
            cell = message.replace("|", "\\|")
            lines.append(f"| {path} | {line or '-'} | {kind} | {cell} |")
        kinds = Counter(kind for _, _, kind, _ in results)
        detail = ", ".join(f"{kind}: {count}" for kind, count in sorted(kinds.items()))
        verdict = f"KHÔNG ĐẠT - {len(results)} lỗi ({detail}) trong {len(per_file)} file."
    else:
        verdict = "ĐẠT - không phát hiện lỗi."
    lines += ["", f"KẾT LUẬN: {verdict}"]

    report = "\n".join(lines)
    print(report)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(report + "\n")
    return 1 if results else 0


def main():
    files = sorted(
        p for p in RULES_DIR.rglob("*") if p.is_file() and p.suffix in (".yar", ".yara")
    )
    if os.getenv("GITHUB_EVENT_NAME") == "pull_request":
        changed = changed_files()
        targets = [p for p in files if p in changed]
    else:
        targets = files  # chạy thủ công: kiểm tra toàn bộ

    if not targets:
        print("Không có ruleset nào cần kiểm tra.")
        return 0

    parsed = {path: parse_rules(path) for path in files}
    duplicated = check_duplicates(parsed, set(targets))
    for path in targets:
        check_syntax(path, duplicated)
        check_metadata(path, parsed[path])
    return write_report(targets)


if __name__ == "__main__":
    sys.exit(main())
