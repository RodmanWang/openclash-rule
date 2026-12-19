#!/usr/bin/env python3
"""Read-only static checks for obvious OpenClash provider rule mistakes."""
import argparse
import difflib
import ipaddress
import re
import sys
from pathlib import Path

import yaml

RULE_TYPES = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "DOMAIN-REGEX",
    "IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP", "GEOSITE",
    "PROCESS-NAME", "PROCESS-PATH", "PROCESS-PATH-REGEX",
    "SRC-IP-CIDR", "SRC-PORT", "SRC-PORT-RANGE", "DST-PORT", "DST-PORT-RANGE",
    "NETWORK", "IN-PORT", "IN-TYPE", "IN-USER", "IN-NAME", "UID",
    "RULE-SET", "SUB-RULE", "DOMAIN-SET", "IP-SET", "MATCH", "AND", "OR", "NOT",
}
FIELD_COUNTS = {
    "DOMAIN": (2, 2), "DOMAIN-SUFFIX": (2, 2), "DOMAIN-KEYWORD": (2, 2),
    "DOMAIN-WILDCARD": (2, 2), "DOMAIN-REGEX": (2, 2),
    "IP-CIDR": (2, 3), "IP-CIDR6": (2, 3), "IP-ASN": (2, 3),
    "GEOIP": (2, 3), "GEOSITE": (2, 3),
    "PROCESS-NAME": (2, 2), "PROCESS-PATH": (2, 2),
    "PROCESS-PATH-REGEX": (2, 2), "SRC-IP-CIDR": (2, 2),
    "SRC-PORT": (2, 2), "SRC-PORT-RANGE": (2, 2),
    "DST-PORT": (2, 2), "DST-PORT-RANGE": (2, 2),
    "NETWORK": (2, 2), "IN-PORT": (2, 2), "IN-TYPE": (2, 2),
    "IN-USER": (2, 2), "IN-NAME": (2, 2), "UID": (2, 2),
    "RULE-SET": (2, 4), "SUB-RULE": (2, 3), "DOMAIN-SET": (2, 3),
    "IP-SET": (2, 3), "MATCH": (1, 2),
}
RULE_LINE = re.compile(r"^\s*-\s+(.+?)\s*$")
ASCII_PUNCTUATION = set("，、；：！＠＃＄％＾＆＊（）－—–‐‑−＝＋［］｛｝｜＼／？“”‘’")

def _issue(path, line, severity, message):
    return {"path": str(path), "line": line, "severity": severity, "message": message}

def _valid_domain(value):
    value = value.strip().rstrip(".")
    if not value or any(ch.isspace() for ch in value):
        return False
    value = value.removeprefix("+.")
    value = value.removeprefix("*.")
    if not value:
        return False
    try:
        value.encode("ascii")
    except UnicodeEncodeError:
        try:
            value = value.encode("idna").decode("ascii")
        except UnicodeError:
            return False
    if len(value) > 253:
        return False
    labels = value.split(".")
    return all(
        label and len(label) <= 63 and
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
        for label in labels
    )

def audit_file(path):
    text = path.read_text(encoding="utf-8-sig")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        lines = text.splitlines()
        missing_dash = []
        for line_no, raw in enumerate(lines, 1):
            stripped = raw.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("-"):
                continue
            candidate = re.match(r"^([A-Z][A-Z0-9-]*)(?:[,，;；]|\s+)", stripped)
            if candidate and candidate.group(1).upper() in RULE_TYPES:
                missing_dash.append(line_no)
        if missing_dash:
            return [_issue(path, line_no, "ERROR", "possible missing YAML list marker '-' before rule entry") for line_no in missing_dash]
        return [_issue(path, 1, "ERROR", f"invalid YAML: {exc}")]
    if not isinstance(data, dict) or "payload" not in data:
        return [_issue(path, 1, "ERROR", "missing top-level payload key")]
    payload = data["payload"]
    if payload is None or payload == []:
        return []
    if not isinstance(payload, list):
        missing_dash = []
        for line_no, raw in enumerate(text.splitlines(), 1):
            stripped = raw.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("-") or stripped == "payload:":
                continue
            candidate = re.match(r"^([A-Z][A-Z0-9-]*)(?:[,，;；]|\\s+)", stripped)
            if candidate and candidate.group(1).upper() in RULE_TYPES:
                missing_dash.append(line_no)
        if missing_dash:
            return [_issue(path, line_no, "ERROR", "possible missing YAML list marker '-' before rule entry") for line_no in missing_dash]
        return [_issue(path, 1, "ERROR", "payload must be a list or empty")]

    issues = []
    payload_index = 0
    for line_no, raw in enumerate(text.splitlines(), 1):
        match = RULE_LINE.match(raw)
        if not match:
            continue
        if payload_index >= len(payload):
            issues.append(_issue(path, line_no, "ERROR", "rule line is not represented in parsed payload"))
            continue
        item = payload[payload_index]
        payload_index += 1
        if not isinstance(item, str):
            issues.append(_issue(path, line_no, "ERROR", "rule payload item must be a string"))
            continue

        bad_punctuation = sorted(set(ch for ch in match.group(1) if ch in ASCII_PUNCTUATION or ch == ";"))
        if bad_punctuation:
            chars = " ".join(f"U+{ord(ch):04X}({ch})" for ch in bad_punctuation)
            issues.append(_issue(path, line_no, "ERROR", f"non-ASCII punctuation in rule; use English ASCII punctuation: {chars}"))

        value = item.strip()
        # Catch a known rule type followed by whitespace where the required ASCII comma is missing.
        missing_comma = re.match(r"^([A-Z][A-Z0-9-]*)\s+([^,].*)$", value)
        if missing_comma and missing_comma.group(1).upper() in RULE_TYPES:
            issues.append(_issue(path, line_no, "ERROR", f"{missing_comma.group(1)} is missing the required ASCII comma after the rule type"))
            continue
        # Catch a known rule type followed by whitespace where the required ASCII comma is missing.
        missing_comma = re.match(r"^([A-Z][A-Z0-9-]*)\\s+([^,].*)$", value)
        if missing_comma and missing_comma.group(1).upper() in RULE_TYPES:
            issues.append(_issue(path, line_no, "ERROR", f"{missing_comma.group(1)} is missing the required ASCII comma after the rule type"))
            continue
        # Some IP providers intentionally store bare CIDR strings as YAML scalars.
        if "," not in value:
            try:
                ipaddress.ip_network(value, strict=False)
                continue
            except ValueError:
                issues.append(_issue(path, line_no, "ERROR", f"unrecognized rule syntax: {value!r}"))
                continue

        parts = [part.strip() for part in value.split(",")]
        kind = parts[0].upper()
        if kind not in RULE_TYPES:
            suggestion = difflib.get_close_matches(kind, RULE_TYPES, n=1, cutoff=0.78)
            suffix = f"; possible rule-type typo: {suggestion[0]}" if suggestion else ""
            issues.append(_issue(path, line_no, "ERROR", f"unknown rule type {parts[0]!r}{suffix}"))
            continue

        if kind in {"AND", "OR", "NOT"}:
            # These are nested logical expressions; commas inside parentheses are meaningful.
            continue
        limits = FIELD_COUNTS.get(kind)
        if limits and not (limits[0] <= len(parts) <= limits[1]):
            issues.append(_issue(path, line_no, "ERROR", f"{kind} expects {limits[0]}-{limits[1]} comma-separated fields, got {len(parts)}"))
            continue

        if kind == "DOMAIN-KEYWORD" and len(parts) >= 2:
            if parts[1].endswith(("/", "\\")):
                issues.append(_issue(path, line_no, "ERROR", f"invalid trailing slash or backslash in DOMAIN-KEYWORD value {parts[1]!r}"))
        elif kind in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD"} and len(parts) >= 2:
            if not _valid_domain(parts[1]):
                issues.append(_issue(path, line_no, "ERROR", f"malformed domain value {parts[1]!r}"))
        elif kind in {"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"} and len(parts) >= 2:
            try:
                network = ipaddress.ip_network(parts[1], strict=False)
                if kind == "IP-CIDR" and network.version != 4:
                    raise ValueError("expected IPv4 CIDR")
                if kind == "IP-CIDR6" and network.version != 6:
                    raise ValueError("expected IPv6 CIDR")
            except ValueError as exc:
                issues.append(_issue(path, line_no, "ERROR", f"invalid {kind} value {parts[1]!r}: {exc}"))
        elif kind in {"SRC-PORT", "DST-PORT", "IN-PORT"} and len(parts) >= 2:
            if not parts[1].isdigit() or not 1 <= int(parts[1]) <= 65535:
                issues.append(_issue(path, line_no, "ERROR", f"invalid port value {parts[1]!r}"))
        elif kind in {"SRC-PORT-RANGE", "DST-PORT-RANGE"} and len(parts) >= 2:
            bounds = parts[1].split("-")
            if len(bounds) != 2 or not all(x.isdigit() for x in bounds) or not (1 <= int(bounds[0]) <= int(bounds[1]) <= 65535):
                issues.append(_issue(path, line_no, "ERROR", f"invalid port range {parts[1]!r}"))

    if payload_index != len(payload):
        issues.append(_issue(path, 1, "ERROR", f"{len(payload) - payload_index} payload item(s) have no matching rule line"))
    return issues

def audit_tree(root):
    files = sorted(list(root.rglob("*.yaml")) + list(root.rglob("*.yml")))
    if not files:
        raise ValueError(f"no provider YAML files found: {root}")
    return files, [issue for path in files for issue in audit_file(path)]

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default="rule-provider")
    parser.add_argument("--report", default="reports/rule-audit.md")
    args = parser.parse_args()
    try:
        files, issues = audit_tree(Path(args.root))
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    lines = ["# OpenClash 规则静态检查报告", "", f"- 扫描文件：{len(files)}", f"- 问题数量：{len(issues)}", "- 本检查只报告，不自动改写规则。", ""]
    if issues:
        lines += ["| 严重级别 | 文件 | 行号 | 问题 |", "|---|---|---:|---|"]
        for item in issues:
            message = item["message"].replace("|", "\\|")
            lines.append(f"| {item['severity']} | {item['path']} | {item['line']} | {message} |")
    else:
        lines.append("未发现本检查覆盖范围内的明显语法或字符错误。")
    report = Path(args.report)
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 1 if issues else 0

if __name__ == "__main__":
    raise SystemExit(main())
