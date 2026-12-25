#!/usr/bin/env python3
"""Validate all 8G Firewall rule templates for regex syntax and false positives."""

from pathlib import Path
import re
import sys

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"

BENIGN_URIS = [
    "/",
    "/index.php",
    "/about/",
    "/blog/2026/hello-world/",
    "/wp-content/uploads/2026/photo.jpg",
    "/contact-us",
    "/products/item-123?page=2&sort=asc",
]

BENIGN_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
]

MALICIOUS_SAMPLES = {
    "query": ["cmd=chdir%20x20", "foo=1+union+select(1)", "a=<script>alert(1)</script>"],
    "uri": ["/etc/passwd", "/wp-config.php.bak", "/shell.php", "/../../../etc/passwd"],
    "ua": ["sqlmap/1.8", "nikto/2.1.6"],
    "ai_ua": ["GPTBot/1.0", "ClaudeBot/1.0", "Bytespider"],
}


def nginx_unescape(raw: str) -> str:
    """Simulate Nginx double-quoted string unescaping."""
    out = []
    i = 0
    while i < len(raw):
        if raw[i] == "\\" and i + 1 < len(raw):
            nxt = raw[i + 1]
            if nxt in ("\\", '"'):
                out.append(nxt)
                i += 2
                continue
        out.append(raw[i])
        i += 1
    return "".join(out)


def check_apache_rewrite(path: Path) -> list[str]:
    errors = []
    patterns = []
    for lineno, line in enumerate(path.read_text().splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("RewriteCond "):
            m = re.match(r"^RewriteCond\s+(\S+)\s+(.+?)(?:\s+\[[^\]]+\])?$", s)
            if not m:
                errors.append(f"{path.name}:{lineno}: malformed RewriteCond")
                continue
            var, pattern = m.group(1), m.group(2)
            # In Apache mod_rewrite, "\ " matches a literal space; Python re accepts "\ " in non-verbose mode
            pattern_for_re = pattern.replace(r"\ ", " ")
            try:
                rx = re.compile(pattern_for_re, re.IGNORECASE)
                patterns.append((lineno, var, rx))
            except re.error as exc:
                errors.append(f"{path.name}:{lineno}: invalid regex {pattern!r}: {exc}")
                continue
            if rx.search(""):
                errors.append(f"{path.name}:{lineno}: regex matches empty string: {pattern!r}")
            if var == "%{REQUEST_URI}":
                for uri in BENIGN_URIS:
                    if rx.search(uri.split("?")[0]):
                        errors.append(f"{path.name}:{lineno}: false positive on URI {uri!r}: {pattern!r}")
            if var == "%{HTTP_USER_AGENT}":
                for ua in BENIGN_UAS:
                    if rx.search(ua):
                        errors.append(f"{path.name}:{lineno}: false positive on UA {ua!r}: {pattern!r}")
    return errors


def check_nginx_maps(path: Path) -> list[str]:
    errors = []
    current_map = None
    map_patterns: dict[str, list[re.Pattern]] = {}

    for lineno, line in enumerate(path.read_text().splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m_map = re.match(r"^map\s+\S+\s+(\$\w+)\s*\{", s)
        if m_map:
            current_map = m_map.group(1)
            map_patterns.setdefault(current_map, [])
            continue
        if s == "}":
            current_map = None
            continue
        m_rule = re.match(r'^"~\*(.+)"\s+1;$', s)
        if m_rule and current_map:
            pat = nginx_unescape(m_rule.group(1))
            try:
                rx = re.compile(pat, re.IGNORECASE)
            except re.error as exc:
                errors.append(f"{path.name}:{lineno}: invalid Nginx regex {pat!r}: {exc}")
                continue
            if rx.search(""):
                errors.append(f"{path.name}:{lineno}: Nginx regex matches empty string: {pat!r}")
            map_patterns[current_map].append(rx)
            if current_map == "$g8_bad_uri":
                for uri in BENIGN_URIS:
                    if rx.search(uri.split("?")[0]):
                        errors.append(f"{path.name}:{lineno}: false positive on URI {uri!r}: {pat!r}")
            if current_map in ("$g8_bad_ua", "$g8_ai_bot"):
                for ua in BENIGN_UAS:
                    if rx.search(ua):
                        errors.append(f"{path.name}:{lineno}: false positive on UA {ua!r}: {pat!r}")

    # Verify malicious samples are caught
    if "$g8_bad_query" in map_patterns:
        for sample in MALICIOUS_SAMPLES["query"]:
            if not any(rx.search(sample) for rx in map_patterns["$g8_bad_query"]):
                errors.append(f"{path.name}: missed malicious query sample: {sample!r}")
    if "$g8_bad_uri" in map_patterns:
        for sample in MALICIOUS_SAMPLES["uri"]:
            if not any(rx.search(sample) for rx in map_patterns["$g8_bad_uri"]):
                errors.append(f"{path.name}: missed malicious URI sample: {sample!r}")
    if "$g8_bad_ua" in map_patterns:
        for sample in MALICIOUS_SAMPLES["ua"]:
            if not any(rx.search(sample) for rx in map_patterns["$g8_bad_ua"]):
                errors.append(f"{path.name}: missed malicious UA sample: {sample!r}")
    if "$g8_ai_bot" in map_patterns:
        for sample in MALICIOUS_SAMPLES["ai_ua"]:
            if not any(rx.search(sample) for rx in map_patterns["$g8_ai_bot"]):
                errors.append(f"{path.name}: missed AI bot UA sample: {sample!r}")

    return errors


def check_setenvif(path: Path) -> list[str]:
    errors = []
    for lineno, line in enumerate(path.read_text().splitlines(), 1):
        s = line.strip()
        if not s.startswith("SetEnvIfNoCase "):
            continue
        m = re.match(r'^SetEnvIfNoCase\s+(\S+)\s+(["\'])(.+)\2\s+\S+$', s)
        if not m:
            errors.append(f"{path.name}:{lineno}: malformed SetEnvIfNoCase")
            continue
        header, pat = m.group(1), m.group(3)
        try:
            rx = re.compile(pat, re.IGNORECASE)
        except re.error as exc:
            errors.append(f"{path.name}:{lineno}: invalid regex {pat!r}: {exc}")
            continue
        if rx.search(""):
            errors.append(f"{path.name}:{lineno}: regex matches empty string: {pat!r}")
        if header == "User-Agent":
            for ua in BENIGN_UAS:
                if rx.search(ua):
                    errors.append(f"{path.name}:{lineno}: false positive on UA {ua!r}: {pat!r}")
    return errors


def main() -> int:
    errors: list[str] = []
    errors += check_apache_rewrite(TEMPLATE_DIR / "rewrite-8g-core.conf")
    errors += check_apache_rewrite(TEMPLATE_DIR / "rewrite-ai-bots.conf")
    errors += check_nginx_maps(TEMPLATE_DIR / "nginx-8g-maps.conf")
    errors += check_nginx_maps(TEMPLATE_DIR / "nginx-ai-bots-map.conf")
    errors += check_setenvif(TEMPLATE_DIR / "apache-setenvif-core.conf")
    errors += check_setenvif(TEMPLATE_DIR / "apache-setenvif-ai-bots.conf")

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    print("OK: All 8G Firewall templates passed regex & false-positive checks.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
