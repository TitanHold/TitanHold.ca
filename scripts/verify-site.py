#!/usr/bin/env python3
"""Static site, JSON-LD, AEO, and security-header verification for titanhold.ca."""

from __future__ import annotations

from datetime import datetime, timezone
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import shlex
import sys
from urllib.parse import unquote, urlsplit
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent

INDEXNOW_KEY_FILE = "eb9c141c4fb08f0866d8de3e89cede52.txt"

REQUIRED_FILES = [
    "index.html",
    "404.html",
    "assets/css/style.css",
    "assets/img/mark.svg",
    "assets/img/favicon.svg",
    "assets/img/apple-touch-icon.png",
    "assets/img/og-card.png",
    "assets/fonts/space-grotesk-latin-wght.woff2",
    "assets/fonts/OFL-SpaceGrotesk.txt",
    "_headers",
    "robots.txt",
    "sitemap.xml",
    "llms.txt",
    "llms-full.txt",
    INDEXNOW_KEY_FILE,
    "LICENSE",
    ".well-known/security.txt",
    ".well-known/mta-sts.txt",
    ".well-known/agent-intake.json",
]

FORBIDDEN_PATHS = [
    "_worker.js",
    "wrangler.toml",
    "wrangler.jsonc",
    "wrangler.json",
    "functions",
]

PAOLUCCI_NEAR_ENG_RE = re.compile(
    r"(?:paolucci.{0,180}\bengineers?\b|\bengineers?\b.{0,180}paolucci)",
    re.IGNORECASE | re.DOTALL,
)
TITLE_ENG_RE = re.compile(
    r"\b(?:software|systems|security|hardware|firmware|lead|principal|staff|chief)\s+engineers?\b",
    re.IGNORECASE,
)
INDEXNOW_KEY_RE = re.compile(r"^[a-f0-9]{32}$")
EXPIRES_RE = re.compile(r"^Expires:\s*(.+)$", re.MULTILINE)


class _ScriptTagValidator(HTMLParser):
    """Validate that HTML only contains well-formed JSON-LD <script> blocks."""

    def __init__(self, html_name: str, errors: list[str]) -> None:
        super().__init__(convert_charrefs=False)
        self._html_name = html_name
        self._errors = errors
        self._in_script = False
        self._script_is_json_ld = False
        self._script_body: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "script":
            return
        if self._in_script:
            self._errors.append(f"{self._html_name}: malformed or unclosed <script> tag")
        self._in_script = True
        self._script_body = []
        norm_attrs = [(name.lower(), (val or "").strip()) for name, val in attrs]
        if (
            len(norm_attrs) == 1
            and norm_attrs[0][0] == "type"
            and norm_attrs[0][1].lower() == "application/ld+json"
        ):
            self._script_is_json_ld = True
        else:
            self._script_is_json_ld = False
            self._errors.append(
                f"{self._html_name}: executable or non-JSON-LD <script> not allowed (attrs={attrs!r})"
            )

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "script":
            return
        self._errors.append(
            f"{self._html_name}: malformed self-closing <script> tag not allowed (attrs={attrs!r})"
        )

    def handle_data(self, data: str) -> None:
        if self._in_script and self._script_is_json_ld:
            self._script_body.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() != "script":
            return
        if not self._in_script:
            self._errors.append(f"{self._html_name}: malformed or unclosed <script> tag")
            return
        if self._script_is_json_ld:
            body = "".join(self._script_body).strip()
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError as exc:
                self._errors.append(f"{self._html_name}: invalid JSON-LD block: {exc}")
            else:
                if not isinstance(parsed, dict) or "@context" not in parsed:
                    self._errors.append(f"{self._html_name}: JSON-LD block missing @context object")
        self._in_script = False
        self._script_is_json_ld = False
        self._script_body = []

    def finalize(self) -> None:
        trailing_unclosed_tag = self.rawdata.lstrip().lower().startswith("<script")
        self.close()
        if self._in_script or trailing_unclosed_tag:
            self._errors.append(f"{self._html_name}: malformed or unclosed <script> tag")


def validate_scripts(html_name: str, txt: str, errors: list[str]) -> None:
    validator = _ScriptTagValidator(html_name, errors)
    validator.feed(txt)
    validator.finalize()


def validate_security_txt(sec_path: Path, errors: list[str], now: datetime) -> None:
    sec_txt = sec_path.read_text(encoding="utf-8")
    if "Canonical: https://titanhold.ca/.well-known/security.txt" not in sec_txt:
        errors.append(".well-known/security.txt missing Canonical URL")
    match = EXPIRES_RE.search(sec_txt)
    if not match:
        errors.append(".well-known/security.txt missing Expires")
        return
    raw_expires = match.group(1).strip()
    try:
        expires_dt = datetime.fromisoformat(raw_expires.replace("Z", "+00:00"))
    except ValueError:
        errors.append(f".well-known/security.txt invalid Expires timestamp: {raw_expires!r}")
        return
    if expires_dt.tzinfo is None:
        errors.append(f".well-known/security.txt Expires missing timezone: {raw_expires!r}")
        return
    if expires_dt <= now:
        errors.append(f".well-known/security.txt Expires is in the past: {raw_expires!r}")


def validate_agent_intake(intake_path: Path, errors: list[str]) -> None:
    try:
        parsed = json.loads(intake_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f".well-known/agent-intake.json: invalid JSON: {exc}")
        return
    if not isinstance(parsed, dict):
        errors.append(".well-known/agent-intake.json: top-level JSON value must be an object")
        return
    required_keys = (
        "schema_version",
        "organization",
        "status",
        "git_object_format",
        "intake",
        "requirements",
        "contact",
    )
    for key in required_keys:
        if key not in parsed:
            errors.append(f".well-known/agent-intake.json: missing required key {key!r}")
    if parsed.get("git_object_format") != "sha256":
        errors.append(".well-known/agent-intake.json: git_object_format must be 'sha256'")


def validate_sitemap(sitemap_path: Path, errors: list[str]) -> None:
    try:
        tree_root = ET.parse(sitemap_path).getroot()
    except ET.ParseError as exc:
        errors.append(f"sitemap.xml: invalid XML: {exc}")
        return
    locs = [
        (node.text or "").strip()
        for node in tree_root.iter()
        if node.tag.endswith("}loc") or node.tag == "loc"
    ]
    locs = [loc for loc in locs if loc]
    if not locs:
        errors.append("sitemap.xml: no <loc> entries found")
        return
    for loc in locs:
        if not loc.startswith("https://titanhold.ca/"):
            errors.append(f"sitemap.xml: non-canonical URL {loc!r}")
        if loc.endswith(".html"):
            errors.append(f"sitemap.xml: extensionless canonical URL required, got {loc!r}")


def validate_indexnow_key(key_path: Path, errors: list[str]) -> None:
    key = key_path.read_text(encoding="utf-8").strip()
    if not INDEXNOW_KEY_RE.fullmatch(key):
        errors.append(f"{key_path.name}: invalid IndexNow key format (expected 32 lowercase hex chars)")
    elif key_path.name != f"{key}.txt":
        errors.append(f"{key_path.name}: filename does not match key content {key!r}")


class _HtmlAttributeAndLinkAuditor(HTMLParser):
    """Audit HTML tags for inline style/on* handlers, unsafe URIs, ids, and href/src refs."""

    def __init__(self, html_name: str, errors: list[str]) -> None:
        super().__init__(convert_charrefs=True)
        self._html_name = html_name
        self._errors = errors
        self.ids: set[str] = set()
        self.refs: list[tuple[str, str, int]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        lineno = self.getpos()[0]
        for attr_name, attr_val in attrs:
            lower = attr_name.lower()
            if lower == "style":
                self._errors.append(
                    f"{self._html_name}:{lineno}: inline style= attribute on <{tag_l}> violates style-src 'self'"
                )
            elif lower.startswith("on") and len(lower) > 2:
                self._errors.append(
                    f"{self._html_name}:{lineno}: inline event handler '{lower}' on <{tag_l}> violates strict CSP"
                )
            elif lower == "id" and attr_val and attr_val.strip():
                self.ids.add(attr_val.strip())
            if lower in ("href", "src") and attr_val is not None:
                val = attr_val.strip()
                if val:
                    self.refs.append((tag_l, val, lineno))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)


def _resolve_internal_target(root: Path, current_rel: str, raw_path: str) -> Path | None:
    decoded = unquote(raw_path)
    root_resolved = root.resolve()
    if raw_path.startswith("/"):
        rel = decoded.lstrip("/")
        if not rel:
            cand = root / "index.html"
        else:
            cand = root / rel
    else:
        cand = (root / current_rel).parent / decoded
    try:
        cand_resolved = cand.resolve()
        if not cand_resolved.is_relative_to(root_resolved):
            return None
    except (OSError, ValueError):
        return None
    if cand_resolved.is_file():
        return cand_resolved
    if cand_resolved.is_dir():
        idx = cand_resolved / "index.html"
        if idx.is_file() and idx.resolve().is_relative_to(root_resolved):
            return idx.resolve()
    if not raw_path.endswith("/") and "." not in Path(decoded).name:
        html = cand_resolved.with_suffix(".html")
        if html.is_file() and html.resolve().is_relative_to(root_resolved):
            return html.resolve()
    return None


def _extract_deploy_cp_targets(deploy_txt: str) -> set[str]:
    """Parse actual `cp` source arguments (ignoring YAML comments) from deploy.yml."""
    staged: set[str] = set()
    # Join backslash-continued lines within shell blocks.
    logical_lines: list[str] = []
    buf = ""
    for raw_line in deploy_txt.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += stripped
            if buf.strip():
                logical_lines.append(buf.strip())
            buf = ""
    if buf.strip():
        logical_lines.append(buf.strip())

    for line in logical_lines:
        if not re.match(r"^cp\s+", line):
            continue
        try:
            tokens = shlex.split(line, comments=True)
        except ValueError:
            continue
        if not tokens or tokens[0] != "cp":
            continue
        args = [t for t in tokens[1:] if not t.startswith("-")]
        if len(args) < 2:
            continue
        sources = args[:-1]
        for src in sources:
            staged.add(src.rstrip("/"))
    return staged


def validate_deploy_allowlist(root: Path, errors: list[str]) -> None:
    deploy_path = root / ".github/workflows/deploy.yml"
    if not deploy_path.is_file():
        errors.append("Missing .github/workflows/deploy.yml")
        return
    deploy_txt = deploy_path.read_text(encoding="utf-8")
    staged = _extract_deploy_cp_targets(deploy_txt)
    asset_dirs: set[str] = set()
    for rel in REQUIRED_FILES:
        if rel == "LICENSE":
            continue
        if rel.startswith("assets/"):
            parts = rel.split("/")
            if len(parts) >= 2:
                asset_dirs.add(f"assets/{parts[1]}")
            continue
        if rel not in staged:
            errors.append(f"deploy.yml: required static file missing from staging allowlist: {rel}")
    for asset_dir in sorted(asset_dirs):
        if asset_dir not in staged:
            errors.append(f"deploy.yml: required asset directory missing from staging allowlist: {asset_dir}")


def verify_site(root: Path = ROOT, *, now: datetime | None = None) -> list[str]:
    errors: list[str] = []
    current_utc = now or datetime.now(timezone.utc)

    for rel in REQUIRED_FILES:
        if not (root / rel).is_file():
            errors.append(f"Missing required static file: {rel}")

    for rel in FORBIDDEN_PATHS:
        if (root / rel).exists():
            errors.append(f"Forbidden Workers/Functions path present: {rel}")

    headers_path = root / "_headers"
    if headers_path.is_file():
        headers_txt = headers_path.read_text(encoding="utf-8")
        for token in (
            "Content-Security-Policy:",
            "default-src 'none'",
            "frame-ancestors 'none'",
            "Strict-Transport-Security:",
            "X-Content-Type-Options: nosniff",
            "X-Frame-Options: DENY",
            "/.well-known/security.txt",
            "/.well-known/agent-intake.json",
            "/llms.txt",
            "/llms-full.txt",
        ):
            if token not in headers_txt:
                errors.append(f"_headers missing required directive: {token}")

    sec_path = root / ".well-known/security.txt"
    if sec_path.is_file():
        validate_security_txt(sec_path, errors, current_utc)

    intake_path = root / ".well-known/agent-intake.json"
    if intake_path.is_file():
        validate_agent_intake(intake_path, errors)

    sitemap_path = root / "sitemap.xml"
    if sitemap_path.is_file():
        validate_sitemap(sitemap_path, errors)

    indexnow_path = root / INDEXNOW_KEY_FILE
    if indexnow_path.is_file():
        validate_indexnow_key(indexnow_path, errors)

    validate_deploy_allowlist(root, errors)

    html_auditors: dict[str, _HtmlAttributeAndLinkAuditor] = {}
    html_ids_by_path: dict[Path, set[str]] = {}
    for html_file in sorted(root.glob("*.html")):
        raw = html_file.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"{html_file.name}: UTF-8 BOM is prohibited")
        txt = raw.decode("utf-8")
        validate_scripts(html_file.name, txt, errors)
        auditor = _HtmlAttributeAndLinkAuditor(html_file.name, errors)
        auditor.feed(txt)
        auditor.close()
        html_auditors[html_file.name] = auditor
        html_ids_by_path[html_file.resolve()] = auditor.ids
        if html_file.name == "404.html" and "noindex" not in txt:
            errors.append("404.html: missing <meta name='robots' content='noindex'>")
        if re.search(r"https?://fonts\.(googleapis|gstatic)\.com|cdn\.jsdelivr\.net|unpkg\.com", txt, re.IGNORECASE):
            errors.append(f"{html_file.name}: external CDN/font reference forbidden")

    for html_name, auditor in html_auditors.items():
        for tag, ref, lineno in auditor.refs:
            parts = urlsplit(ref)
            scheme = parts.scheme.lower()
            if scheme in ("javascript", "data", "vbscript"):
                errors.append(f"{html_name}:{lineno}: prohibited {scheme}: URI on <{tag}>: {ref!r}")
                continue
            if scheme in ("mailto", "tel"):
                continue
            if parts.netloc:
                if parts.netloc.lower() != "titanhold.ca":
                    if tag in ("script", "img") or (tag == "link" and ref.lower().endswith(".css")):
                        errors.append(f"{html_name}:{lineno}: external resource prohibited on <{tag}>: {ref!r}")
                    continue
                if scheme != "https":
                    errors.append(f"{html_name}:{lineno}: insecure self link on <{tag}>: {ref!r}")
            path_part = parts.path
            if not path_part:
                target_path = (root / html_name).resolve()
            else:
                target_path = _resolve_internal_target(root, html_name, path_part)
                if target_path is None:
                    if path_part.startswith("/assets/"):
                        errors.append(f"{html_name}: referenced asset missing: {path_part}")
                    elif path_part.startswith("/.well-known/") or path_part in ("/llms.txt", "/llms-full.txt"):
                        errors.append(f"{html_name}: referenced discovery file missing: {path_part}")
                    else:
                        errors.append(f"{html_name}:{lineno}: broken or unsafe internal {tag} target: {ref!r}")
                    continue
            if parts.fragment and target_path in html_ids_by_path:
                if parts.fragment not in html_ids_by_path[target_path]:
                    errors.append(
                        f"{html_name}:{lineno}: broken anchor #{parts.fragment} in {target_path.name}"
                    )

    css_path = root / "assets/css/style.css"
    if css_path.is_file():
        css_txt = css_path.read_text(encoding="utf-8")
        if re.search(r"url\(\s*['\"]?(https?:)?//", css_txt, re.IGNORECASE):
            errors.append("style.css: external url() reference violates self-only CSP")
        for ref in re.findall(r"url\(\s*['\"]?(/assets/[^'\")]+)", css_txt):
            if not (root / ref.lstrip("/")).is_file():
                errors.append(f"style.css: referenced asset missing: {ref}")

    text_exts = {".html", ".md", ".svg", ".css", ".txt", ".xml", ".yml", ".yaml", ".json"}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or ".git" in path.parts:
            continue
        if path.suffix.lower() not in text_exts and path.name != "_headers":
            continue
        rel = path.relative_to(root).as_posix()
        raw = path.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"{rel}: UTF-8 BOM is prohibited")
        plain = re.sub(r"<[^>]+>", " ", raw.decode("utf-8"))
        if PAOLUCCI_NEAR_ENG_RE.search(plain):
            errors.append(f"{rel}: protected title violation ('engineer' near Paolucci)")
        if TITLE_ENG_RE.search(plain):
            errors.append(f"{rel}: prohibited compound title containing 'engineer'")

    return errors


def main() -> int:
    errors = verify_site(ROOT)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print("OK: titanhold.ca static site verification passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
