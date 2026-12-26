#!/usr/bin/env python3
"""Unit tests for scripts/verify-site.py and scripts/submit_indexnow.py (stdlib only)."""

from __future__ import annotations

from datetime import datetime, timezone
import importlib.util
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock
import urllib.error

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verify_site_mod = _load_module("verify_site", REPO_ROOT / "scripts/verify-site.py")
indexnow_mod = _load_module("submit_indexnow", REPO_ROOT / "scripts/submit_indexnow.py")


def _copy_site_tree(dst: Path) -> None:
    for item in REPO_ROOT.iterdir():
        if item.name in {".git", "tests", "__pycache__"}:
            continue
        target = dst / item.name
        if item.is_dir():
            shutil.copytree(item, target)
        else:
            shutil.copy2(item, target)


class VerifySiteTests(unittest.TestCase):
    def test_repo_passes_verification(self) -> None:
        errors = verify_site_mod.verify_site(REPO_ROOT)
        self.assertEqual(errors, [])

    def test_detects_malformed_agent_intake_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_site_tree(root)
            (root / ".well-known/agent-intake.json").write_text("{invalid json", encoding="utf-8")
            errors = verify_site_mod.verify_site(root)
            self.assertTrue(any("agent-intake.json: invalid JSON" in e for e in errors), errors)

    def test_detects_agent_intake_schema_and_bom(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_site_tree(root)
            bad_doc = json.dumps({"schema_version": "1.0", "git_object_format": "sha1"})
            (root / ".well-known/agent-intake.json").write_text(bad_doc, encoding="utf-8")
            errors = verify_site_mod.verify_site(root)
            self.assertTrue(any("git_object_format must be 'sha256'" in e for e in errors), errors)
            self.assertTrue(any("missing required key 'intake'" in e for e in errors), errors)

            valid_raw = (REPO_ROOT / ".well-known/agent-intake.json").read_bytes()
            (root / ".well-known/agent-intake.json").write_bytes(b"\xef\xbb\xbf" + valid_raw)
            errors_bom = verify_site_mod.verify_site(root)
            self.assertTrue(any("agent-intake.json: UTF-8 BOM is prohibited" in e for e in errors_bom), errors_bom)

    def test_detects_protected_title_in_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_site_tree(root)
            intake = json.loads((root / ".well-known/agent-intake.json").read_text(encoding="utf-8"))
            intake["note"] = "systems " + "eng" + "ineer"
            (root / ".well-known/agent-intake.json").write_text(json.dumps(intake), encoding="utf-8")
            errors = verify_site_mod.verify_site(root)
            self.assertTrue(any("agent-intake.json: prohibited compound title" in e for e in errors), errors)

    def test_detects_expired_security_txt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_site_tree(root)
            future_now = datetime(2028, 1, 1, tzinfo=timezone.utc)
            errors = verify_site_mod.verify_site(root, now=future_now)
            self.assertTrue(any("Expires is in the past" in e for e in errors), errors)

    def test_detects_invalid_sitemap_and_html_extension(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_site_tree(root)
            (root / "sitemap.xml").write_text(
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                "<url><loc>https://titanhold.ca/index.html</loc></url>"
                "</urlset>",
                encoding="utf-8",
            )
            errors = verify_site_mod.verify_site(root)
            self.assertTrue(any("extensionless canonical URL required" in e for e in errors), errors)

            (root / "sitemap.xml").write_text("<urlset><unclosed>", encoding="utf-8")
            errors = verify_site_mod.verify_site(root)
            self.assertTrue(any("sitemap.xml: invalid XML" in e for e in errors), errors)

    def test_detects_bad_indexnow_key_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_site_tree(root)
            (root / verify_site_mod.INDEXNOW_KEY_FILE).write_text("0" * 32, encoding="utf-8")
            errors = verify_site_mod.verify_site(root)
            self.assertTrue(any("filename does not match key content" in e for e in errors), errors)

    def test_detects_deploy_allowlist_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_site_tree(root)
            deploy_path = root / ".github/workflows/deploy.yml"
            txt = deploy_path.read_text(encoding="utf-8").replace(
                ".well-known/agent-intake.json", "# .well-known/agent-intake.json"
            )
            deploy_path.write_text(txt, encoding="utf-8")
            errors = verify_site_mod.verify_site(root)
            self.assertTrue(
                any("missing from staging allowlist: .well-known/agent-intake.json" in e for e in errors),
                errors,
            )

    def test_detects_inline_event_javascript_uri_and_broken_anchor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_site_tree(root)
            idx = root / "index.html"
            html = idx.read_text(encoding="utf-8")
            html = html.replace(
                "</body>",
                '<a href="javascript:alert(1)" onclick="alert(1)">x</a>'
                '<a href="/index.html#no-such-anchor">y</a>'
                '<a href="/../README.md">z</a></body>',
            )
            idx.write_text(html, encoding="utf-8")
            errors = verify_site_mod.verify_site(root)
            joined = "\n".join(errors)
            self.assertIn("inline event handler 'onclick'", joined)
            self.assertIn("prohibited javascript: URI", joined)
            self.assertIn("broken anchor #no-such-anchor", joined)
            self.assertIn("broken or unsafe internal a target", joined)

    def test_detects_executable_script_and_missing_discovery_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_site_tree(root)
            idx = root / "index.html"
            html = idx.read_text(encoding="utf-8")
            html = html.replace(
                "</body>",
                '<a href="/.well-known/missing.txt">x</a><script>alert(1)</script></body>',
            )
            idx.write_text(html, encoding="utf-8")
            errors = verify_site_mod.verify_site(root)
            self.assertTrue(any("executable or non-JSON-LD <script>" in e for e in errors), errors)
            self.assertTrue(any("referenced discovery file missing: /.well-known/missing.txt" in e for e in errors), errors)

    def test_validate_scripts_catches_spaced_end_tag_and_unclosed_script(self) -> None:
        # Executable <script> closed with whitespace before '>' (e.g. `</script >`).
        errors_spaced: list[str] = []
        verify_site_mod.validate_scripts(
            "spaced.html",
            "<html><body><script>alert(1)</script ></body></html>",
            errors_spaced,
        )
        self.assertTrue(
            any("executable or non-JSON-LD <script>" in e for e in errors_spaced),
            errors_spaced,
        )

        # Unclosed JSON-LD <script> tag.
        errors_unclosed: list[str] = []
        verify_site_mod.validate_scripts(
            "unclosed.html",
            '<html><body><script type="application/ld+json">{"@context":"https://schema.org"}',
            errors_unclosed,
        )
        self.assertTrue(
            any("malformed or unclosed <script>" in e for e in errors_unclosed),
            errors_unclosed,
        )

        # Truncated <script start tag without closing '>'.
        errors_truncated: list[str] = []
        verify_site_mod.validate_scripts(
            "truncated.html",
            '<html><body><script type="application/ld+json"',
            errors_truncated,
        )
        self.assertTrue(
            any("malformed or unclosed <script>" in e for e in errors_truncated),
            errors_truncated,
        )

        # Self-closing <script /> tag and stray </script>.
        errors_self_closing: list[str] = []
        verify_site_mod.validate_scripts(
            "selfclose.html",
            '<html><body><script src="/evil.js" /></script></body></html>',
            errors_self_closing,
        )
        self.assertTrue(
            any("malformed self-closing <script>" in e for e in errors_self_closing),
            errors_self_closing,
        )
        self.assertTrue(
            any("malformed or unclosed <script>" in e for e in errors_self_closing),
            errors_self_closing,
        )

        # Valid JSON-LD script passes cleanly.
        errors_valid: list[str] = []
        verify_site_mod.validate_scripts(
            "valid.html",
            '<html><body><script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization"}</script></body></html>',
            errors_valid,
        )
        self.assertEqual(errors_valid, [])


class SubmitIndexNowTests(unittest.TestCase):
    def test_load_key_valid_and_invalid(self) -> None:
        key_path = REPO_ROOT / verify_site_mod.INDEXNOW_KEY_FILE
        self.assertEqual(indexnow_mod.load_key(key_path), key_path.stem)

        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / ("a" * 32 + ".txt")
            bad.write_text("b" * 32, encoding="utf-8")
            with self.assertRaises(ValueError):
                indexnow_mod.load_key(bad)

            not_hex = Path(tmp) / "not-hex.txt"
            not_hex.write_text("not-a-valid-key", encoding="utf-8")
            with self.assertRaises(ValueError):
                indexnow_mod.load_key(not_hex)

    def test_load_sitemap_urls_dedup_exclude_and_host_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sm = Path(tmp) / "sitemap.xml"
            sm.write_text(
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                "<url><loc>https://titanhold.ca/</loc></url>"
                "<url><loc>https://titanhold.ca/</loc></url>"
                "<url><loc>https://titanhold.ca/page/2/</loc></url>"
                "</urlset>",
                encoding="utf-8",
            )
            urls = indexnow_mod.load_sitemap_urls(sm, "titanhold.ca", ["/page/"])
            self.assertEqual(urls, ["https://titanhold.ca/"])

            with self.assertRaises(ValueError):
                indexnow_mod.load_sitemap_urls(sm, "other.example", [])

    def test_submit_closes_http_error(self) -> None:
        closed = {"flag": False}

        class TrackingHTTPError(urllib.error.HTTPError):
            def close(self) -> None:
                closed["flag"] = True
                super().close()

        err = TrackingHTTPError(
            "https://api.indexnow.org/indexnow",
            429,
            "Too Many Requests",
            hdrs=None,
            fp=io.BytesIO(b"rate limited"),
        )
        fake_opener = mock.Mock()
        fake_opener.open.side_effect = err
        with mock.patch.object(indexnow_mod, "_build_opener", return_value=fake_opener):
            status, body = indexnow_mod.submit("https://api.indexnow.org/indexnow", {"host": "titanhold.ca"}, 5.0)
        self.assertEqual(status, 429)
        self.assertEqual(body, "rate limited")
        self.assertTrue(closed["flag"])

    def test_endpoint_validation_and_no_redirect(self) -> None:
        self.assertEqual(
            indexnow_mod.validate_endpoint("https://api.indexnow.org/indexnow"),
            "https://api.indexnow.org/indexnow",
        )
        for bad in (
            "http://api.indexnow.org/indexnow",
            "file:///etc/passwd",
            "https://evil.example/indexnow",
            "https://user:pass@api.indexnow.org/indexnow",
            "https://api.indexnow.org:8443/indexnow",
        ):
            with self.assertRaises(ValueError, msg=bad):
                indexnow_mod.validate_endpoint(bad)
        handler = indexnow_mod._NoRedirectHandler()
        self.assertIsNone(handler.redirect_request(None, None, 307, "Temp", {}, "https://evil.example/"))

    def test_submit_with_retries_backoff_and_non_retryable(self) -> None:
        sleeps: list[float] = []
        with mock.patch.object(indexnow_mod.time, "sleep", side_effect=sleeps.append):
            with mock.patch.object(
                indexnow_mod,
                "submit",
                side_effect=[(429, "slow down"), (503, "busy"), (200, "ok")],
            ):
                status, body = indexnow_mod.submit_with_retries(
                    "https://api.indexnow.org/indexnow",
                    {"host": "titanhold.ca"},
                    5.0,
                    retries=2,
                    retry_delay=1.5,
                )
        self.assertEqual((status, body), (200, "ok"))
        self.assertEqual(sleeps, [1.5, 3.0])

        sleeps.clear()
        with mock.patch.object(indexnow_mod.time, "sleep", side_effect=sleeps.append):
            with mock.patch.object(indexnow_mod, "submit", return_value=(400, "bad payload")) as m_sub:
                status, body = indexnow_mod.submit_with_retries(
                    "https://api.indexnow.org/indexnow",
                    {"host": "titanhold.ca"},
                    5.0,
                    retries=2,
                    retry_delay=1.0,
                )
        self.assertEqual((status, body), (400, "bad payload"))
        self.assertEqual(m_sub.call_count, 1)
        self.assertEqual(sleeps, [])


if __name__ == "__main__":
    unittest.main()
