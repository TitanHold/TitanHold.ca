# TitanHold.ca

> [!WARNING]
> **Status: Alpha — Active Development, Not Ready for Public Use.** `TitanHold.ca` is in an early Alpha stage and under active development; APIs, interfaces, and formats may change without notice and it is not yet ready for production or public use. Beta builds are planned for Q1 2027.

Pure-static, strict-CSP organization site for **[titanhold.ca](https://titanhold.ca)** hosted on Cloudflare Pages (zero Workers, zero cookies or ad trackers; aggregate pageviews use cookieless Cloudflare Web Analytics).

## Local Preview & Verification

```powershell
python scripts/verify-site.py
python -m unittest discover -s tests -v
python scripts/submit_indexnow.py --host titanhold.ca --key-file eb9c141c4fb08f0866d8de3e89cede52.txt --sitemap sitemap.xml --dry-run
python -m http.server 8080
```

## GitHub Actions Deployment

[`deploy.yml`](.github/workflows/deploy.yml) deploys the allowlisted static bundle to Cloudflare Pages project `titanhold` inside the protected `production` GitHub Environment.

Required `production` environment secrets:
- `CLOUDFLARE_ACCOUNT_ID`
- `CLOUDFLARE_API_TOKEN` — Cloudflare Account API Token scoped strictly to `Account -> Cloudflare Pages -> Edit` on your account.

## Brand Assets

| Asset | Path | Notes |
| --- | --- | --- |
| Mark (hex bolt "T") | `assets/img/mark.svg` | Also used as `favicon.svg` and in the GitHub org profile |
| Apple touch icon | `assets/img/apple-touch-icon.png` | 180×180, mark on `#0b1018` |
| Social card | `assets/img/og-card.png` | 1200×630 Open Graph / Twitter image |
| Display font | `assets/fonts/space-grotesk-latin-wght.woff2` | Space Grotesk variable, self-hosted (SIL OFL 1.1, see `OFL-SpaceGrotesk.txt`) |

Palette: background `#0a0e15`, titanium `#e3e9f2` → `#9aa8bc`, accent `#6cb6ff` / `#3d8bfd`.
Tagline: **Security tooling you can read, run offline, and verify.**

## Pure-Static Web & Python Verifier Best Practices

- **100% Pure-Static Cloudflare Pages (Zero Compute):** `titanhold.ca` MUST remain pure static with zero `_worker.js`, zero `wrangler.*` (`wrangler.toml`, `wrangler.jsonc`, `wrangler.json`), and zero Pages Functions (`functions/`). `scripts/verify-site.py` rejects any forbidden Workers/Functions path.
- **Explicit Deploy Allowlist Staging:** `.github/workflows/deploy.yml` stages only explicit allowlisted static assets, `_headers`, and discovery files (`robots.txt`, `sitemap.xml`, `llms.txt`, `llms-full.txt`, IndexNow key, `.well-known/security.txt`, `.well-known/mta-sts.txt`, `.well-known/agent-intake.json`), verified by `validate_deploy_allowlist` inside `scripts/verify-site.py`.
- **Strict Self-Only CSP Without `'unsafe-inline'` (`_headers`):** `_headers` enforces `default-src 'none'`, `style-src 'self'`, `style-src-attr 'none'`, `script-src 'self' https://static.cloudflareinsights.com`, `script-src-attr 'none'`, `object-src 'none'`, `frame-ancestors 'none'`, `COOP: same-origin`, `COEP: require-corp`, `CORP: same-origin`, HSTS preload, and `X-Robots-Tag: noindex, nofollow` on `*.pages.dev`. HTML pages contain zero executable `<script>` tags (non-executable `application/ld+json` only), zero inline `style=` or `on*=` attributes, zero `javascript:`/`data:`/`vbscript:` URIs, and self-hosted fonts/assets only.
- **HTML, CSS & Python Verification Standards:** Run `py scripts/verify-site.py` (or `python3 scripts/verify-site.py`) and `py -m unittest discover -s tests -v` before committing, maintaining BOM-free UTF-8 with Unix LF (`\n`). Target CI quality gates add The Nu Html Checker (`vnu`) or `HTMLHint` for HTML5/ARIA validation, **Stylelint** (`stylelint-config-standard`) for `assets/css/*.css`, **`ruff`** (`ruff check` + `ruff format --check`) for `scripts/*.py` and `tests/*.py`, and **`zizmor`** static workflow auditing across `.github/workflows/*.yml` (with full-SHA pinned actions).

## License

MIT License — see [LICENSE](LICENSE).
