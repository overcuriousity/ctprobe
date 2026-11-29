# AGENTS.md

ctprobe measures the Certificate Transparency ecosystem and searches recent certificates. Operators run it on an internal network.

## Rules

This app follows the overcuriousity dev manifest **v2026.11.3**:
https://github.com/overcuriousity/overcuriousity-dev-manifest/tree/v2026.11.3/manifest

- Language: rust. Kind: web plus daemon. Profile: workbench look and density, with a top bar only.
- Read the manifest files in number order before changing UI, security or ops.
- Before declaring work done, run `manifest/99-review-checklist.md` and `oc-check .`.
- The interface has a German toggle (`assets/i18n.js`); English is the source language. Charts use the vendored uPlot.
- ctprobe's purpose is following public CT logs, so its network function is on by default (OPS-14).

## Deviations

| Rule | Deviation | Why | Status |
|---|---|---|---|
| STK table | No sign-in, sessions, tokens, SQLite or MCP; data lives in fjall (`<data>/kv`) and Parquet. | There are no users; the data volume needs a log-structured store and columnar files. | accepted |
| STK table | Pages are static shells filled by vanilla JS from JSON and SSE, every value placed through `textContent`; no Askama or htmx. | Existing design, owner decision. | accepted |
| LAY-01 | Top bar only: no rail, facets, inspector or status bar. | Owner decision. | accepted |
| COD-06 | Config keys are top-level, not under `[app]`. | Existing configs keep working. | accepted |
| STK-12 | `unsafe_code = "deny"` with `#[allow]` where libc or mmap needs it. | Allowed for FFI; each allow needs a why-comment. | accepted |
| STK-11 | `unwrap` and `expect` are not linted yet. | Not cleaned up yet. | planned |
| VIS-02 | No contrast unit test. | Not written yet. | planned |
| SEC-01 | The CSP lacks `manifest-src 'self'` and `worker-src 'self'`. | Being fixed. | planned |
| SEC-10, SEC-11, SEC-12 | No Host check (421), no `trusted_proxies`, no body limit or rate limiting. | Not built yet. | planned |
| OPS-04 | Releases are tagged by CI on every merge to main; `Cargo.toml` keeps `0.0.0`. | Being changed to deliberate tags. | planned |
| OPS-06, OPS-09 | Releases are glibc builds without an offline bundle; `install.sh` downloads and uses sudo. | Not built yet. | planned |

## Must not change

- `/api/v1` and the `/api/*` routes the pages use. `/api/sql` and `/api/schema` were removed with the SQL page on purpose.
- The installer one-liner, the release asset names `ctprobe-linux-<arch>.tar.gz` and their `.sha256` files.

## Layout

- `src/` the collector, store, query engine and web layer (`src/web/`).
- `assets/` pages, scripts, styles, fonts and icons, embedded in the binary.
- `deploy/` systemd units and default configs shipped in each release.

## Commands

- `cargo test --features mock`
- `cargo clippy --all-targets --features mock -- -D warnings`
- `cargo fmt --check`
- `cargo deny check`
- `shellcheck install.sh`
