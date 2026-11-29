# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions are CalVer `YYYY.M.N`. Releases up to `v2026.11.8` have their notes on the GitHub releases page.

## [Unreleased]

## [2026.11.9] - 2026-11-29

### Changed
- Releases are cut by pushing a `vYYYY.M.N` tag that matches `Cargo.toml` and this changelog, no longer on every merge to main. Release notes come from this file.
- The CSP adds `manifest-src 'self'` and `worker-src 'self'`.
- Follows manifest v2026.11.3: `AGENTS.md` lists deviations by rule ID; CI runs the MSRV check and `oc-check`.
- `assets/tokens.css` is now `assets/00-tokens.css`; uPlot moved to `assets/vendor/`.
