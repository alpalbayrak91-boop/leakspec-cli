# Changelog

All notable changes to `leakspec-cli` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Added `CHANGELOG.md` following Keep a Changelog 1.1.0.
- Added `.well-known/funding-manifest-urls`, `funding.json`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CITATION.cff`, and `.zenodo.json`.

### Changed
- Aligned `CITATION.cff` and `.zenodo.json` author and ORCID metadata.

## [3.1.0] - 2026-11-29

### Added
- Closed LS31-D1..D7 verification gates and enforced 7-way 3.1.0 version parity.
- Added LS-DATA-001 fail-open coverage gate (`rc=3`) and SARIF 2.1.0 version parity.
- Added Layer 6 CRELT, AgentLens/BACGUARD, AST Vendi auditor, and 23 Lean 4.36.0 soundness theorems.

### Changed
- Optimized `causal_ols_residual` to run under 12 seconds on the `d10` benchmark profile.
- Hardened CSV scanner for UTF-8 BOM headers (LS29-D1) and UTC-normalized ISO-8601 timestamps (LS29-D2).

## [2.7.0] - 2026-11-28

### Added
- Released 5-layer causal, statistical, LSH, SARIF 2.1.0, and Lean 4 leakage verification suite.
- Added browser-local LeakSpec v2.0 interactive playground for GitHub Pages.

## [0.1.0] - 2026-11-20

### Added
- Initial zero-dependency Python CLI release for data-leakage detection.
