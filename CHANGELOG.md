# Changelog

All notable changes to **Palisade** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This file deliberately keeps only two sections: **[Unreleased]**, where changes
accumulate, and the **most recently published version**, kept so the current
release is readable without leaving the repo. `make tag VERSION=vX.Y.Z` promotes
Unreleased into a new version section, drops the previous one, and opens a fresh
Unreleased — older entries stay available in their git tags and GitHub releases
rather than growing this file forever.

## [Unreleased]

- (#395) matched_rules is always empty for WAF blocks
- (#396) WebDAV PUT still blocked by 920420 for ordinary file types (follow-up to #375)

## [3.6.0] - 2026-12-27

- (#387) healthcheck fails when the WAF listens on 80/443 with a self-signed default cert (no way to skip TLS verification)
- (#389) Per-service path option to stream large uploads without body inspection (Immich)
- (#390) Show which CRS rules contributed to a 949110 block

[Unreleased]: https://github.com/sinhaparth5/palisade-waf/compare/v3.6.0...main
[3.6.0]: https://github.com/sinhaparth5/palisade-waf/compare/v3.5.7...v3.6.0
