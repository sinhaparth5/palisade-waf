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

## [3.8.0] - 2026-12-29

- (#325) Install Palisade Pro with `install.sh` (`PALISADE_PRO=1`)
- (#325) Link owners on the free build to Pro pricing
- (#325) Extension hooks for add-ons: sign-in, access scopes, change approval, logs, branding and response checks
- (#325) Send a threat-intel feed's key as a Bearer token

[Unreleased]: https://github.com/sinhaparth5/palisade-waf/compare/v3.8.0...main
[3.8.0]: https://github.com/sinhaparth5/palisade-waf/compare/v3.7.0...v3.8.0
