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

- (#377) Nextcloud Sync of files like .vscode, .git/, ... gets blocked

## [3.5.4] - 2026-12-10

- (#375) WebDAV/CalDAV still blocked after #373: 920420 content types, and text/* bodies parsed as URLENCODED

[Unreleased]: https://github.com/sinhaparth5/palisade-waf/compare/v3.5.4...main
[3.5.4]: https://github.com/sinhaparth5/palisade-waf/compare/v3.5.3...v3.5.4
