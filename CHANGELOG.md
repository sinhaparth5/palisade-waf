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

- (#325) Install Palisade Pro with `install.sh` (`PALISADE_PRO=1`)
- (#325) Link owners on the free build to Pro pricing
- (#325) Extension hooks for add-ons: sign-in, access scopes, change approval, logs, branding and response checks
- (#325) Send a threat-intel feed's key as a Bearer token

## [3.7.0] - 2026-12-27

- (#399) Rate limit by header, cookie or JWT subject, not only by IP
- (#397) GraphQL guard per service: depth, alias, batch and introspection limits
- (#400) Detect credential stuffing spread across many IPs by tracking failed logins per username
- (#398) Learn API endpoints from traffic and export them as an OpenAPI draft
- (#401) HTTP/2 fingerprint (Akamai format) next to JA4
- (#402) Send security events to a SIEM over syslog (RFC 5424, optional OCSF)
- (#403) Inspect WebSocket messages after the upgrade: size, rate and optional CRS
- (#404) Sequence rules: require an earlier request before a sensitive one
- (#405) Accept Privacy Pass tokens (RFC 9577) in place of the PoW challenge
- (#406) MQTT: proxy listener with protocol checks and connection limits
- (#407) MQTT: device identity from mTLS and per-device topic ACLs
- (#408) MQTT: publish limits, payload schema, and admin pages

[Unreleased]: https://github.com/sinhaparth5/palisade-waf/compare/v3.7.0...main
[3.7.0]: https://github.com/sinhaparth5/palisade-waf/compare/v3.6.1...v3.7.0
