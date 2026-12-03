# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-03

First release. The API may still change in v0.x versions.

### Added

- `FromOpenVEX` converts OpenVEX documents to CycloneDX VEX (spec 1.6), tuned for Dependency-Track 5.x.
- Two modes: `image` (statements apply to the whole image via `metadata.component`) and `component` (one component per versioned package purl).
- Only the latest statement per vulnerability (and purl in `component` mode) is converted.
- Original justification, status notes, impact and action statements are kept in `analysis.detail`.
- Reproducible output: UUIDv5 serial number from the OpenVEX `@id` and `version`, no timestamp.
- `Report` with counts of converted, superseded and skipped statements.
- `openvex2cdx` command, configured through `VEXCONV_*` environment variables.

[Unreleased]: https://github.com/LanceTheDev/vexconv/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/LanceTheDev/vexconv/releases/tag/v0.1.0
