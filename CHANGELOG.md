# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.3] - 2026-12-21

### Fixed

- `metadata.timestamp` is the OpenVEX document's `last_updated` if set, otherwise `timestamp` as before. Docker Hardened Images update the VEX of a digest without changing `timestamp` or `version`, so consumers that pick the newest of several converted documents by `metadata.timestamp` saw a tie.

## [0.4.2] - 2026-12-18

### Fixed

- `Options.Image` / `VEXCONV_IMAGE` matches an image in the document by digest alone if both have one. Since 0.4.0, Docker Hardened Images documents failed with `ErrImageNotInDocument` when the given image was a mirror in another registry, because they name the image without a registry (`pkg:oci/busybox@sha256:…` in `identifiers.purl`).

## [0.4.1] - 2026-12-18

### Fixed

- A vulnerability whose name has no source in `SourceByIDPrefix` (e.g. Docker Hardened Images' `DHI-…` IDs) is emitted under its first alias that has one (e.g. `CVE-…` with source `NVD`), so Dependency-Track can match it. The original name appears in `analysis.detail` as `aliases: …`, as do the aliases of all other vulnerabilities.

## [0.4.0] - 2026-12-15

### Added

- Products and subcomponents without a purl in `@id` are identified by `identifiers.purl`, as written by sbom-cve-check (Yocto). `@id` takes precedence when both are set. CPE identifiers are still ignored ([#2](https://github.com/LanceTheDev/vexconv/issues/2)).

## [0.3.0] - 2026-12-10

### Added

- `Options.Image` and `VEXCONV_IMAGE` name the image the document is about, as `registry/repository[@sha256:<digest>]`. Documents without image purls, such as VEX from `docker scout vex get`, apply entirely to that image. In documents that name images, it selects the statements for that image.
- `ErrImageNotInDocument` when the document names images but not the given one.
- `openvex2cdx` suggests `VEXCONV_IMAGE` when a document names no image.

## [0.2.0] - 2026-12-10

### Added

- Container image `ghcr.io/lancethedev/vexconv` (linux/amd64, linux/arm64) and release binaries for Linux and macOS, built with GoReleaser.
- SLSA build provenance attestations for the image and the release archives, verifiable with `gh attestation verify`.
- `openvex2cdx --version`.
- The OpenVEX document's `timestamp`, `author` and `role` are copied to `metadata.timestamp`, `metadata.authors` and the property `openvex:role`. The output stays reproducible: the timestamp comes from the input, not from the conversion.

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

[Unreleased]: https://github.com/LanceTheDev/vexconv/compare/v0.4.3...HEAD
[0.4.3]: https://github.com/LanceTheDev/vexconv/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/LanceTheDev/vexconv/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/LanceTheDev/vexconv/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/LanceTheDev/vexconv/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/LanceTheDev/vexconv/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/LanceTheDev/vexconv/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/LanceTheDev/vexconv/releases/tag/v0.1.0
