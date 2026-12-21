# vexconv

[![CI](https://github.com/LanceTheDev/vexconv/actions/workflows/ci.yml/badge.svg)](https://github.com/LanceTheDev/vexconv/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/LanceTheDev/vexconv.svg)](https://pkg.go.dev/github.com/LanceTheDev/vexconv)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

vexconv converts between VEX (Vulnerability Exploitability eXchange) formats.

It currently implements one direction: **[OpenVEX](https://openvex.dev) → [CycloneDX](https://cyclonedx.org) VEX**, tuned for [Dependency-Track](https://dependencytrack.org) (DT) 5.x. The output is valid CycloneDX that any consumer can read, but the defaults are chosen so DT applies the statements the way their author meant them.

> **Status:** early development (v0.x). The API may change between minor versions.

## Why

Many vendors publish VEX as OpenVEX, for example the [Docker Hardened Images advisories](https://github.com/docker-hardened-images/advisories). Dependency-Track only accepts CycloneDX VEX on `/api/v1/vex` and rejects anything else with HTTP 400. Converting is more than a field mapping:

- OpenVEX statements override each other over time; only the latest one per vulnerability should reach DT.
- OpenVEX often names packages without a version ("any version"). DT matches components by exact version, so a 1:1 conversion silently matches nothing.
- Some OpenVEX justifications have no exact CycloneDX equivalent.
- DT ignores some CycloneDX fields, so information has to go where DT shows it.

## Install

**Container image** (linux/amd64, linux/arm64), from v0.2.0 on:

```sh
docker pull ghcr.io/lancethedev/vexconv:<version>   # e.g. 0.2.0, without "v"
```

The image contains only the static binary on a minimal base without a shell, and runs as nonroot (UID 65532). The input file must be readable for that user, or run the container with your own UID:

```sh
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/w:ro" -w /w \
  ghcr.io/lancethedev/vexconv:<version> dhi-traefik.vex.json > dhi-traefik.cdx.json
```

**Binaries** for Linux and macOS (amd64, arm64) are attached to each [GitHub release](https://github.com/LanceTheDev/vexconv/releases), together with `checksums.txt`.

**From source**, with Go 1.27.3 or later (see `go.mod`):

```sh
go install github.com/LanceTheDev/vexconv/cmd/openvex2cdx@latest
```

`openvex2cdx --version` prints the version.

### Verify a release

Release images and archives carry a signed [SLSA build provenance](https://slsa.dev) attestation, created by the [release workflow](.github/workflows/release.yml) through [GitHub artifact attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations). Verify them with the [GitHub CLI](https://cli.github.com):

```sh
# image (also works for a mirror of the same digest in another registry)
gh attestation verify oci://ghcr.io/lancethedev/vexconv:<version> \
  --repo LanceTheDev/vexconv \
  --signer-workflow LanceTheDev/vexconv/.github/workflows/release.yml

# release archive
gh attestation verify openvex2cdx_<version>_linux_amd64.tar.gz \
  --repo LanceTheDev/vexconv \
  --signer-workflow LanceTheDev/vexconv/.github/workflows/release.yml
```

A successful verification shows that the artifact was built by the release workflow of this repository, from the tagged commit.

## Usage

### Command line

```sh
openvex2cdx dhi-traefik.vex.json > dhi-traefik.cdx.json
```

The CycloneDX JSON goes to stdout. A summary of what was converted and skipped goes to stderr:

```
openvex2cdx: {Statements:171 Converted:122 Superseded:46 SkippedUnderInvestigation:3 SkippedNoImage:0 SkippedVersionlessPurls:0 SkippedNoComponent:0}
```

Configuration is read from environment variables; unset or empty means the library default:

| Variable | Default | Description |
|---|---|---|
| `VEXCONV_MODE` | `image` | `image` or `component`, see [Modes](#modes) |
| `VEXCONV_IMAGE_PURL_TYPES` | `oci,docker` | purl types that identify the image, in order of preference |
| `VEXCONV_IMAGE` | unset | the image the document is about, `registry/repository[@sha256:<hex>]`; see [Image given by the caller](#image-given-by-the-caller) |
| `VEXCONV_INCLUDE_UNDER_INVESTIGATION` | `false` | emit `under_investigation` statements as `in_triage` |
| `VEXCONV_JUSTIFICATIONS` | see [Mapping](#mapping) | per-key overrides, e.g. `inline_mitigations_already_exist=protected_at_runtime` |

Invalid values are rejected before the input file is read.

### Library

```go
import (
	"os"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/openvex/go-vex/pkg/vex"

	"github.com/LanceTheDev/vexconv"
)

func convert(path string) error {
	doc, err := vex.Open(path)
	if err != nil {
		return err
	}
	opts := vexconv.DefaultOptions()
	bom, report, err := vexconv.FromOpenVEX(doc, opts)
	if err != nil {
		return err
	}
	_ = report // counts of converted, superseded and skipped statements
	enc := cdx.NewBOMEncoder(os.Stdout, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	return enc.EncodeVersion(bom, opts.SpecVersion)
}
```

The library never reads environment variables or files and does not log; callers get a `Report` instead. `FromOpenVEX` does not modify its input.

### Uploading to Dependency-Track

```sh
curl -X POST "https://dtrack.example.com/api/v1/vex" \
  -H "X-Api-Key: ${DT_API_KEY}" \
  --form-string "projectName=registry.example.com/traefik" \
  --form-string "projectVersion=3.7.19" \
  -F "vex=@dhi-traefik.cdx.json;type=application/json"
```

The API key needs the `VULNERABILITY_ANALYSIS` permission, and the project must exist (VEX cannot be uploaded to a collection project). DT imports the file asynchronously.

**Note:** a VEX import overwrites existing analyses in DT. If your team has already triaged a finding by hand, an imported statement for the same vulnerability replaces state, justification and suppression.

## How it works

### Modes

| Mode | What `affects[]` points to | Effect in DT |
|---|---|---|
| `image` (default) | the image, written as `metadata.component` | DT applies each statement to every component of the project that has the vulnerability as a finding. Package versions don't matter. |
| `component` | one `components[]` entry per versioned package purl | DT matches each entry by purl, purl without qualifiers, CPE, SWID or group+name+version. Purls without a version are skipped. |

In both modes, a product's purl is its `@id`, or `identifiers.purl` if `@id` is missing or not a purl. Tools such as sbom-cve-check (Yocto) write only `identifiers`.

`image` mode fits documents that describe one container image, such as the Docker Hardened Images VEX files, where one DT project corresponds to one image.

The image name includes the registry. For `pkg:oci` purls the name is derived from `repository_url` and the name (`pkg:oci/traefik?repository_url=dhi.io` → `dhi.io/traefik`), and Docker's non-canonical form `pkg:oci/dhi.io%2Ftraefik` is accepted too. A document that names more than one image is rejected.

#### Image given by the caller

Not every OpenVEX document names its image. VEX taken from an attestation, for example with `docker scout vex get`, is bound to one image digest by the attestation's subject; its statements only name packages. Without help such a document fails with `no image product found`. Pass the image with `VEXCONV_IMAGE` (library: `Options.Image`):

```sh
VEXCONV_IMAGE="dhi.io/traefik@sha256:2c43…" openvex2cdx vex.json > vex.cdx.json
```

- The reference is `registry/repository`, optionally with `@sha256:<digest>`. Tags are rejected, because a VEX statement holds for one image content. The image becomes `metadata.component` as `pkg:oci/traefik@sha256:2c43…?repository_url=dhi.io%2Ftraefik`.
- **Document without image purls:** every statement applies to the given image.
- **Document with image purls:** the given image selects. If both the image purl and the given image have a digest, the statement applies if the digests are equal; the names may differ, so a mirror in another registry works. Otherwise the names must be equal. The other statements are counted as `SkippedNoImage`. If no statement names the given image, the conversion fails with `ErrImageNotInDocument` and lists the images found, instead of producing an empty VEX that would change nothing in DT. `pkg:docker` purls never match by name, because they carry no registry.

`VEXCONV_IMAGE` is only valid in `image` mode.

### Mapping

| OpenVEX status | CycloneDX `analysis.state` |
|---|---|
| `not_affected` | `not_affected` |
| `fixed` | `resolved` |
| `affected` | `exploitable` |
| `under_investigation` | dropped by default, else `in_triage` |

`under_investigation` is dropped by default because importing `in_triage` would reset an existing manual analysis in DT and unsuppress the finding.

| OpenVEX justification | CycloneDX `analysis.justification` |
|---|---|
| `component_not_present` | `code_not_present` |
| `vulnerable_code_not_present` | `code_not_present` |
| `vulnerable_code_not_in_execute_path` | `code_not_reachable` |
| `vulnerable_code_cannot_be_controlled_by_adversary` | `requires_environment` |
| `inline_mitigations_already_exist` | `protected_by_mitigating_control` |

Not all of these are exact equivalents, so `analysis.detail` keeps the vulnerability aliases and the original justification together with `status_notes`, `impact_statement` and `action_statement`:

```
aliases: DHI-25zm-wcir-4oua-v7td
justification: inline_mitigations_already_exist
This glibc build includes the upstream fix for …
```

`action_statement` goes into `detail` rather than `vulnerability.recommendation` because DT's importer only reads the analysis.

Vulnerability IDs get a CycloneDX `source` by prefix (`CVE` → `NVD`, `GHSA` → `GITHUB`), so DT can resolve them unambiguously.

If a vulnerability's name has no source but one of its aliases has, the first such alias becomes the ID. Docker Hardened Images name vulnerabilities by their own IDs and give the CVE only as alias (`"name": "DHI-25zm-wcir-4oua-v7td", "aliases": ["CVE-2026-88831"]`); DT matches VEX by exact ID and ignores aliases, so the `DHI-…` ID would never match a finding. The original name moves to the aliases and stays visible in `analysis.detail`. Statements are deduplicated by this ID, so a `DHI-…` statement and a later one for its CVE count as the same vulnerability.

### Statement history

OpenVEX statements for the same vulnerability override each other over time. vexconv keeps only the effective statement: the latest by timestamp (statement timestamp, else document timestamp; file order on ties), per vulnerability in `image` mode and per vulnerability and purl in `component` mode. If the latest statement is `under_investigation`, nothing is emitted for that vulnerability, so an outdated `not_affected` doesn't survive.

Every statement must pass OpenVEX validation (via `go-vex`); one invalid statement rejects the whole document.

### Reproducible output

Nothing in the output depends on when or where the conversion runs. `metadata.timestamp` is the OpenVEX document's `last_updated`, or its `timestamp` if it has no `last_updated` (omitted if it has neither), not the conversion time, and the `serialNumber` is a UUIDv5 derived from the OpenVEX `@id` and `version`. The same input always produces the same bytes; a new document version produces a new serial number and, usually, a newer timestamp. Docker Hardened Images update a document without changing its `version`, so the serial number can stay the same while `last_updated`, and with it `metadata.timestamp`, moves forward.

The document's `author` goes to `metadata.authors`, and its `role` to the property `openvex:role`.

## Limitations

- In `image` mode, separate statements for the same vulnerability on different packages collapse: only the newest one counts for the whole image.
- In `component` mode, package purls without a version are skipped, because DT cannot match them.
- CPE identifiers (`identifiers.cpe22`, `identifiers.cpe23`) are ignored; a product identified only by CPE is skipped.
- Only OpenVEX → CycloneDX is implemented.

Design decisions and their reasons are recorded in [docs/decisions.md](docs/decisions.md).

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

Please report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## License

Copyright 2026 Lance Dörksen ([@LanceTheDev](https://github.com/LanceTheDev)).

Licensed under the [Apache License, Version 2.0](LICENSE).
