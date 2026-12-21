# Design decisions

Status: **Draft**. The Converter section has not been implemented yet.

## Formats and target

- Input is OpenVEX (parsed with `openvex/go-vex`); output is CycloneDX VEX (`CycloneDX/cyclonedx-go`).
- The target is Dependency-Track 5.x via `/api/v1/vex`.
- The library never reads env vars or files. `cmd/openvex2cdx` maps env vars to `Options` with `caarlos0/env/v11`.

## Image identity

- `ModeImage` is the default. The image becomes `metadata.component`, and every `affects[].ref` points to it. DT then applies each statement project-wide.
- The image name includes the registry (`dhi.io/traefik`). Rules: see `imageFromPurl` in `purl.go`.
- `ImagePurlTypes` sets the order of preference (default `oci, docker`). Docker purls are recognized, but they only supply the name when no oci purl exists.
- The purl version (the digest) goes into `metadata.component.version`.

## Product purls

- A product's or subcomponent's purl is its `@id` if that parses as a purl, else `identifiers.purl` if that parses, else none (`productPurl` in `purl.go`). Image detection (`findImage`, `Options.Image` selection) and `ModeComponent` use the same rule.
- `@id` takes precedence when both are set. Reason: `@id` is the component's primary identifier in OpenVEX; `identifiers` is optional.
- A product without a usable purl is ignored, as before for non-purl `@id`s. Reason: OpenVEX makes `@id` optional, and tools such as sbom-cve-check (Yocto) write only `identifiers` (issue #2). CPE identifiers: see Known limitations.

## Purls without a version

- They get no default version such as `latest`. In OpenVEX a versionless purl means "any version", while DT compares versions exactly.
- In `ModeComponent` they are skipped and counted in `Report.SkippedVersionlessPurls`.

## Converter

| # | Case | Decision |
|---|------|----------|
| 1+2 | More than one image in a document | Error if the image purls of the preferred type yield different names. Names are compared only within one type, because docker (`dhi/traefik`) and oci (`dhi.io/traefik`) always differ. Reason: in `ModeImage` every statement applies project-wide, so another image's statement would suppress findings in the wrong project. Several purls for the same image are fine |
| 3 | `ModeImage`: a statement without an image product | Skip it and count it in `Report.SkippedNoImage` |
| 4 | `under_investigation` | Drop it by default (`IncludeUnderInvestigation=false`) and count it. Reason: an import overwrites existing analyses in DT, so `in_triage` would reset a manual analysis and unsuppress the finding. See the comment on `Options.IncludeUnderInvestigation` |
| 5 | `serialNumber` | UUIDv5 derived from the OpenVEX `@id` and `version` (not time-based), via `github.com/google/uuid` (`uuid.NewSHA1(uuid.NameSpaceURL, …)`; the Go 1.27 standard library `uuid` package only has v4 and v7). Namespace: URL. Name: `<@id>#<version>`, e.g. `https://dhi.docker.com/vex/vex-05b69a…#390`. Reason: deterministic, and v5 is meant for URL/DNS-style names (`@id` is a URL) |
| 6 | `analysis.detail` | Combine the original OpenVEX justification, `status_notes`, `impact_statement` and `action_statement` (as `action: …`; required for `affected`, and DT ignores `vulnerability.recommendation`). Also the aliases, as `aliases: …` (after #10, they hold the original name) |
| 7 | CycloneDX spec version | 1.6. Verified: the DT 5.2.2 `CycloneDxValidator` accepts JSON specVersion 1.2–1.7 |
| 8 | Document metadata | Copy the OpenVEX document `last_updated` to `metadata.timestamp` (RFC 3339), or `timestamp` if it has no `last_updated`; `author` to `metadata.authors[].name` and `role` to the property `openvex:role`, in both modes; omit what the document doesn't set. Never use the conversion time. Reason: consumers that receive several converted documents for one image (e.g. several attestations on one digest) can pick the newest by `metadata.timestamp`, and the output stays reproducible. `last_updated` first because Docker updates the VEX of an existing DHI digest without changing `timestamp` or `version` (seen on `dhi.io/busybox`: two attestations with `timestamp` 2026-11-09 and `version` 1, `last_updated` 2026-12-18 and 2026-12-21, one statement changed), so `timestamp` alone ties |
| 9 | `Options.Image` (ModeImage only) | Reference `registry/repository[@sha256:<hex>]`; tags, other digest algorithms and empty path segments are rejected, the name is lowercased, no registry is added. Becomes `pkg:oci/<name>@<digest>?repository_url=<full name>` (reads back through `imageFromPurl` to the same name). When set, it is `metadata.component`, also if the document names an image. No image purl in the document: all statements apply (VEX from an attestation, e.g. `docker scout vex get`, where the attestation subject identifies the image). Image purls present: it selects; if both sides have a digest, only the digests are compared, otherwise the names; the rest counts as `SkippedNoImage`; docker purls never match by name (no registry in the name). Reason for ignoring the name when digests are equal: the digest identifies the content, and DHI names its images `pkg:oci/busybox@sha256:…` (in `identifiers.purl`, without `repository_url`), which never equals a mirror like `harbor.example.com/dhi.io/busybox`. No statement matches: `ErrImageNotInDocument` listing the names found, not an empty VEX. Reason: an empty VEX uploads fine and changes nothing in DT, unnoticed. In `ModeComponent` a set `Image` is a validation error |
| 10 | Name without a source, alias with one | Use the first alias whose prefix is in `SourceByIDPrefix` as the vulnerability ID; the original name takes that alias's place in the aliases. Done in `sortedStatements` before sorting, so the latest-statement rule keys on the emitted ID. Always on, no `Options` switch: an ID without a source that DT doesn't know matches nothing anyway. Reason: DHI documents name vulnerabilities `DHI-…` and give the CVE only as alias (all 72 statements of the busybox document); DT 5.2.2 resolves VEX by exact ID only, so none of them matched |

## Known limitations (revisit later)

- **ModeImage collapses statements for the same CVE across different packages.** OpenVEX statements for the same vulnerability override each other over time. In `ModeImage` everything maps onto the one image, so per vulnerability only the latest statement can count. If a document had separate statements for one CVE on different packages (e.g. `not_affected` for glibc and `affected` for musl), only the newest would apply to the whole image. In the DHI traefik sample all 37 CVEs with several statements cover the same packages, so this doesn't happen there. Not resolved yet; see the discussion on effective statements.
- **CPE identifiers are ignored.** Products and subcomponents identified only by `identifiers.cpe22` or `identifiers.cpe23` are not converted. A statement left without a usable purl counts as `SkippedNoComponent` (`ModeComponent`) or `SkippedNoImage` (`ModeImage` without `Image`). Reasons: components and `affects[].ref` are built from purls (`componentFromPurl`), and CPEs from scanners are often wildcard patterns, not IDs. sbom-cve-check, for example, emits `cpe:2.3:*:*:linux_kernel:…` and `cpe:2.3:*:linux:linux:…` for the same kernel, so they can't serve as a `bom-ref`. Supporting them needs its own design (`component.cpe`, `bom-ref`, whether DT's VEX importer can match on CPE at all; unverified). Not a problem for sbom-cve-check, which also emits a purl product in the same statement (issue #2).

## Planned (TODO)

- **Write vulnerability aliases out as separate entries.** DT 5.2.2's importer resolves a vulnerability only by its exact ID (`resolveVulnerability`: source + ID, then ID alone); it doesn't look up aliases. A DT finding stored as `GHSA-…` is therefore not matched by a VEX statement for its alias `CVE-…`, and vice versa. OpenVEX carries aliases in `vulnerability.aliases` (go-vex: `Vulnerability.Aliases`). Idea: emit one CycloneDX vulnerability per name and per alias, each with its own `source` via `SourceByIDPrefix` and the same analysis. Partly done by decision #10, which promotes an alias when the name itself has no source (the DHI case). Still open: a name *with* a source whose finding DT stores under an alias (`CVE-…` vs. `GHSA-…`). Open before implementing: does the DHI sample use `aliases` at all (otherwise alias data would have to come from elsewhere, e.g. OSV); make it the default or an `Options` switch; how to count alias entries in `Report`; how alias entries interact with the latest-statement-per-vulnerability rule (key by name, or by every ID).


## Vulnerability source

- `SourceByIDPrefix` defaults to `CVE -> NVD` and `GHSA -> GITHUB`. Values must be DT source names (DT 5.2.2: `NVD, GITHUB, VULNDB, OSSINDEX, INTERNAL, OSV, SNYK, CX, JVN, UNKNOWN`).
- `mapStatus` is a pure mapping. The decision to drop `under_investigation` is made in `convertStatement`.
- `mapStatus` is a `switch`, not a map. The status mapping follows from the two specs and is not something users configure. A package-level map would be global state that can be changed at runtime. It moves to an `Options` map only if overriding statuses ever becomes a requirement (e.g. `affected -> in_triage`).
