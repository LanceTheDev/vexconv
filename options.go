package vexconv

import (
	"errors"
	"fmt"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/openvex/go-vex/pkg/vex"
	"github.com/package-url/packageurl-go"
)

// Mode selects how OpenVEX products become CycloneDX affects[] targets.
type Mode string

const (
	// ModeImage emits the image as metadata.component and points every
	// vulnerability's affects[] at it. DT treats such a reference as
	// project-scoped: the analysis lands on every component of the project
	// that has the vulnerability as a finding. Purl versions are irrelevant.
	ModeImage Mode = "image"

	// ModeComponent emits one components[] entry per product/subcomponent
	// purl and points affects[] at those. DT matches each entry by component
	// identity (purl, purl coordinates, cpe, swid, group+name+version), so
	// purls without a version never match.
	ModeComponent Mode = "component"
)

// Options controls FromOpenVEX. Start from DefaultOptions and override fields.
type Options struct {
	Mode Mode

	// ImagePurlTypes lists purl types whose products identify the image
	// itself, in order of preference for deriving the image name (see
	// imageFromPurl), e.g. "pkg:oci/dhi.io%2Ftraefik" or "pkg:docker/dhi/traefik".
	ImagePurlTypes []string

	// Image names the image the document is about, as a reference
	// "registry/repository[@sha256:<hex>]", e.g. "dhi.io/traefik@sha256:…".
	// Only used in ModeImage; empty (default) means the document must name
	// the image itself.
	//
	// When set:
	//   - a document without image purls applies entirely to Image. This is
	//     the case for VEX taken from an attestation (e.g. `docker scout vex
	//     get`), where the attestation subject identifies the image and the
	//     statements only name packages;
	//   - a document with image purls is filtered: only statements naming
	//     Image (same digest, or same name if either has no digest) count, the rest is counted in Report.SkippedNoImage.
	//
	// Tags are not accepted: a VEX statement holds for one image content, so
	// the reference names the repository and, optionally, the digest.
	Image string

	// SourceByIDPrefix maps a vulnerability ID prefix (text before the first
	// "-") to CycloneDX source.name. DT resolves the vulnerability by
	// source+ID when the source is known, else by ID across all sources and
	// skips ambiguous IDs.
	SourceByIDPrefix map[string]string

	// Justifications maps OpenVEX justifications to CycloneDX ones.
	// A missing key leaves analysis.justification empty.
	Justifications map[vex.Justification]cdx.ImpactAnalysisJustification

	// IncludeUnderInvestigation emits under_investigation statements as
	// in_triage. When false (default), those statements are dropped.
	//
	// Dropped by default because a VEX import overwrites existing analyses:
	// DT 5.2.2 (AnalysisQueryManager.makeAnalysis) replaces state,
	// justification and suppression whenever the imported value differs.
	// An in_triage import would reset a manual EXPLOITABLE or NOT_AFFECTED
	// to IN_TRIAGE and unsuppress the finding, although the vendor only says
	// "not decided yet". The final not_affected/affected statement arrives
	// with a later document version.
	IncludeUnderInvestigation bool

	// SpecVersion is the CycloneDX spec version to encode.
	SpecVersion cdx.SpecVersion
}

// DefaultOptions returns the recommended defaults for DT 5.x.
func DefaultOptions() Options {
	return Options{
		Mode:           ModeImage,
		ImagePurlTypes: []string{"oci", "docker"},
		SourceByIDPrefix: map[string]string{
			// Values must be DT source names (DT 5.2.2: NVD, GITHUB, VULNDB,
			// OSSINDEX, INTERNAL, OSV, SNYK, CX, JVN, UNKNOWN).
			"CVE":  "NVD",
			"GHSA": "GITHUB",
		},
		// The OpenVEX -> CycloneDX justifications don't map 1:1 for every value.
		// Rows marked (judgement) are choices; the original value also goes into analysis.detail.
		Justifications: map[vex.Justification]cdx.ImpactAnalysisJustification{
			vex.ComponentNotPresent:                         cdx.IAJCodeNotPresent, // (judgement)
			vex.VulnerableCodeNotPresent:                    cdx.IAJCodeNotPresent,
			vex.VulnerableCodeNotInExecutePath:              cdx.IAJCodeNotReachable,
			vex.VulnerableCodeCannotBeControlledByAdversary: cdx.IAJRequiresEnvironment,          // (judgement)
			vex.InlineMitigationsAlreadyExist:               cdx.IAJProtectedByMitigatingControl, // (judgement)
		},
		IncludeUnderInvestigation: false,              // docs/decisions.md #4
		SpecVersion:               cdx.SpecVersion1_6, // docs/decisions.md #7 (DT 5.2.2 accepts 1.2-1.7)
	}
}

// Validate reports option values FromOpenVEX cannot work with. It checks all
// fields and returns every problem at once (errors.Join).
func (o Options) Validate() error {
	var errs []error

	switch o.Mode {
	case ModeImage:
		if len(o.ImagePurlTypes) == 0 {
			errs = append(errs, errors.New("ImagePurlTypes: empty, ModeImage needs at least one type"))
		}
		if o.Image != "" {
			if _, err := parseImageRef(o.Image); err != nil {
				errs = append(errs, fmt.Errorf("Image: %w", err))
			}
		}
	case ModeComponent:
		// Rejected rather than ignored: a caller passing an image expects it
		// to be used.
		if o.Image != "" {
			errs = append(errs, errors.New("Image: only used in ModeImage"))
		}
	default:
		errs = append(errs, fmt.Errorf("Mode: unknown value %q (want %q or %q)", o.Mode, ModeImage, ModeComponent))
	}

	// imageFromPurl only derives names for these types; any other type
	// would be recognized as image but fail later.
	for _, t := range o.ImagePurlTypes {
		if !strings.EqualFold(t, packageurl.TypeOCI) && !strings.EqualFold(t, packageurl.TypeDocker) {
			errs = append(errs, fmt.Errorf("ImagePurlTypes: unsupported type %q (want oci or docker)", t))
		}
	}

	for from, to := range o.Justifications {
		if !from.Valid() {
			errs = append(errs, fmt.Errorf("Justifications: unknown OpenVEX justification %q", from))
		}
		if !validCDXJustification(to) {
			errs = append(errs, fmt.Errorf("Justifications: unknown CycloneDX justification %q for %q", to, from))
		}
	}

	// vulnerabilities[] exists since CycloneDX 1.4; DT 5.2.2 accepts up to 1.7.
	if o.SpecVersion < cdx.SpecVersion1_4 || o.SpecVersion > cdx.SpecVersion1_7 {
		errs = append(errs, fmt.Errorf("SpecVersion: %s not supported (want 1.4 to 1.7)", o.SpecVersion))
	}

	return errors.Join(errs...)
}

// validCDXJustification reports whether j is a CycloneDX impact analysis
// justification. cyclonedx-go has no such check.
func validCDXJustification(j cdx.ImpactAnalysisJustification) bool {
	switch j {
	case cdx.IAJCodeNotPresent,
		cdx.IAJCodeNotReachable,
		cdx.IAJRequiresConfiguration,
		cdx.IAJRequiresDependency,
		cdx.IAJRequiresEnvironment,
		cdx.IAJProtectedByCompiler,
		cdx.IAJProtectedAtRuntime,
		cdx.IAJProtectedAtPerimeter,
		cdx.IAJProtectedByMitigatingControl:
		return true
	default:
		return false
	}
}
