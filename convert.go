package vexconv

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/uuid"
	"github.com/openvex/go-vex/pkg/vex"
	"github.com/package-url/packageurl-go"
)

var (
	// ErrNoImage is returned in ModeImage when no product matches ImagePurlTypes.
	ErrNoImage = errors.New("no image product found")

	// ErrMultipleImages is returned in ModeImage when image purls of the
	// preferred type yield different names.
	ErrMultipleImages = errors.New("document names more than one image")

	// ErrImageNotInDocument is returned in ModeImage when Options.Image is
	// set and the document names images, but none of them is Options.Image.
	ErrImageNotInDocument = errors.New("document does not name Options.Image")
)

// FromOpenVEX builds a CycloneDX VEX BOM from an OpenVEX document.
// It does not modify doc.
//
// Every statement must pass go-vex's Statement.Validate, otherwise the whole
// document is rejected. Only the effective statement counts: per CVE
// (ModeImage) or per CVE and purl (ModeComponent), the latest one by
// timestamp wins (statement timestamp, else document timestamp; file order on
// ties). Vulnerabilities are emitted sorted by CVE, so the output does not
// depend on the statement order in the file.
//
// A vulnerability name without a source in SourceByIDPrefix is replaced by its
// first alias that has one (see primaryName), before any of the above.
func FromOpenVEX(doc *vex.VEX, opts Options) (*cdx.BOM, Report, error) {
	if doc == nil {
		return nil, Report{}, errors.New("nil document")
	}
	if err := opts.Validate(); err != nil {
		return nil, Report{}, err
	}
	report := Report{Statements: len(doc.Statements)}

	for _, stmt := range doc.Statements {
		if err := stmt.Validate(); err != nil {
			return nil, report, fmt.Errorf("statement %q (%s): %w", stmt.ID, stmt.Vulnerability.Name, err)
		}
	}

	bom := cdx.NewBOM()
	bom.SerialNumber = serialNumber(doc)
	stmts := sortedStatements(doc, opts.SourceByIDPrefix)
	bom.Metadata = &cdx.Metadata{}
	// last_updated first: Docker updates the VEX of a digest without
	// changing timestamp or version (decision #8,
	// https://github.com/LanceTheDev/vexconv/issues/14).
	if t := cmp.Or(doc.LastUpdated, doc.Timestamp); t != nil {
		bom.Metadata.Timestamp = t.Format(time.RFC3339)
	}
	if doc.Author != "" {
		bom.Metadata.Authors = &[]cdx.OrganizationalContact{{Name: doc.Author}}
	}
	if doc.AuthorRole != "" {
		bom.Metadata.Properties = &[]cdx.Property{{Name: "openvex:role", Value: doc.AuthorRole}}
	}

	var vulns []cdx.Vulnerability
	var err error
	switch opts.Mode {
	case ModeImage:
		vulns, err = convertImageMode(bom, doc, stmts, opts, &report)
	case ModeComponent:
		vulns, err = convertComponentMode(bom, stmts, opts, &report)
	}
	if err != nil {
		return nil, report, err
	}
	if len(vulns) > 0 {
		bom.Vulnerabilities = &vulns
	}
	return bom, report, nil
}

// serialNumber derives a stable serial from the document's @id and version
// (docs/decisions.md #5). Without @id there is no stable input, so the
// optional serialNumber is left out.
func serialNumber(doc *vex.VEX) string {
	if doc.ID == "" {
		return ""
	}
	name := fmt.Sprintf("%s#%d", doc.ID, doc.Version)
	return "urn:uuid:" + uuid.NewSHA1(uuid.NameSpaceURL, []byte(name)).String()
}

// sortedStatements returns a sorted copy of the statements: by CVE, then by
// timestamp, stable on ties. Sorting a clone keeps doc untouched (go-vex's
// EffectiveStatement sorts doc.Statements in place).
//
// Names are replaced by primaryName first, so sorting and the
// latest-statement-per-vulnerability rule work on the ID that is emitted.
func sortedStatements(doc *vex.VEX, byPrefix map[string]string) []vex.Statement {
	stmts := slices.Clone(doc.Statements)
	for i := range stmts {
		stmts[i].Vulnerability = primaryName(stmts[i].Vulnerability, byPrefix)
	}
	var docTime time.Time
	if doc.Timestamp != nil {
		docTime = *doc.Timestamp
	}
	vex.SortStatements(stmts, docTime)
	return stmts
}

// primaryName returns v with its first alias that has a source as Name, and
// the old Name in that alias's place, if Name itself has no source. Otherwise
// v is returned unchanged.
//
// DHI names vulnerabilities by its own IDs and gives the CVE only as alias:
//
//	{"name": "DHI-25zm-wcir-4oua-v7td", "aliases": ["CVE-2026-88831"]}
//
// DT 5.2.2 resolves a VEX vulnerability by its exact ID and ignores aliases,
// so "DHI-…" never matches a finding; "CVE-2026-88831" with source NVD does.
// The aliases slice is copied, so the caller's document stays untouched.
func primaryName(v vex.Vulnerability, byPrefix map[string]string) vex.Vulnerability {
	if sourceFor(string(v.Name), byPrefix) != nil {
		return v
	}
	for i, alias := range v.Aliases {
		if sourceFor(string(alias), byPrefix) == nil {
			continue
		}
		v.Aliases = slices.Clone(v.Aliases)
		v.Aliases[i] = v.Name
		v.Name = alias
		return v
	}
	return v
}

// convertImageMode sets the image as metadata.component and converts the
// latest statement per CVE among those that name the image.
func convertImageMode(bom *cdx.BOM, doc *vex.VEX, stmts []vex.Statement, opts Options, report *Report) ([]cdx.Vulnerability, error) {
	img, namesImage, err := imageTarget(doc, opts)
	if err != nil {
		return nil, err
	}
	bom.Metadata.Component = &cdx.Component{
		Type:       cdx.ComponentTypeContainer,
		BOMRef:     img.Purl,
		Name:       img.Name,
		Version:    img.Version,
		PackageURL: img.Purl,
	}

	// Index of the latest statement per CVE; later entries overwrite.
	latest := map[vex.VulnerabilityID]int{}
	for i, stmt := range stmts {
		if namesImage(stmt) {
			latest[stmt.Vulnerability.Name] = i
		}
	}

	var vulns []cdx.Vulnerability
	for i, stmt := range stmts {
		switch {
		case !namesImage(stmt):
			report.SkippedNoImage++
			continue
		case latest[stmt.Vulnerability.Name] != i:
			report.Superseded++
			continue
		}
		if err := appendVuln(&vulns, stmt, []string{img.Purl}, opts, report); err != nil {
			return nil, err
		}
	}
	return vulns, nil
}

// convertComponentMode turns every versioned package purl into a component
// and converts each statement for the purls it is the latest statement for.
// Image purls are not components: DT never matches them against packages.
func convertComponentMode(bom *cdx.BOM, stmts []vex.Statement, opts Options, report *Report) ([]cdx.Vulnerability, error) {
	type key struct {
		vuln vex.VulnerabilityID
		purl string
	}
	purlsOf := make([][]string, len(stmts)) // versioned package purls per statement
	latest := map[key]int{}
	var components []cdx.Component
	seen := map[string]bool{}

	for i, stmt := range stmts {
		for _, id := range packageIDs(stmt) {
			switch {
			case isImagePurl(id, opts.ImagePurlTypes):
				continue
			case !hasVersion(id):
				report.SkippedVersionlessPurls++
				continue
			}
			purlsOf[i] = append(purlsOf[i], id)
			latest[key{stmt.Vulnerability.Name, id}] = i
			if !seen[id] {
				seen[id] = true
				c, err := componentFromPurl(id)
				if err != nil {
					return nil, err
				}
				components = append(components, c)
			}
		}
	}
	if len(components) > 0 {
		bom.Components = &components
	}

	var vulns []cdx.Vulnerability
	for i, stmt := range stmts {
		if len(purlsOf[i]) == 0 {
			report.SkippedNoComponent++
			continue
		}
		var refs []string
		for _, id := range purlsOf[i] {
			if latest[key{stmt.Vulnerability.Name, id}] == i {
				refs = append(refs, id)
			}
		}
		if len(refs) == 0 {
			report.Superseded++
			continue
		}
		if err := appendVuln(&vulns, stmt, refs, opts, report); err != nil {
			return nil, err
		}
	}
	return vulns, nil
}

// appendVuln converts stmt and appends it, counting the outcome.
func appendVuln(vulns *[]cdx.Vulnerability, stmt vex.Statement, refs []string, opts Options, report *Report) error {
	v, ok, err := convertStatement(stmt, refs, opts)
	switch {
	case err != nil:
		return err
	case !ok:
		report.SkippedUnderInvestigation++
	default:
		*vulns = append(*vulns, v)
		report.Converted++
	}
	return nil
}

// packageIDs returns the ids of all products and their subcomponents, in
// document order, without duplicates within the statement.
func packageIDs(stmt vex.Statement) []string {
	var ids []string
	add := func(id string) {
		if id != "" && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	for _, p := range stmt.Products {
		add(productPurl(p.Component))
		for _, s := range p.Subcomponents {
			add(productPurl(s.Component))
		}
	}
	return ids
}

// componentFromPurl builds a library component whose bom-ref is the purl.
// Group is the purl namespace, so DT's group+name+version fallback match
// stays as narrow as possible.
func componentFromPurl(id string) (cdx.Component, error) {
	p, err := packageurl.FromString(id)
	if err != nil {
		return cdx.Component{}, fmt.Errorf("parse purl %q: %w", id, err)
	}
	return cdx.Component{
		Type:       cdx.ComponentTypeLibrary,
		BOMRef:     id,
		Group:      p.Namespace,
		Name:       p.Name,
		Version:    p.Version,
		PackageURL: id,
	}, nil
}

// imageTarget returns the image for metadata.component and a predicate for
// the statements that apply to it (docs/decisions.md #9).
//
// Without Options.Image, the image comes from the document (findImage), and a
// statement applies if it names any image purl.
//
// With Options.Image, that image is used, also if the document names one:
//   - no statement names an image purl: every statement applies (VEX from an
//     attestation, where the subject identifies the image);
//   - otherwise only statements with a matching image purl apply. If both
//     carry a digest, only the digests are compared: a digest identifies the
//     content, while the name differs for a mirror (DHI writes
//     "pkg:oci/busybox@sha256:…" without a registry). Without a digest on both
//     sides, the names must be equal. If no statement matches, the result is ErrImageNotInDocument with the names found,
//     instead of an empty VEX that would change nothing in DT unnoticed.
func imageTarget(doc *vex.VEX, opts Options) (imageRef, func(vex.Statement) bool, error) {
	imagePurls := func(stmt vex.Statement) []imageRef {
		var refs []imageRef
		for _, p := range stmt.Products {
			id := productPurl(p.Component)
			if !isImagePurl(id, opts.ImagePurlTypes) {
				continue
			}
			// Validate only allows oci and docker, which imageFromPurl handles.
			if ref, err := imageFromPurl(id); err == nil {
				refs = append(refs, ref)
			}
		}
		return refs
	}

	if opts.Image == "" {
		img, err := findImage(doc, opts.ImagePurlTypes)
		namesImage := func(stmt vex.Statement) bool { return len(imagePurls(stmt)) > 0 }
		return img, namesImage, err
	}

	img, err := parseImageRef(opts.Image)
	if err != nil {
		return imageRef{}, nil, err
	}
	matches := func(ref imageRef) bool {
		if ref.Version != "" && img.Version != "" {
			return ref.Version == img.Version
		}
		return ref.Name == img.Name
	}
	namesImage := func(stmt vex.Statement) bool { return slices.ContainsFunc(imagePurls(stmt), matches) }

	// Returns at the first image purl matching Options.Image; collects the others.
	var otherImages []string
	for _, stmt := range doc.Statements {
		for _, ref := range imagePurls(stmt) {
			if matches(ref) {
				return img, namesImage, nil
			}
			otherImages = append(otherImages, ref.Name+versionSuffix(ref.Version))
		}
	}
	// No match: either the document has no image purls at all (all statements
	// apply), or it names only other images (error).
	if len(otherImages) == 0 {
		return img, func(vex.Statement) bool { return true }, nil
	}
	slices.Sort(otherImages)
	return imageRef{}, nil, fmt.Errorf("%w: want %s, document names %s",
		ErrImageNotInDocument, img.Name+versionSuffix(img.Version), strings.Join(slices.Compact(otherImages), ", "))
}

// versionSuffix formats an image version for error messages.
func versionSuffix(v string) string {
	if v == "" {
		return ""
	}
	return "@" + v
}

// findImage returns the image the document is about. imageTypes is the
// order of preference (default oci before docker); the first type that
// yields a name wins. DHI repeats the image in every statement under up to
// three purls (pkg:docker/dhi/traefik, pkg:oci/dhi.io%2Ftraefik,
// pkg:oci/traefik?repository_url=dhi.io).
// All image purls of the preferred type must yield the same name, else
// error; names are compared only within one type (docs/decisions.md #1+2).
//
// Only top-level products are considered; subcomponents are packages.
// The returned ref prefers a purl with a version (digest), so Version and
// Purl come from the same purl. Two different versions for the same name
// are also ErrMultipleImages.
func findImage(doc *vex.VEX, imageTypes []string) (imageRef, error) {
	for _, typ := range imageTypes {
		var img imageRef
		found := false
		for _, stmt := range doc.Statements {
			for _, prod := range stmt.Products {
				id := productPurl(prod.Component)
				if !isImagePurl(id, []string{typ}) {
					continue
				}
				ref, err := imageFromPurl(id)
				if err != nil {
					return imageRef{}, err
				}
				if !found {
					img, found = ref, true
					continue
				}
				if ref.Name != img.Name {
					return imageRef{}, fmt.Errorf("%w: %q and %q (type %s)", ErrMultipleImages, img.Name, ref.Name, typ)
				}
				switch {
				case ref.Version == "" || ref.Version == img.Version:
				case img.Version == "":
					img = ref
				default:
					return imageRef{}, fmt.Errorf("%w: %s has versions %q and %q", ErrMultipleImages, img.Name, img.Version, ref.Version)
				}
			}
		}
		if found {
			return img, nil
		}
	}
	return imageRef{}, ErrNoImage
}

// convertStatement maps one OpenVEX statement to one CycloneDX vulnerability.
// ok is false when the statement is dropped (under_investigation with
// IncludeUnderInvestigation=false; counted in Report.SkippedUnderInvestigation).
// refs are the bom-refs its affects[] point to; the caller decides them per
// Mode and must not pass an empty list.
//
// A missing vulnerability name, an unknown status or empty refs are errors:
// the document is invalid, or FromOpenVEX has a bug.
func convertStatement(stmt vex.Statement, refs []string, opts Options) (v cdx.Vulnerability, ok bool, err error) {
	id := string(stmt.Vulnerability.Name)
	if id == "" {
		return cdx.Vulnerability{}, false, fmt.Errorf("statement %q: no vulnerability name", stmt.ID)
	}
	state, known := mapStatus(stmt.Status)
	if !known {
		return cdx.Vulnerability{}, false, fmt.Errorf("statement %q (%s): unknown status %q", stmt.ID, id, stmt.Status)
	}
	if stmt.Status == vex.StatusUnderInvestigation && !opts.IncludeUnderInvestigation {
		return cdx.Vulnerability{}, false, nil
	}
	if len(refs) == 0 {
		return cdx.Vulnerability{}, false, fmt.Errorf("statement %q (%s): no affects refs", stmt.ID, id)
	}

	affects := make([]cdx.Affects, 0, len(refs))
	for _, ref := range refs {
		affects = append(affects, cdx.Affects{Ref: ref})
	}

	return cdx.Vulnerability{
		ID:     id,
		Source: sourceFor(id, opts.SourceByIDPrefix),
		Analysis: &cdx.VulnerabilityAnalysis{
			State:         state,
			Justification: opts.Justifications[stmt.Justification], // missing key: empty
			Detail:        analysisDetail(stmt),
		},
		Affects: &affects,
	}, true, nil
}

// analysisDetail keeps what the mapping loses (docs/decisions.md #6): the
// vulnerability aliases, the original OpenVEX justification, status_notes,
// impact_statement and action_statement, one per line, empty parts left out.
//
//	aliases: DHI-25zm-wcir-4oua-v7td
//	justification: inline_mitigations_already_exist
//	This glibc build includes the upstream fix for …
//
// action_statement (required for affected) would fit CycloneDX
// vulnerability.recommendation, but DT's importer only reads analysis and
// ratings, so it goes here to stay visible in DT.
func analysisDetail(stmt vex.Statement) string {
	var lines []string
	if len(stmt.Vulnerability.Aliases) > 0 {
		aliases := make([]string, len(stmt.Vulnerability.Aliases))
		for i, a := range stmt.Vulnerability.Aliases {
			aliases[i] = string(a)
		}
		lines = append(lines, "aliases: "+strings.Join(aliases, ", "))
	}
	if stmt.Justification != "" {
		lines = append(lines, "justification: "+string(stmt.Justification))
	}
	for _, s := range []string{stmt.StatusNotes, stmt.ImpactStatement} {
		if s = strings.TrimSpace(s); s != "" {
			lines = append(lines, s)
		}
	}
	if s := strings.TrimSpace(stmt.ActionStatement); s != "" {
		lines = append(lines, "action: "+s)
	}
	return strings.Join(lines, "\n")
}

// mapStatus maps OpenVEX status to CycloneDX analysis state:
//
//	not_affected        -> not_affected
//	fixed               -> resolved
//	affected            -> exploitable
//	under_investigation -> in_triage
//
// ok is false for an empty or unknown status. mapStatus is a pure mapping;
// convertStatement decides whether in_triage is emitted at all (see
// Options.IncludeUnderInvestigation for why it's dropped by default).
func mapStatus(s vex.Status) (state cdx.ImpactAnalysisState, ok bool) {
	switch s {
	case vex.StatusNotAffected:
		return cdx.IASNotAffected, true
	case vex.StatusFixed:
		return cdx.IASResolved, true
	case vex.StatusAffected:
		return cdx.IASExploitable, true
	case vex.StatusUnderInvestigation:
		return cdx.IASInTriage, true
	default:
		return "", false
	}
}

// sourceFor returns the CycloneDX source for a vulnerability ID, or nil.
//
// The prefix is the text before the first "-" ("CVE" in "CVE-2025-15558")
// and is looked up exactly, so map keys must match the ID's case. nil (no
// source) lets DT fall back to resolving the ID across all sources.
func sourceFor(id string, byPrefix map[string]string) *cdx.Source {
	prefix, _, found := strings.Cut(id, "-")
	if !found {
		return nil
	}
	name := byPrefix[prefix]
	if name == "" {
		return nil
	}
	return &cdx.Source{Name: name}
}
