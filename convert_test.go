package vexconv

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/openvex/go-vex/pkg/vex"
)

func TestMapStatus(t *testing.T) {
	tests := []struct {
		in     vex.Status
		want   cdx.ImpactAnalysisState
		wantOK bool
	}{
		{vex.StatusNotAffected, cdx.IASNotAffected, true},
		{vex.StatusFixed, cdx.IASResolved, true},
		{vex.StatusAffected, cdx.IASExploitable, true},
		{vex.StatusUnderInvestigation, cdx.IASInTriage, true},
		{"", "", false},
		{"NOT_AFFECTED", "", false}, // OpenVEX statuses are lowercase; no case folding
		{"unknown", "", false},
	}
	for _, tt := range tests {
		got, ok := mapStatus(tt.in)
		if got != tt.want || ok != tt.wantOK {
			t.Errorf("mapStatus(%q) = (%q, %v), want (%q, %v)", tt.in, got, ok, tt.want, tt.wantOK)
		}
	}
}

func TestSourceFor(t *testing.T) {
	byPrefix := DefaultOptions().SourceByIDPrefix
	tests := []struct {
		id   string
		want string // source name; "" means nil
	}{
		{"CVE-2025-15558", "NVD"},
		{"GHSA-xxxx-yyyy-zzzz", "GITHUB"},
		{"OSV-2025-1", ""},     // prefix not in the map
		{"cve-2025-15558", ""}, // exact lookup, keys are upper case
		{"CVE", ""},            // no "-"
		{"", ""},
	}
	for _, tt := range tests {
		got := sourceFor(tt.id, byPrefix)
		switch {
		case tt.want == "" && got != nil:
			t.Errorf("sourceFor(%q) = %+v, want nil", tt.id, *got)
		case tt.want != "" && (got == nil || got.Name != tt.want):
			t.Errorf("sourceFor(%q) = %+v, want Name %q", tt.id, got, tt.want)
		}
	}

	// An empty value in the map means "no source" as well.
	if got := sourceFor("CVE-2025-15558", map[string]string{"CVE": ""}); got != nil {
		t.Errorf("sourceFor with empty map value = %+v, want nil", *got)
	}
}

func TestPrimaryName(t *testing.T) {
	byPrefix := DefaultOptions().SourceByIDPrefix
	ids := func(s ...string) []vex.VulnerabilityID {
		out := make([]vex.VulnerabilityID, len(s))
		for i, id := range s {
			out[i] = vex.VulnerabilityID(id)
		}
		return out
	}
	tests := []struct {
		name        string
		in          vex.Vulnerability
		wantName    string
		wantAliases []vex.VulnerabilityID
	}{
		{"DHI name, CVE alias",
			vex.Vulnerability{Name: "DHI-25zm-wcir-4oua-v7td", Aliases: ids("CVE-2026-88831")},
			"CVE-2026-88831", ids("DHI-25zm-wcir-4oua-v7td")},
		{"first alias with a source wins, order kept",
			vex.Vulnerability{Name: "DHI-1", Aliases: ids("OSV-1", "GHSA-xxxx-yyyy-zzzz", "CVE-2026-1")},
			"GHSA-xxxx-yyyy-zzzz", ids("OSV-1", "DHI-1", "CVE-2026-1")},
		{"name with a source stays",
			vex.Vulnerability{Name: "CVE-2026-1", Aliases: ids("GHSA-xxxx-yyyy-zzzz")},
			"CVE-2026-1", ids("GHSA-xxxx-yyyy-zzzz")},
		{"no alias with a source",
			vex.Vulnerability{Name: "GO-2026-5932", Aliases: ids("OSV-1")},
			"GO-2026-5932", ids("OSV-1")},
		{"no aliases", vex.Vulnerability{Name: "DHI-1"}, "DHI-1", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := slices.Clone(tt.in.Aliases)
			got := primaryName(tt.in, byPrefix)
			if string(got.Name) != tt.wantName || !slices.Equal(got.Aliases, tt.wantAliases) {
				t.Errorf("primaryName() = %s %v, want %s %v", got.Name, got.Aliases, tt.wantName, tt.wantAliases)
			}
			if !slices.Equal(tt.in.Aliases, before) {
				t.Errorf("primaryName() changed the input aliases to %v", tt.in.Aliases)
			}
		})
	}
}

// docWith builds a document with one statement per product list. Each id
// becomes a top-level product.
func docWith(products ...[]string) *vex.VEX {
	doc := &vex.VEX{}
	for _, ids := range products {
		var stmt vex.Statement
		for _, id := range ids {
			stmt.Products = append(stmt.Products, vex.Product{Component: vex.Component{ID: id}})
		}
		doc.Statements = append(doc.Statements, stmt)
	}
	return doc
}

func TestFindImage(t *testing.T) {
	dhi := []string{
		"pkg:docker/dhi/traefik",
		"pkg:oci/dhi.io%2Ftraefik",
		"pkg:oci/traefik?repository_url=dhi.io",
		"pkg:golang/github.com/docker/cli@29.8.1%2Bincompatible",
	}
	digest := "pkg:oci/traefik@sha256%3Aaaa?repository_url=dhi.io"

	tests := []struct {
		name    string
		doc     *vex.VEX
		types   []string
		want    imageRef
		wantErr error
	}{
		{"DHI forms, oci preferred", docWith(dhi, dhi), []string{"oci", "docker"},
			imageRef{Name: "dhi.io/traefik", Purl: "pkg:oci/dhi.io%2Ftraefik"}, nil},
		{"DHI forms, docker preferred", docWith(dhi), []string{"docker", "oci"},
			imageRef{Name: "dhi/traefik", Purl: "pkg:docker/dhi/traefik"}, nil},
		{"docker fallback when no oci", docWith([]string{"pkg:docker/dhi/traefik"}), []string{"oci", "docker"},
			imageRef{Name: "dhi/traefik", Purl: "pkg:docker/dhi/traefik"}, nil},
		{"digest from a later statement wins", docWith(dhi, []string{digest}), []string{"oci"},
			imageRef{Name: "dhi.io/traefik", Version: "sha256:aaa", Purl: digest}, nil},
		{"different oci names", docWith(dhi, []string{"pkg:oci/dhi.io%2Fnginx"}), []string{"oci", "docker"},
			imageRef{}, ErrMultipleImages},
		{"different digests", docWith([]string{digest}, []string{"pkg:oci/traefik@sha256%3Abbb?repository_url=dhi.io"}), []string{"oci"},
			imageRef{}, ErrMultipleImages},
		{"other docker name ignored when oci preferred", docWith(dhi, []string{"pkg:docker/other/nginx"}), []string{"oci", "docker"},
			imageRef{Name: "dhi.io/traefik", Purl: "pkg:oci/dhi.io%2Ftraefik"}, nil},
		{"no image purl", docWith([]string{"pkg:deb/debian/libc6@2.41"}), []string{"oci", "docker"},
			imageRef{}, ErrNoImage},
		{"empty document", &vex.VEX{}, []string{"oci", "docker"}, imageRef{}, ErrNoImage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := findImage(tt.doc, tt.types)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("findImage() error = %v, want %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("findImage() = %+v, want %+v", got, tt.want)
			}
		})
	}

	// Subcomponents are packages, never the image.
	doc := &vex.VEX{Statements: []vex.Statement{{Products: []vex.Product{{
		Component:     vex.Component{ID: "pkg:golang/example.com/app@1.0"},
		Subcomponents: []vex.Subcomponent{{Component: vex.Component{ID: "pkg:oci/dhi.io%2Ftraefik"}}},
	}}}}}
	if _, err := findImage(doc, []string{"oci"}); !errors.Is(err, ErrNoImage) {
		t.Errorf("findImage() with image only as subcomponent: error = %v, want ErrNoImage", err)
	}
}

func TestConvertStatement(t *testing.T) {
	opts := DefaultOptions()
	refs := []string{"image"}

	// First statement of the DHI traefik document (products trimmed; refs are
	// decided by FromOpenVEX, not by convertStatement).
	dhi := vex.Statement{
		ID:            "48182859-437f-4ea1-9be6-bed493ae025f",
		Vulnerability: vex.Vulnerability{Name: "CVE-2026-126765"},
		Status:        vex.StatusNotAffected,
		Justification: vex.InlineMitigationsAlreadyExist,
		StatusNotes:   "This glibc build includes the upstream fix (BZ #34993)",
	}
	got, ok, err := convertStatement(dhi, refs, opts)
	if err != nil || !ok {
		t.Fatalf("convertStatement(DHI) = ok %v, err %v; want ok, nil", ok, err)
	}
	if got.ID != "CVE-2026-126765" || got.Source == nil || got.Source.Name != "NVD" {
		t.Errorf("ID/Source = %q/%+v, want CVE-2026-126765/NVD", got.ID, got.Source)
	}
	wantAnalysis := cdx.VulnerabilityAnalysis{
		State:         cdx.IASNotAffected,
		Justification: cdx.IAJProtectedByMitigatingControl,
		Detail:        "justification: inline_mitigations_already_exist\nThis glibc build includes the upstream fix (BZ #34993)",
	}
	if got.Analysis == nil || *got.Analysis != wantAnalysis {
		t.Errorf("Analysis = %+v, want %+v", got.Analysis, wantAnalysis)
	}
	if got.Affects == nil || len(*got.Affects) != 1 || (*got.Affects)[0].Ref != "image" {
		t.Errorf("Affects = %+v, want [{Ref: image}]", got.Affects)
	}

	// affected: no justification or impact_statement allowed (go-vex Validate),
	// action_statement required; it ends up in detail.
	aff := vex.Statement{
		Vulnerability:   vex.Vulnerability{Name: "GHSA-aaaa-bbbb-cccc"},
		Status:          vex.StatusAffected,
		StatusNotes:     "reachable via the API",
		ActionStatement: "  update to 3.7.20  ",
	}
	got, ok, err = convertStatement(aff, []string{"a", "b"}, opts)
	if err != nil || !ok {
		t.Fatalf("convertStatement(affected) = ok %v, err %v", ok, err)
	}
	if got.Source.Name != "GITHUB" || got.Analysis.State != cdx.IASExploitable || got.Analysis.Justification != "" ||
		got.Analysis.Detail != "reachable via the API\naction: update to 3.7.20" || len(*got.Affects) != 2 {
		t.Errorf("convertStatement(affected) = %+v, analysis %+v", got, *got.Analysis)
	}

	// under_investigation: dropped by default, in_triage when included.
	ui := vex.Statement{Vulnerability: vex.Vulnerability{Name: "CVE-2024-2236"}, Status: vex.StatusUnderInvestigation}
	if _, ok, err := convertStatement(ui, refs, opts); ok || err != nil {
		t.Errorf("under_investigation default: ok %v, err %v; want dropped without error", ok, err)
	}
	incl := DefaultOptions()
	incl.IncludeUnderInvestigation = true
	if got, ok, err := convertStatement(ui, refs, incl); !ok || err != nil || got.Analysis.State != cdx.IASInTriage {
		t.Errorf("under_investigation included: ok %v, err %v, state %q; want in_triage", ok, err, got.Analysis.State)
	}

	// Invalid input.
	for name, tc := range map[string]struct {
		stmt vex.Statement
		refs []string
	}{
		"no name":        {vex.Statement{Status: vex.StatusNotAffected}, refs},
		"unknown status": {vex.Statement{Vulnerability: vex.Vulnerability{Name: "CVE-1"}, Status: "maybe"}, refs},
		"no refs":        {vex.Statement{Vulnerability: vex.Vulnerability{Name: "CVE-1"}, Status: vex.StatusFixed}, nil},
	} {
		if _, _, err := convertStatement(tc.stmt, tc.refs, opts); err == nil {
			t.Errorf("%s: err = nil, want error", name)
		}
	}
}

func ts(s string) *time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return &t
}

func notAffected(cve, at string, j vex.Justification, ids ...string) vex.Statement {
	stmt := vex.Statement{
		Vulnerability: vex.Vulnerability{Name: vex.VulnerabilityID(cve)},
		Timestamp:     ts(at),
		Status:        vex.StatusNotAffected,
		Justification: j,
	}
	for _, id := range ids {
		stmt.Products = append(stmt.Products, vex.Product{Component: vex.Component{ID: id}})
	}
	return stmt
}

func TestFromOpenVEXImageMode(t *testing.T) {
	const img = "pkg:oci/dhi.io%2Ftraefik"
	reopened := notAffected("CVE-2026-18508", "2026-08-07T00:00:00Z", "", img)
	reopened.Status, reopened.Justification = vex.StatusUnderInvestigation, ""
	doc := &vex.VEX{
		Metadata: vex.Metadata{ID: "https://dhi.docker.com/vex/vex-1", Version: 390},
		Statements: []vex.Statement{
			// Newest first, as in the DHI file: the 11-25 statement must win.
			notAffected("CVE-2026-107494", "2026-11-25T00:00:00Z", vex.InlineMitigationsAlreadyExist, img),
			notAffected("CVE-2026-107494", "2026-11-23T00:00:00Z", vex.VulnerableCodeCannotBeControlledByAdversary, img),
			// Reopened later: the older not_affected must not survive.
			notAffected("CVE-2026-18508", "2026-08-03T00:00:00Z", vex.InlineMitigationsAlreadyExist, img),
			reopened,
			// No image product.
			notAffected("CVE-2026-1", "2026-01-01T00:00:00Z", vex.ComponentNotPresent, "pkg:deb/debian/libc6@2.41"),
		},
	}
	before := slices.Clone(doc.Statements)

	bom, report, err := FromOpenVEX(doc, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.EqualFunc(before, doc.Statements, func(a, b vex.Statement) bool {
		return a.Vulnerability.Name == b.Vulnerability.Name && a.Timestamp == b.Timestamp
	}) {
		t.Error("FromOpenVEX reordered doc.Statements")
	}

	want := Report{Statements: 5, Converted: 1, Superseded: 2, SkippedUnderInvestigation: 1, SkippedNoImage: 1}
	if report != want {
		t.Errorf("Report = %+v, want %+v", report, want)
	}
	mc := bom.Metadata.Component
	if mc.Name != "dhi.io/traefik" || mc.BOMRef != img || mc.Type != cdx.ComponentTypeContainer {
		t.Errorf("metadata.component = %+v", *mc)
	}
	if bom.Vulnerabilities == nil || len(*bom.Vulnerabilities) != 1 {
		t.Fatalf("Vulnerabilities = %+v, want one", bom.Vulnerabilities)
	}
	v := (*bom.Vulnerabilities)[0]
	if v.ID != "CVE-2026-107494" || v.Analysis.Justification != cdx.IAJProtectedByMitigatingControl || (*v.Affects)[0].Ref != img {
		t.Errorf("vulnerability = %+v, analysis %+v", v, *v.Analysis)
	}

	// Same input, same serial; a new document version changes it.
	bom2, _, _ := FromOpenVEX(doc, DefaultOptions())
	if bom.SerialNumber == "" || bom.SerialNumber != bom2.SerialNumber {
		t.Errorf("serials %q and %q, want equal and set", bom.SerialNumber, bom2.SerialNumber)
	}
	doc.Version = 391
	bom3, _, _ := FromOpenVEX(doc, DefaultOptions())
	if bom3.SerialNumber == bom.SerialNumber {
		t.Error("serial unchanged for a new document version")
	}
	doc.ID = ""
	if bom4, _, _ := FromOpenVEX(doc, DefaultOptions()); bom4.SerialNumber != "" {
		t.Errorf("serial without @id = %q, want empty", bom4.SerialNumber)
	}
}

// TestFromOpenVEXAliasAsID covers DHI documents, which name vulnerabilities
// by DHI IDs and give the CVE as alias.
func TestFromOpenVEXAliasAsID(t *testing.T) {
	const img = "pkg:oci/dhi.io%2Fbusybox"
	dhi := notAffected("DHI-25zm-wcir-4oua-v7td", "2026-11-20T00:00:00Z", vex.VulnerableCodeNotPresent, img)
	dhi.Vulnerability.Aliases = []vex.VulnerabilityID{"CVE-2026-88831"}
	// A later statement under the CVE itself supersedes the DHI one.
	older := notAffected("DHI-aaaa-bbbb-cccc-dddd", "2026-11-01T00:00:00Z", vex.ComponentNotPresent, img)
	older.Vulnerability.Aliases = []vex.VulnerabilityID{"CVE-2026-1"}
	newer := notAffected("CVE-2026-1", "2026-11-02T00:00:00Z", vex.InlineMitigationsAlreadyExist, img)
	doc := &vex.VEX{Statements: []vex.Statement{dhi, newer, older}}

	bom, report, err := FromOpenVEX(doc, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	if doc.Statements[0].Vulnerability.Name != "DHI-25zm-wcir-4oua-v7td" {
		t.Errorf("FromOpenVEX renamed the input statement to %s", doc.Statements[0].Vulnerability.Name)
	}
	if want := (Report{Statements: 3, Converted: 2, Superseded: 1}); report != want {
		t.Errorf("Report = %+v, want %+v", report, want)
	}
	if bom.Vulnerabilities == nil || len(*bom.Vulnerabilities) != 2 {
		t.Fatalf("Vulnerabilities = %+v, want two", bom.Vulnerabilities)
	}
	vulns := *bom.Vulnerabilities
	if v := vulns[0]; v.ID != "CVE-2026-1" || v.Analysis.Justification != cdx.IAJProtectedByMitigatingControl {
		t.Errorf("vulnerability 0 = %s, analysis %+v; want CVE-2026-1 from the newer statement", v.ID, *v.Analysis)
	}
	v := vulns[1]
	if v.ID != "CVE-2026-88831" || v.Source == nil || v.Source.Name != "NVD" {
		t.Errorf("vulnerability 1 = %s, source %+v; want CVE-2026-88831 from NVD", v.ID, v.Source)
	}
	if want := "aliases: DHI-25zm-wcir-4oua-v7td\njustification: vulnerable_code_not_present"; v.Analysis.Detail != want {
		t.Errorf("detail = %q, want %q", v.Analysis.Detail, want)
	}
}

// TestFromOpenVEXWithImage covers Options.Image in ModeImage (docs/decisions.md #9).
func TestFromOpenVEXWithImage(t *testing.T) {
	const (
		digestA = "sha256:2c4399fb8b78e49cd5658c02f96184b69d0ac50ff737ccb5d12a8b34544cb764"
		digestB = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
		pkg     = "pkg:apk/alpine/busybox@1.37.0-r34"
		traefik = "pkg:oci/dhi.io%2Ftraefik"
		nginx   = "pkg:oci/dhi.io%2Fnginx"
	)
	at := "2026-12-01T00:00:00Z"
	tests := []struct {
		name        string
		image       string
		stmts       []vex.Statement
		wantName    string
		wantVersion string
		wantReport  Report
		wantErr     error  // nil: success
		wantErrText string // substring, checked with wantErr
	}{
		{
			name:  "attestation: only package purls, all statements apply",
			image: "dhi.io/traefik@" + digestA,
			stmts: []vex.Statement{
				notAffected("CVE-2026-1", at, vex.ComponentNotPresent, pkg),
				notAffected("CVE-2026-2", at, vex.VulnerableCodeNotPresent, pkg),
			},
			wantName: "dhi.io/traefik", wantVersion: digestA,
			wantReport: Report{Statements: 2, Converted: 2},
		},
		{
			name:  "selector: statements of another image are skipped",
			image: "dhi.io/traefik",
			stmts: []vex.Statement{
				notAffected("CVE-2026-1", at, vex.ComponentNotPresent, traefik),
				notAffected("CVE-2026-2", at, vex.ComponentNotPresent, nginx),
				notAffected("CVE-2026-3", at, vex.ComponentNotPresent, pkg), // no image purl
			},
			wantName:   "dhi.io/traefik",
			wantReport: Report{Statements: 3, Converted: 1, SkippedNoImage: 2},
		},
		{
			name:  "digest in document and option match",
			image: "dhi.io/traefik@" + digestA,
			stmts: []vex.Statement{
				notAffected("CVE-2026-1", at, vex.ComponentNotPresent, "pkg:oci/traefik@"+digestA+"?repository_url=dhi.io"),
			},
			wantName: "dhi.io/traefik", wantVersion: digestA,
			wantReport: Report{Statements: 1, Converted: 1},
		},
		{
			name:  "same digest in another registry",
			image: "harbor.example.com/dhi.io/traefik@" + digestA,
			stmts: []vex.Statement{
				notAffected("CVE-2026-1", at, vex.ComponentNotPresent, "pkg:oci/traefik@"+digestA),
				notAffected("CVE-2026-2", at, vex.ComponentNotPresent, "pkg:oci/traefik@"+digestB),
			},
			wantName: "harbor.example.com/dhi.io/traefik", wantVersion: digestA,
			wantReport: Report{Statements: 2, Converted: 1, SkippedNoImage: 1},
		},
		{
			name:  "digest mismatch",
			image: "dhi.io/traefik@" + digestB,
			stmts: []vex.Statement{
				notAffected("CVE-2026-1", at, vex.ComponentNotPresent, "pkg:oci/traefik@"+digestA+"?repository_url=dhi.io"),
			},
			wantErr: ErrImageNotInDocument, wantErrText: "document names dhi.io/traefik@" + digestA,
		},
		{
			name:  "name mismatch lists the names found",
			image: "dhi.io/nginx",
			stmts: []vex.Statement{
				notAffected("CVE-2026-1", at, vex.ComponentNotPresent, traefik),
			},
			wantErr: ErrImageNotInDocument, wantErrText: "want dhi.io/nginx, document names dhi.io/traefik",
		},
		{
			// docker purls carry no registry, so they never match a full name.
			name:  "docker purl only",
			image: "dhi.io/traefik",
			stmts: []vex.Statement{
				notAffected("CVE-2026-1", at, vex.ComponentNotPresent, "pkg:docker/dhi/traefik"),
			},
			wantErr: ErrImageNotInDocument, wantErrText: "document names dhi/traefik",
		},
		{
			name:  "without Image, package purls only is still an error",
			image: "",
			stmts: []vex.Statement{
				notAffected("CVE-2026-1", at, vex.ComponentNotPresent, pkg),
			},
			wantErr: ErrNoImage,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := DefaultOptions()
			opts.Image = tt.image
			bom, report, err := FromOpenVEX(&vex.VEX{Statements: tt.stmts}, opts)

			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) || !strings.Contains(err.Error(), tt.wantErrText) {
					t.Fatalf("error = %v, want %v containing %q", err, tt.wantErr, tt.wantErrText)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if report != tt.wantReport {
				t.Errorf("Report = %+v, want %+v", report, tt.wantReport)
			}
			mc := bom.Metadata.Component
			if mc.Name != tt.wantName || mc.Version != tt.wantVersion {
				t.Errorf("metadata.component = %s@%s, want %s@%s", mc.Name, mc.Version, tt.wantName, tt.wantVersion)
			}
			// Every vulnerability must point at metadata.component, so DT applies it project-wide.
			for _, v := range *bom.Vulnerabilities {
				if len(*v.Affects) != 1 || (*v.Affects)[0].Ref != mc.BOMRef {
					t.Errorf("%s affects = %+v, want only %s", v.ID, *v.Affects, mc.BOMRef)
				}
			}
		})
	}
}

// TestFromOpenVEXDocumentMetadata checks that the document's author, role
// and timestamp (last_updated if set) reach metadata in both modes.
func TestFromOpenVEXDocumentMetadata(t *testing.T) {
	const img = "pkg:oci/dhi.io%2Ftraefik"
	const pkg = "pkg:deb/debian/glibc@2.41-12"

	for _, mode := range []Mode{ModeImage, ModeComponent} {
		t.Run(string(mode), func(t *testing.T) {
			opts := DefaultOptions()
			opts.Mode = mode

			t.Run("set", func(t *testing.T) {
				doc := &vex.VEX{
					Metadata: vex.Metadata{
						Author:     "Docker Hardened Images",
						AuthorRole: "Document Creator",
						Timestamp:  ts("2026-11-25T10:30:00+02:00"),
					},
					Statements: []vex.Statement{
						notAffected("CVE-2026-1", "2026-11-25T00:00:00Z", vex.ComponentNotPresent, img, pkg),
					},
				}
				bom, _, err := FromOpenVEX(doc, opts)
				if err != nil {
					t.Fatal(err)
				}
				md := bom.Metadata
				if md == nil {
					t.Fatal("metadata = nil")
				}
				// RFC 3339 (CycloneDX date-time) for the same instant; the zone is not checked.
				if got, err := time.Parse(time.RFC3339, md.Timestamp); err != nil || !got.Equal(*doc.Timestamp) {
					t.Errorf("metadata.timestamp = %q, want RFC 3339 for %s", md.Timestamp, doc.Timestamp)
				}
				if md.Authors == nil || len(*md.Authors) != 1 || (*md.Authors)[0].Name != doc.Author {
					t.Errorf("metadata.authors = %+v, want one with name %q", md.Authors, doc.Author)
				}
				want := []cdx.Property{{Name: "openvex:role", Value: doc.AuthorRole}}
				if md.Properties == nil || !slices.Equal(*md.Properties, want) {
					t.Errorf("metadata.properties = %+v, want %+v", md.Properties, want)
				}
			})

			// Docker updates the VEX of a digest without changing timestamp.
			t.Run("last_updated", func(t *testing.T) {
				doc := &vex.VEX{
					Metadata: vex.Metadata{
						Timestamp:   ts("2026-11-09T00:00:00Z"),
						LastUpdated: ts("2026-12-21T08:15:00Z"),
					},
					Statements: []vex.Statement{
						notAffected("CVE-2026-1", "2026-11-25T00:00:00Z", vex.ComponentNotPresent, img, pkg),
					},
				}
				bom, _, err := FromOpenVEX(doc, opts)
				if err != nil {
					t.Fatal(err)
				}
				if got, err := time.Parse(time.RFC3339, bom.Metadata.Timestamp); err != nil || !got.Equal(*doc.LastUpdated) {
					t.Errorf("metadata.timestamp = %q, want last_updated %s", bom.Metadata.Timestamp, doc.LastUpdated)
				}
			})

			t.Run("unset", func(t *testing.T) {
				doc := &vex.VEX{Statements: []vex.Statement{
					notAffected("CVE-2026-1", "2026-11-25T00:00:00Z", vex.ComponentNotPresent, img, pkg),
				}}
				bom, _, err := FromOpenVEX(doc, opts)
				if err != nil {
					t.Fatal(err)
				}
				if md := bom.Metadata; md != nil && (md.Timestamp != "" || md.Authors != nil || md.Properties != nil) {
					t.Errorf("metadata = %+v, want no timestamp, authors or properties", *md)
				}
			})
		})
	}
}

func TestFromOpenVEXComponentMode(t *testing.T) {
	const (
		img    = "pkg:oci/dhi.io%2Ftraefik"
		glibc  = "pkg:deb/debian/glibc@2.41-12"
		libc6  = "pkg:deb/debian/libc6@2.41-12"
		bare   = "pkg:deb/debian/glibc-source"
		golang = "pkg:golang/github.com/docker/cli@29.8.1"
	)
	doc := &vex.VEX{Statements: []vex.Statement{
		// Older statement covers glibc and libc6, newer one only glibc:
		// the older keeps libc6, the newer gets glibc.
		notAffected("CVE-2026-2", "2026-01-01T00:00:00Z", vex.ComponentNotPresent, img, glibc, libc6, bare),
		notAffected("CVE-2026-2", "2026-02-01T00:00:00Z", vex.VulnerableCodeNotPresent, glibc),
		// Only a versionless package purl left.
		notAffected("CVE-2026-3", "2026-01-01T00:00:00Z", vex.ComponentNotPresent, img, bare),
		// Earlier CVE sorts first in the output.
		notAffected("CVE-2026-1", "2026-01-01T00:00:00Z", vex.ComponentNotPresent, golang, glibc),
	}}
	opts := DefaultOptions()
	opts.Mode = ModeComponent

	bom, report, err := FromOpenVEX(doc, opts)
	if err != nil {
		t.Fatal(err)
	}
	want := Report{Statements: 4, Converted: 3, SkippedVersionlessPurls: 2, SkippedNoComponent: 1}
	if report != want {
		t.Errorf("Report = %+v, want %+v", report, want)
	}
	if bom.Metadata != nil && bom.Metadata.Component != nil {
		t.Errorf("metadata.component = %+v, want none in ModeComponent", *bom.Metadata.Component)
	}

	var refs []string
	for _, c := range *bom.Components {
		refs = append(refs, c.BOMRef)
	}
	if want := []string{golang, glibc, libc6}; !slices.Equal(refs, want) {
		t.Errorf("components = %q, want %q (deduplicated, no image, no versionless)", refs, want)
	}
	if c := (*bom.Components)[0]; c.Group != "github.com/docker" || c.Name != "cli" || c.Version != "29.8.1" {
		t.Errorf("component from purl = %+v", c)
	}

	// Sorted by CVE, then timestamp. For CVE-2026-2 the older statement keeps
	// only libc6, because the newer one supersedes it for glibc.
	type vuln struct {
		id   string
		refs []string
	}
	var got []vuln
	for _, v := range *bom.Vulnerabilities {
		var refs []string
		for _, a := range *v.Affects {
			refs = append(refs, a.Ref)
		}
		got = append(got, vuln{v.ID, refs})
	}
	wantVulns := []vuln{
		{"CVE-2026-1", []string{golang, glibc}},
		{"CVE-2026-2", []string{libc6}},
		{"CVE-2026-2", []string{glibc}},
	}
	if !slices.EqualFunc(got, wantVulns, func(a, b vuln) bool { return a.id == b.id && slices.Equal(a.refs, b.refs) }) {
		t.Errorf("vulnerabilities = %q, want %q", got, wantVulns)
	}
}

// byIdentifier builds a component without @id, identified only by one
// identifiers entry, as sbom-cve-check writes them (issue #2).
func byIdentifier(typ vex.IdentifierType, value string) vex.Component {
	return vex.Component{Identifiers: map[vex.IdentifierType]string{typ: value}}
}

// TestFromOpenVEXIdentifiersPurl covers products and subcomponents that carry
// their purl in identifiers.purl instead of @id.
func TestFromOpenVEXIdentifiersPurl(t *testing.T) {
	const (
		img   = "pkg:oci/dhi.io%2Ftraefik"
		yocto = "pkg:yocto/core/linux-yocto@6.18.59%2Bgit"
		glibc = "pkg:deb/debian/glibc@2.41-12"
		at    = "2026-12-11T00:40:22Z"
	)

	t.Run("component mode, sbom-cve-check sample", func(t *testing.T) {
		// Statement from issue #2: two CPE-only products and one with identifiers.purl.
		kernel := notAffected("CVE-2021-47658", at, vex.VulnerableCodeNotPresent)
		kernel.Products = []vex.Product{
			{Component: byIdentifier(vex.CPE23, "cpe:2.3:*:*:linux_kernel:6.18.59:*:*:*:*:*:*:*")},
			{Component: byIdentifier(vex.CPE23, "cpe:2.3:*:linux:linux:6.18.59:*:*:*:*:*:*:*")},
			{Component: byIdentifier(vex.PURL, yocto)},
		}
		// Subcomponent identified the same way.
		sub := notAffected("CVE-2026-1", at, vex.ComponentNotPresent)
		sub.Products = []vex.Product{{
			Component:     byIdentifier(vex.PURL, yocto),
			Subcomponents: []vex.Subcomponent{{Component: byIdentifier(vex.PURL, glibc)}},
		}}
		// CPE only: nothing to convert.
		cpeOnly := notAffected("CVE-2026-2", at, vex.ComponentNotPresent)
		cpeOnly.Products = []vex.Product{{Component: byIdentifier(vex.CPE23, "cpe:2.3:a:gnu:glibc:2.41:*:*:*:*:*:*:*")}}

		opts := DefaultOptions()
		opts.Mode = ModeComponent
		bom, report, err := FromOpenVEX(&vex.VEX{Statements: []vex.Statement{kernel, sub, cpeOnly}}, opts)
		if err != nil {
			t.Fatal(err)
		}
		if want := (Report{Statements: 3, Converted: 2, SkippedNoComponent: 1}); report != want {
			t.Errorf("Report = %+v, want %+v", report, want)
		}
		if bom.Components == nil || bom.Vulnerabilities == nil {
			t.Fatalf("components = %v, vulnerabilities = %v, want both set", bom.Components, bom.Vulnerabilities)
		}
		var refs []string
		for _, c := range *bom.Components {
			refs = append(refs, c.BOMRef)
		}
		if want := []string{yocto, glibc}; !slices.Equal(refs, want) {
			t.Errorf("components = %q, want %q", refs, want)
		}
		for _, v := range *bom.Vulnerabilities {
			if v.ID == "CVE-2021-47658" && ((*v.Affects)[0].Ref != yocto || len(*v.Affects) != 1) {
				t.Errorf("CVE-2021-47658 affects = %+v, want only %s", *v.Affects, yocto)
			}
		}
	})

	stmt := notAffected("CVE-2026-1", at, vex.ComponentNotPresent)
	stmt.Products = []vex.Product{{Component: byIdentifier(vex.PURL, img)}}
	doc := &vex.VEX{Statements: []vex.Statement{stmt}}

	t.Run("image mode, image from document", func(t *testing.T) {
		bom, report, err := FromOpenVEX(doc, DefaultOptions())
		if err != nil {
			t.Fatal(err)
		}
		if want := (Report{Statements: 1, Converted: 1}); report != want {
			t.Errorf("Report = %+v, want %+v", report, want)
		}
		if mc := bom.Metadata.Component; mc.Name != "dhi.io/traefik" || mc.BOMRef != img {
			t.Errorf("metadata.component = %+v", *mc)
		}
	})

	t.Run("image mode, Options.Image selects it", func(t *testing.T) {
		opts := DefaultOptions()
		opts.Image = "dhi.io/traefik"
		_, report, err := FromOpenVEX(doc, opts)
		if err != nil {
			t.Fatal(err)
		}
		if want := (Report{Statements: 1, Converted: 1}); report != want {
			t.Errorf("Report = %+v, want %+v", report, want)
		}
	})

	t.Run("image mode, DHI document for a mirrored image", func(t *testing.T) {
		// As in DHI attestations: @id is a package purl, the image is only in
		// identifiers.purl of another product, without a registry.
		const digest = "sha256:e17be932bcc82c6f09260ef1b3fdee593b208567b5e3392824b85cd2b9a3b21d"
		stmt := notAffected("DHI-25zm-wcir-4oua-v7td", at, vex.ComponentNotPresent, "pkg:deb/dhi/busybox@1.37.0")
		stmt.Vulnerability.Aliases = []vex.VulnerabilityID{"CVE-2026-88831"}
		stmt.Products = append(stmt.Products, vex.Product{
			Component: byIdentifier(vex.PURL, "pkg:oci/busybox@sha256%3A"+strings.TrimPrefix(digest, "sha256:")),
		})
		opts := DefaultOptions()
		opts.Image = "harbor.example.com/dhi.io/busybox@" + digest
		bom, report, err := FromOpenVEX(&vex.VEX{Statements: []vex.Statement{stmt}}, opts)
		if err != nil {
			t.Fatal(err)
		}
		if want := (Report{Statements: 1, Converted: 1}); report != want {
			t.Errorf("Report = %+v, want %+v", report, want)
		}
		if mc := bom.Metadata.Component; mc.Name != "harbor.example.com/dhi.io/busybox" || mc.Version != digest {
			t.Errorf("metadata.component = %+v", *mc)
		}
		if v := (*bom.Vulnerabilities)[0]; v.ID != "CVE-2026-88831" {
			t.Errorf("vulnerability = %s, want CVE-2026-88831", v.ID)
		}
	})

	t.Run("image mode, Options.Image names another image", func(t *testing.T) {
		// Proves the identifiers.purl image is seen: otherwise all statements
		// would apply to nginx instead of failing.
		opts := DefaultOptions()
		opts.Image = "dhi.io/nginx"
		if _, _, err := FromOpenVEX(doc, opts); !errors.Is(err, ErrImageNotInDocument) || !strings.Contains(err.Error(), "document names dhi.io/traefik") {
			t.Errorf("error = %v, want %v naming dhi.io/traefik", err, ErrImageNotInDocument)
		}
	})
}

func TestFromOpenVEXRejectsInvalidStatement(t *testing.T) {
	doc := &vex.VEX{Statements: []vex.Statement{{
		Vulnerability: vex.Vulnerability{Name: "CVE-2026-1"},
		Status:        vex.StatusAffected, // affected requires action_statement
		Products:      []vex.Product{{Component: vex.Component{ID: "pkg:oci/dhi.io%2Ftraefik"}}},
	}}}
	if _, _, err := FromOpenVEX(doc, DefaultOptions()); err == nil || !strings.Contains(err.Error(), "action statement") {
		t.Errorf("FromOpenVEX() error = %v, want action statement error", err)
	}
	if _, _, err := FromOpenVEX(nil, DefaultOptions()); err == nil {
		t.Error("FromOpenVEX(nil) error = nil, want error")
	}
}
