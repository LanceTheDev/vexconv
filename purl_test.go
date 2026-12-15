package vexconv

import (
	"testing"

	"github.com/openvex/go-vex/pkg/vex"
)

func TestIsImagePurl(t *testing.T) {
	types := []string{"oci", "docker"}
	tests := []struct {
		id   string
		want bool
	}{
		// The three image purls of the DHI traefik document.
		{"pkg:oci/dhi.io%2Ftraefik", true},
		{"pkg:oci/traefik?repository_url=dhi.io", true},
		{"pkg:docker/dhi/traefik", true},
		// Spec form with digest, and upper-case input.
		{"pkg:oci/traefik@sha256%3A244fd47e07d10?repository_url=dhi.io%2Ftraefik", true},
		{"PKG:OCI/traefik", true},
		// Package purls and garbage.
		{"pkg:deb/debian/libc6@2.41-12%2Bdeb13u5%2Bdhi1", false},
		{"pkg:golang/github.com/docker/cli@29.8.1%2Bincompatible", false},
		{"not a purl", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := isImagePurl(tt.id, types); got != tt.want {
			t.Errorf("isImagePurl(%q) = %v, want %v", tt.id, got, tt.want)
		}
	}

	// Type list from the environment in another case.
	if !isImagePurl("pkg:oci/dhi.io%2Ftraefik", []string{"OCI"}) {
		t.Error(`isImagePurl with types ["OCI"] = false, want true`)
	}
	// Empty type list recognizes nothing.
	if isImagePurl("pkg:oci/dhi.io%2Ftraefik", nil) {
		t.Error("isImagePurl with nil types = true, want false")
	}
}

func TestProductPurl(t *testing.T) {
	const (
		image = "pkg:oci/dhi.io%2Ftraefik"
		yocto = "pkg:yocto/core/linux-yocto@6.18.59%2Bgit" // sbom-cve-check, issue #2
		cpe23 = "cpe:2.3:*:*:linux_kernel:6.18.59:*:*:*:*:*:*:*"
	)
	tests := []struct {
		name string
		c    vex.Component
		want string
	}{
		{"@id purl", vex.Component{ID: image}, image},
		{"@id wins over identifiers.purl", vex.Component{ID: image,
			Identifiers: map[vex.IdentifierType]string{vex.PURL: yocto}}, image},
		{"no @id, identifiers.purl", vex.Component{
			Identifiers: map[vex.IdentifierType]string{vex.PURL: yocto}}, yocto},
		{"@id not a purl, identifiers.purl", vex.Component{ID: "https://example.com/traefik",
			Identifiers: map[vex.IdentifierType]string{vex.PURL: image}}, image},
		{"only cpe23", vex.Component{
			Identifiers: map[vex.IdentifierType]string{vex.CPE23: cpe23}}, ""},
		{"identifiers.purl not a purl", vex.Component{
			Identifiers: map[vex.IdentifierType]string{vex.PURL: "not a purl"}}, ""},
		{"empty component", vex.Component{}, ""},
	}
	for _, tt := range tests {
		if got := productPurl(tt.c); got != tt.want {
			t.Errorf("%s: productPurl(%+v) = %q, want %q", tt.name, tt.c, got, tt.want)
		}
	}
}

func TestParseImageRef(t *testing.T) {
	const digest = "sha256:2c4399fb8b78e49cd5658c02f96184b69d0ac50ff737ccb5d12a8b34544cb764"
	tests := []struct {
		ref  string
		want imageRef
	}{
		// packageurl-go leaves ":" unencoded (allowed by the purl spec); "%3A" would parse the same.
		{"dhi.io/traefik", imageRef{Name: "dhi.io/traefik", Purl: "pkg:oci/traefik?repository_url=dhi.io%2Ftraefik"}},
		{"dhi.io/traefik@" + digest, imageRef{Name: "dhi.io/traefik", Version: digest,
			Purl: "pkg:oci/traefik@" + digest + "?repository_url=dhi.io%2Ftraefik"}},
		// Names are lowercased; a registry port is not a tag.
		{"DHI.io/Traefik", imageRef{Name: "dhi.io/traefik", Purl: "pkg:oci/traefik?repository_url=dhi.io%2Ftraefik"}},
		{"registry.example:5000/team/app", imageRef{Name: "registry.example:5000/team/app",
			Purl: "pkg:oci/app?repository_url=registry.example:5000%2Fteam%2Fapp"}},
		// No registry is added to a bare name.
		{"traefik", imageRef{Name: "traefik", Purl: "pkg:oci/traefik"}},
	}
	for _, tt := range tests {
		got, err := parseImageRef(tt.ref)
		if err != nil {
			t.Errorf("parseImageRef(%q) error: %v", tt.ref, err)
			continue
		}
		if got != tt.want {
			t.Errorf("parseImageRef(%q) = %+v, want %+v", tt.ref, got, tt.want)
		}
		// The purl must read back to the same image, like a purl from a document.
		back, err := imageFromPurl(got.Purl)
		if err != nil || back.Name != got.Name || back.Version != got.Version {
			t.Errorf("imageFromPurl(%q) = %+v, %v; want Name %q, Version %q", got.Purl, back, err, got.Name, got.Version)
		}
	}

	for _, ref := range []string{
		"",
		"dhi.io/traefik:3.7.19",               // tag
		"dhi.io/traefik:3.7.19@" + digest,     // tag and digest
		"dhi.io/traefik@sha256:2c4399fb",      // short digest
		"dhi.io/traefik@SHA256:" + digest[7:], // upper-case algorithm
		"dhi.io/traefik@sha512:" + digest[7:], // other algorithm
		"dhi.io//traefik",                     // empty segment
		"dhi.io/traefik/",                     // trailing slash
		"@" + digest,                          // digest without name
	} {
		if got, err := parseImageRef(ref); err == nil {
			t.Errorf("parseImageRef(%q) = %+v, want error", ref, got)
		}
	}
}

func TestImageFromPurl(t *testing.T) {
	tests := []struct {
		id   string
		want imageRef // Purl is filled from id below
	}{
		// The three image purls of the DHI traefik document.
		{"pkg:oci/dhi.io%2Ftraefik", imageRef{Name: "dhi.io/traefik"}},
		{"pkg:oci/traefik?repository_url=dhi.io", imageRef{Name: "dhi.io/traefik"}},
		{"pkg:docker/dhi/traefik", imageRef{Name: "dhi/traefik"}},
		// oci spec form: repository_url already ends in the name; digest becomes Version.
		{"pkg:oci/traefik@sha256%3A244fd47e07d10?repository_url=dhi.io%2Ftraefik",
			imageRef{Name: "dhi.io/traefik", Version: "sha256:244fd47e07d10"}},
		// oci names are lowercased, a trailing slash on repository_url is ignored.
		{"pkg:oci/Traefik?repository_url=DHI.io/", imageRef{Name: "dhi.io/traefik"}},
		{"pkg:oci/DHI.io%2FTraefik", imageRef{Name: "dhi.io/traefik"}},
		// docker without namespace, with a tag as version; docker case is kept.
		{"pkg:docker/traefik@v3", imageRef{Name: "traefik", Version: "v3"}},
		{"pkg:docker/DHI/Traefik", imageRef{Name: "DHI/Traefik"}},
	}
	for _, tt := range tests {
		tt.want.Purl = tt.id
		got, err := imageFromPurl(tt.id)
		if err != nil {
			t.Errorf("imageFromPurl(%q) error: %v", tt.id, err)
			continue
		}
		if got != tt.want {
			t.Errorf("imageFromPurl(%q) = %+v, want %+v", tt.id, got, tt.want)
		}
	}

	for _, id := range []string{
		"pkg:deb/debian/libc6@2.41-12%2Bdeb13u5%2Bdhi1", // not an image type
		"not a purl",
	} {
		if got, err := imageFromPurl(id); err == nil {
			t.Errorf("imageFromPurl(%q) = %+v, want error", id, got)
		}
	}
}

func TestHasVersion(t *testing.T) {
	tests := []struct {
		id   string
		want bool
	}{
		// From the DHI traefik document: versioned and versionless siblings.
		{"pkg:deb/debian/glibc@2.41-12%2Bdeb13u5%2Bdhi1", true},
		{"pkg:deb/debian/glibc@2.41-12%2Bdeb13u5%2Bdhi1?arch=amd64&os_distro=trixie", true},
		{"pkg:deb/debian/glibc-source", false},
		{"pkg:golang/github.com/docker/cli@29.8.1%2Bincompatible", true},
		// Image purls: digest counts as version, none without.
		{"pkg:oci/traefik@sha256%3A244fd47e07d10?repository_url=dhi.io", true},
		{"pkg:oci/dhi.io%2Ftraefik", false},
		// Empty version after "@", and garbage.
		{"pkg:deb/debian/libc6@", false},
		{"not a purl", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := hasVersion(tt.id); got != tt.want {
			t.Errorf("hasVersion(%q) = %v, want %v", tt.id, got, tt.want)
		}
	}
}
