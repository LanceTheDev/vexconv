package vexconv

import "testing"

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
