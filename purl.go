package vexconv

import (
	"fmt"
	"slices"
	"strings"

	"github.com/package-url/packageurl-go"
)

// imageRef identifies the image a VEX document is about. It becomes
// metadata.component in ModeImage.
type imageRef struct {
	Name    string // registry/repository, e.g. "dhi.io/traefik"
	Version string // digest from the purl version, e.g. "sha256:…"; empty if none
	Purl    string // the purl Name was derived from
}

// isImagePurl reports whether id is a purl whose type is in types. It only
// recognizes the image product; imageFromPurl derives the name.
//
// An id that is not a valid purl is not an image. The type comparison
// ignores case, so ImagePurlTypes from the environment may be "OCI".
func isImagePurl(id string, types []string) bool {
	p, err := packageurl.FromString(id)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(types, func(t string) bool {
		return strings.EqualFold(t, p.Type)
	})
}

// imageFromPurl derives the image from one image purl. The name always
// includes the registry, also for DHI's non-canonical oci form.
//
// oci:
//
//	repository_url ends in "/<name>" -> repository_url               pkg:oci/traefik?repository_url=dhi.io/traefik
//	repository_url set              -> repository_url + "/" + name   pkg:oci/traefik?repository_url=dhi.io
//	no repository_url               -> decoded name                  pkg:oci/dhi.io%2Ftraefik
//
// docker (no registry host available):
//
//	namespace + "/" + name                                          pkg:docker/dhi/traefik -> "dhi/traefik"
//
// oci names are lowercased (the oci type definition requires it, and
// packageurl-go doesn't do it), so case variants count as one image. A
// trailing "/" on repository_url is ignored.
//
// The purl version (an image digest for oci) becomes imageRef.Version.
func imageFromPurl(id string) (imageRef, error) {
	p, err := packageurl.FromString(id)
	if err != nil {
		return imageRef{}, fmt.Errorf("parse image purl %q: %w", id, err)
	}

	ref := imageRef{Version: p.Version, Purl: id}
	switch p.Type {
	case packageurl.TypeOCI:
		name := strings.ToLower(p.Name)
		repo := strings.ToLower(strings.TrimSuffix(p.Qualifiers.Map()["repository_url"], "/"))
		switch {
		case repo == "":
			ref.Name = name
		case strings.HasSuffix(repo, "/"+name):
			ref.Name = repo
		default:
			ref.Name = repo + "/" + name
		}
	case packageurl.TypeDocker:
		ref.Name = p.Name
		if p.Namespace != "" {
			ref.Name = p.Namespace + "/" + p.Name
		}
	default:
		return imageRef{}, fmt.Errorf("image purl %q: unsupported type %q", id, p.Type)
	}
	return ref, nil
}

// hasVersion reports whether id is a purl with a version.
//
// ModeComponent skips versionless purls instead of defaulting a version:
// OpenVEX reads them as "any version", DT compares versions exactly, and DT's
// importer ignores CycloneDX affects[].versions ranges. Skips are counted in
// Report.SkippedVersionlessPurls.
//
// An id that is not a valid purl has no usable version either: DT could not
// match it, so it is skipped the same way.
func hasVersion(id string) bool {
	p, err := packageurl.FromString(id)
	return err == nil && p.Version != ""
}
