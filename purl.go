package vexconv

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/openvex/go-vex/pkg/vex"
	"github.com/package-url/packageurl-go"
)

// sha256Digest matches a canonical image digest as written in a reference.
var sha256Digest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// parseImageRef parses Options.Image, "registry/repository[@sha256:<hex>]",
// into the same imageRef an image purl in the document would yield.
//
//	dhi.io/traefik@sha256:2c43… -> pkg:oci/traefik@sha256:2c43…?repository_url=dhi.io%2Ftraefik
//	traefik                     -> pkg:oci/traefik
//
// The name is lowercased like oci purl names and taken as given otherwise: no
// Docker Hub default registry is added, because the name only labels
// metadata.component. repository_url carries the full name (purl spec form),
// which imageFromPurl reads back to the same name; a name without "/" needs
// no repository_url.
//
// Rejected: tags (":" in the last path segment; a registry port before the
// first "/" is fine), digests other than sha256 with 64 lowercase hex digits,
// and empty path segments.
func parseImageRef(ref string) (imageRef, error) {
	name, digest, hasDigest := strings.Cut(ref, "@")
	if hasDigest && !sha256Digest.MatchString(digest) {
		return imageRef{}, fmt.Errorf("image %q: digest must be sha256:<64 lowercase hex digits>", ref)
	}
	segments := strings.Split(name, "/")
	if slices.Contains(segments, "") {
		return imageRef{}, fmt.Errorf("image %q: empty name or path segment", ref)
	}
	last := segments[len(segments)-1]
	if strings.Contains(last, ":") {
		return imageRef{}, fmt.Errorf("image %q: %w", ref, errImageTag)
	}

	name = strings.ToLower(name)
	var qualifiers packageurl.Qualifiers
	if len(segments) > 1 {
		qualifiers = packageurl.QualifiersFromMap(map[string]string{"repository_url": name})
	}
	purl := packageurl.NewPackageURL(packageurl.TypeOCI, "", strings.ToLower(last), digest, qualifiers, "")
	return imageRef{Name: name, Version: digest, Purl: purl.ToString()}, nil
}

// errImageTag explains why Options.Image takes no tag.
var errImageTag = errors.New("tags are not accepted, a VEX statement holds for one image content; use the repository or repository@sha256:<digest>")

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

// productPurl returns c's @id if it is a purl, else identifiers.purl, else "".
func productPurl(c vex.Component) string {
	if _, err := packageurl.FromString(c.ID); err == nil {
		return c.ID
	}
	val := c.Identifiers[vex.PURL]
	if _, err := packageurl.FromString(val); err == nil {
		return val
	}
	return ""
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
