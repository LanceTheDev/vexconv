package main

import (
	"fmt"
	"maps"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/caarlos0/env/v11"
	"github.com/openvex/go-vex/pkg/vex"

	"github.com/LanceTheDev/vexconv"
)

// config holds the environment overrides for vexconv.Options. Env tags live
// here, not in vexconv, so variable names stay out of the library's API.
//
// Fields are prefilled from vexconv.DefaultOptions; env.Parse only assigns a
// field whose variable is set and non-empty, so unset means "keep default".
type config struct {
	Mode           vexconv.Mode `env:"VEXCONV_MODE"`
	ImagePurlTypes []string     `env:"VEXCONV_IMAGE_PURL_TYPES"`
	// e.g. "dhi.io/traefik@sha256:…" for VEX from an attestation, see vexconv.Options.Image.
	Image                     string `env:"VEXCONV_IMAGE"`
	IncludeUnderInvestigation bool   `env:"VEXCONV_INCLUDE_UNDER_INVESTIGATION"`
	// Per-key overrides, e.g. "inline_mitigations_already_exist=protected_at_runtime".
	// env.Parse builds a fresh map, so it is merged into the defaults below
	// rather than prefilled.
	Justifications map[vex.Justification]cdx.ImpactAnalysisJustification `env:"VEXCONV_JUSTIFICATIONS" envKeyValSeparator:"="`
}

// newOptions returns vexconv.DefaultOptions overlaid with the environment.
func newOptions() (vexconv.Options, error) {
	opts := vexconv.DefaultOptions()
	cfg := config{
		Mode:                      opts.Mode,
		ImagePurlTypes:            opts.ImagePurlTypes,
		IncludeUnderInvestigation: opts.IncludeUnderInvestigation,
	}
	if err := env.Parse(&cfg); err != nil {
		return vexconv.Options{}, fmt.Errorf("parsing environment: %w", err)
	}

	opts.Mode = cfg.Mode
	opts.ImagePurlTypes = cfg.ImagePurlTypes
	opts.Image = cfg.Image
	opts.IncludeUnderInvestigation = cfg.IncludeUnderInvestigation
	maps.Copy(opts.Justifications, cfg.Justifications)

	// Unknown modes or justification values are rejected by the library.
	if err := opts.Validate(); err != nil {
		return vexconv.Options{}, err
	}
	return opts, nil
}
