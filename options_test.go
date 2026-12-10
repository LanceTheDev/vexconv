package vexconv

import (
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/openvex/go-vex/pkg/vex"
)

func TestValidate(t *testing.T) {
	if err := DefaultOptions().Validate(); err != nil {
		t.Fatalf("DefaultOptions().Validate() = %v, want nil", err)
	}

	tests := []struct {
		name    string
		mutate  func(*Options)
		wantErr string // substring of the error; "" means valid
	}{
		{"component mode without image types", func(o *Options) { o.Mode = ModeComponent; o.ImagePurlTypes = nil }, ""},
		{"upper-case image type", func(o *Options) { o.ImagePurlTypes = []string{"OCI"} }, ""},
		{"spec 1.4", func(o *Options) { o.SpecVersion = cdx.SpecVersion1_4 }, ""},
		{"spec 1.7", func(o *Options) { o.SpecVersion = cdx.SpecVersion1_7 }, ""},
		{"unknown mode", func(o *Options) { o.Mode = "images" }, "Mode"},
		{"empty mode", func(o *Options) { o.Mode = "" }, "Mode"},
		{"image mode without types", func(o *Options) { o.ImagePurlTypes = nil }, "ImagePurlTypes: empty"},
		{"unsupported image type", func(o *Options) { o.ImagePurlTypes = []string{"oci", "deb"} }, `unsupported type "deb"`},
		{"unknown OpenVEX justification", func(o *Options) { o.Justifications["no_reason"] = cdx.IAJCodeNotPresent }, "unknown OpenVEX justification"},
		{"unknown CycloneDX justification", func(o *Options) { o.Justifications[vex.ComponentNotPresent] = "gone" }, "unknown CycloneDX justification"},
		{"spec 1.3", func(o *Options) { o.SpecVersion = cdx.SpecVersion1_3 }, "SpecVersion"},
		{"spec unset", func(o *Options) { o.SpecVersion = 0 }, "SpecVersion"},
		{"image in image mode", func(o *Options) { o.Image = "dhi.io/traefik" }, ""},
		{"image in component mode", func(o *Options) { o.Mode = ModeComponent; o.Image = "dhi.io/traefik" }, "Image: only used in ModeImage"},
		{"image with tag", func(o *Options) { o.Image = "dhi.io/traefik:3.7.19" }, "Image: image \"dhi.io/traefik:3.7.19\": tags are not accepted"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := DefaultOptions()
			tt.mutate(&o)
			err := o.Validate()
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("Validate() = %v, want nil", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Errorf("Validate() = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}

	// All problems are reported at once.
	o := DefaultOptions()
	o.Mode = "x"
	o.SpecVersion = 0
	err := o.Validate()
	if err == nil || !strings.Contains(err.Error(), "Mode") || !strings.Contains(err.Error(), "SpecVersion") {
		t.Errorf("Validate() with two problems = %v, want both reported", err)
	}
}
