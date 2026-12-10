// Command openvex2cdx converts an OpenVEX file to CycloneDX VEX on stdout.
//
//	openvex2cdx <openvex.json> > out.cdx.json
//	openvex2cdx --version
//
// Environment (unset or empty = vexconv.DefaultOptions), see config.go:
//
//	VEXCONV_MODE                         image | component
//	VEXCONV_IMAGE_PURL_TYPES             comma-separated, preference order, e.g. "oci,docker"
//	VEXCONV_IMAGE                        image the document is about, "registry/repo[@sha256:…]"
//	VEXCONV_INCLUDE_UNDER_INVESTIGATION  true | false
//	VEXCONV_JUSTIFICATIONS               per-key overrides, "openvex=cyclonedx,..."
package main

import (
	"errors"
	"fmt"
	"os"
	"runtime/debug"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/openvex/go-vex/pkg/vex"

	"github.com/LanceTheDev/vexconv"
)

// version is set by release builds via -ldflags "-X main.version=v<semver>".
var version string

// buildVersion returns the release version, else the module version of a
// `go install …@<version>` build, else "devel".
func buildVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "devel"
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "openvex2cdx:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 1 && (args[0] == "--version" || args[0] == "-version") {
		fmt.Println("openvex2cdx", buildVersion())
		return nil
	}
	if len(args) != 1 {
		return errors.New("usage: openvex2cdx <openvex.json> | --version")
	}
	opts, err := newOptions()
	if err != nil {
		return err
	}
	doc, err := vex.Open(args[0])
	if err != nil {
		return fmt.Errorf("read %s: %w", args[0], err)
	}
	bom, report, err := vexconv.FromOpenVEX(doc, opts)
	if errors.Is(err, vexconv.ErrNoImage) {
		// The library doesn't know env names, so the hint is added here.
		return fmt.Errorf("%w; if the image is identified outside the document (e.g. VEX from an attestation), set VEXCONV_IMAGE=registry/repo[@sha256:…]", err)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "openvex2cdx: %+v\n", report)
	enc := cdx.NewBOMEncoder(os.Stdout, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	return enc.EncodeVersion(bom, opts.SpecVersion)
}
