// Command openvex2cdx converts an OpenVEX file to CycloneDX VEX on stdout.
//
//	openvex2cdx <openvex.json> > out.cdx.json
//
// Environment (unset or empty = vexconv.DefaultOptions), see config.go:
//
//	VEXCONV_MODE                         image | component
//	VEXCONV_IMAGE_PURL_TYPES             comma-separated, preference order, e.g. "oci,docker"
//	VEXCONV_INCLUDE_UNDER_INVESTIGATION  true | false
//	VEXCONV_JUSTIFICATIONS               per-key overrides, "openvex=cyclonedx,..."
package main

import (
	"errors"
	"fmt"
	"os"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/openvex/go-vex/pkg/vex"

	"github.com/LanceTheDev/vexconv"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "openvex2cdx:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: openvex2cdx <openvex.json>")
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
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "openvex2cdx: %+v\n", report)
	enc := cdx.NewBOMEncoder(os.Stdout, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	return enc.EncodeVersion(bom, opts.SpecVersion)
}
