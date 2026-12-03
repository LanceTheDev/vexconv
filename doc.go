// Package vexconv converts between VEX formats.
//
// Currently one direction is implemented: FromOpenVEX turns an OpenVEX
// document into a CycloneDX VEX document that Dependency-Track (DT) 5.x
// accepts on /api/v1/vex. Options and Report belong to that direction.
//
// Pipeline:
//
//	OpenVEX JSON --vex.Parse (go-vex)--> *vex.VEX --FromOpenVEX--> *cdx.BOM --cdx.NewBOMEncoder--> CycloneDX JSON
//
// The package never reads environment variables or files; callers pass
// Options. See cmd/openvex2cdx for an env-driven binary.
package vexconv
