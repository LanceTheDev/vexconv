package vexconv

// Report counts what FromOpenVEX did and left out. The library does not log;
// callers decide what to do with it.
type Report struct {
	Statements int // statements in the input document
	Converted  int // vulnerabilities written to the BOM

	Superseded                int // statements replaced by a later one for the same CVE (ModeImage) or CVE+purl (ModeComponent)
	SkippedUnderInvestigation int // under_investigation with IncludeUnderInvestigation=false
	SkippedNoImage            int // ModeImage: statement names no image product (docs/decisions.md #3)
	SkippedVersionlessPurls   int // ModeComponent: product/subcomponent purls without version
	SkippedNoComponent        int // ModeComponent: statement has no versioned package purl left
}
