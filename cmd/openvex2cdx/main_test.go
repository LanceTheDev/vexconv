package main

import "testing"

func TestBuildVersion(t *testing.T) {
	tests := []struct {
		name    string
		ldflags string
		want    string
	}{
		{name: "release build", ldflags: "v0.2.0", want: "v0.2.0"},
		// Test binaries have no module version in their build info.
		{name: "local build", ldflags: "", want: "devel"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			old := version
			t.Cleanup(func() { version = old })
			version = tt.ldflags
			if got := buildVersion(); got != tt.want {
				t.Errorf("buildVersion() = %q, want %q", got, tt.want)
			}
		})
	}
}
