package main

import (
	"strings"
	"testing"
)

func TestNewOptionsImage(t *testing.T) {
	tests := []struct {
		name    string
		env     string
		want    string
		wantErr string // substring; "" means no error
	}{
		{name: "unset keeps the default", env: "", want: ""},
		{name: "image with digest", env: "dhi.io/traefik@sha256:2c4399fb8b78e49cd5658c02f96184b69d0ac50ff737ccb5d12a8b34544cb764",
			want: "dhi.io/traefik@sha256:2c4399fb8b78e49cd5658c02f96184b69d0ac50ff737ccb5d12a8b34544cb764"},
		{name: "tag is rejected before reading input", env: "dhi.io/traefik:3.7.19", wantErr: "tags are not accepted"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("VEXCONV_IMAGE", tt.env)
			opts, err := newOptions()
			switch {
			case tt.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("newOptions() error = %v, want %q", err, tt.wantErr)
				}
			case err != nil:
				t.Fatalf("newOptions() error = %v", err)
			case opts.Image != tt.want:
				t.Errorf("Image = %q, want %q", opts.Image, tt.want)
			}
		})
	}
}
