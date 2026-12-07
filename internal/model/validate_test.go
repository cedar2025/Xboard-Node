package model

import (
	"strings"
	"testing"
)

func TestResolveKernelForTransport(t *testing.T) {
	tests := []struct {
		network    string
		configured string
		want       string
	}{
		{"xhttp", "singbox", "xray"},
		{"xhttp", "sing-box", "xray"},
		{"splithttp", "singbox", "xray"},
		{"h2", "xray", "singbox"},
		{"h2", "xray-core", "singbox"},
		{"http", "xray", "singbox"},
		{"quic", "xray", "singbox"},
		{"h3", "xray", "xray"},
		{"h3", "singbox", "singbox"},
		{"tcp", "singbox", "singbox"},
		{"tcp", "xray", "xray"},
		{"ws", "singbox", "singbox"},
		{"ws", "xray", "xray"},
	}

	for _, tt := range tests {
		got := ResolveKernelForTransport(tt.network, tt.configured)
		if got != tt.want {
			t.Errorf("ResolveKernelForTransport(%q, %q) = %q, want %q", tt.network, tt.configured, got, tt.want)
		}
	}
}

func TestNormalizeKernelType(t *testing.T) {
	tests := []struct {
		input   string
		want    string
		wantErr bool
	}{
		{"singbox", "singbox", false},
		{"sing-box", "singbox", false},
		{"Sing-Box", "singbox", false},
		{"xray", "xray", false},
		{"xray-core", "xray", false},
		{"Xray-Core", "xray", false},
		{"unknown", "", true},
	}

	for _, tt := range tests {
		got, err := normalizeKernelType(tt.input)
		if (err != nil) != tt.wantErr {
			t.Errorf("normalizeKernelType(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			continue
		}
		if got != tt.want {
			t.Errorf("normalizeKernelType(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestValidateTransportKernel_H3RejectedByBoth(t *testing.T) {
	for _, kernelType := range []string{"singbox", "xray"} {
		err := validateTransportKernel("h3", kernelType)
		if err == nil {
			t.Fatalf("expected %s to reject h3 transport", kernelType)
		}
		if strings.Contains(err.Error(), "instead") {
			t.Fatalf("error for %s should not suggest another unsupported kernel: %v", kernelType, err)
		}
	}
}

func TestValidateCustomOutbounds_RejectsExplicitNull(t *testing.T) {
	outbounds := []OutboundConfig{{
		Tag:      "proxy",
		Protocol: "socks",
		Settings: map[string]any{"server": nil, "server_port": 1080},
	}}
	if err := ValidateCustomOutbounds(outbounds); err == nil {
		t.Fatal("expected explicit null setting value to be rejected")
	}
}
