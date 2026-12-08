package model

import (
	"strings"
	"testing"
)

func TestValidateTransport_UnsupportedRejected(t *testing.T) {
	for _, net := range []string{"xhttp", "splithttp", "h3"} {
		err := validateTransport(net)
		if err == nil {
			t.Fatalf("expected singbox to reject %s transport", net)
		}
		if strings.Contains(err.Error(), "xray") {
			t.Fatalf("error for %s should not mention removed xray kernel: %v", net, err)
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
