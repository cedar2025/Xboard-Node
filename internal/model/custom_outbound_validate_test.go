package model

import (
	"strings"
	"testing"
)

func TestValidateCustomOutbounds(t *testing.T) {
	tests := []struct {
		name      string
		outbounds []OutboundConfig
		wantErr   string
	}{
		{
			name: "valid chain",
			outbounds: []OutboundConfig{
				{Tag: "warp", Protocol: "wireguard", Settings: map[string]any{"server": "1.1.1.1", "server_port": 2408, "private_key": "pk"}},
				{Tag: "proxy", Protocol: "socks", ProxyTag: "warp", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
			},
		},
		{
			name:      "valid native vmess settings preserved",
			outbounds: []OutboundConfig{{Tag: "vmess-native", Protocol: "vmess", Settings: map[string]any{"vnext": []any{map[string]any{"address": "1.1.1.1", "port": 443}}}}},
		},
		{
			name:      "missing tag",
			outbounds: []OutboundConfig{{Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   "custom_outbounds[0].tag is required",
		},
		{
			name:      "missing protocol",
			outbounds: []OutboundConfig{{Tag: "proxy", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   "custom_outbounds[0].protocol is required",
		},
		{
			name: "duplicate tag",
			outbounds: []OutboundConfig{
				{Tag: "proxy", Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
				{Tag: "proxy", Protocol: "http", Settings: map[string]any{"server": "3.3.3.3", "server_port": 8080}},
			},
			wantErr: `custom_outbounds[1].tag duplicates "proxy"`,
		},
		{
			name:      "self proxy tag",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", ProxyTag: "proxy", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   "custom_outbounds[0].proxy_tag must not reference itself",
		},
		{
			name:      "unknown proxy tag",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", ProxyTag: "missing", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   `custom_outbounds[0].proxy_tag references unknown outbound "missing"`,
		},
		{
			name:      "built-in proxy tag allowed",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", ProxyTag: "direct", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}}},
		},
		{
			name:      "singbox direct with interface",
			outbounds: []OutboundConfig{{Tag: "wg-egress", Protocol: "direct", Settings: map[string]any{"bind_interface": "wg0"}}},
		},
		{
			name:      "unsupported protocol",
			outbounds: []OutboundConfig{{Tag: "hy2", Protocol: "hysteria", Settings: map[string]any{"server": "2.2.2.2", "server_port": 8443}}},
			wantErr:   `custom_outbounds[0].protocol "hysteria" is not supported`,
		},
		{
			name:      "missing settings",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks"}},
			wantErr:   "custom_outbounds[0].settings is required",
		},
		{
			name:      "reserved snake case key in settings",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", Settings: map[string]any{"proxy_tag": "bad", "server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   "custom_outbounds[0].settings.proxy_tag is reserved",
		},
		{
			name:      "reserved camel case key in settings",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", Settings: map[string]any{"proxyTag": "bad", "server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   "custom_outbounds[0].settings.proxyTag is reserved",
		},
		{
			name:      "invalid server_port",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2", "server_port": 70000}}},
			wantErr:   "custom_outbounds[0].settings.server_port must be between 1 and 65535",
		},
		{
			name:      "invalid camel case serverPort",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2", "serverPort": 70000}}},
			wantErr:   "custom_outbounds[0].settings.serverPort must be between 1 and 65535",
		},
		{
			name: "proxy_tag multi-hop cycle",
			outbounds: []OutboundConfig{
				{Tag: "a", Protocol: "socks", ProxyTag: "b", Settings: map[string]any{"server": "1.1.1.1", "server_port": 1080}},
				{Tag: "b", Protocol: "socks", ProxyTag: "a", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
			},
			wantErr: "proxy_tag introduces a cycle",
		},
		{
			name:      "int64 overflow port",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2", "server_port": int64(1<<32 + 80)}}},
			wantErr:   "custom_outbounds[0].settings.server_port must be between 1 and 65535",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCustomOutbounds(tc.outbounds)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("expected no error, got %v", err)
			}
			if tc.wantErr != "" {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("unexpected error: %v", err)
				}
			}
		})
	}
}
