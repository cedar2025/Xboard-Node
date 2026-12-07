package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAutoInstanceIDMultiNodeUsesUnderscore(t *testing.T) {
	cfg := &Config{
		Panel: PanelConfig{
			URL: "https://panel.example.com",
		},
		Nodes: []NodeEntry{
			{NodeID: 101, NodeType: "vless"},
			{NodeID: 202, NodeType: "vmess"},
		},
	}

	id, err := cfg.AutoInstanceID()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(id, ",") {
		t.Fatalf("id should not contain comma: %s", id)
	}
	if !strings.Contains(id, "101_202") {
		t.Fatalf("id should contain 101_202, got %s", id)
	}
}

func TestExpandNodesDeepCopiesDNSEnv(t *testing.T) {
	cfg := &Config{
		Panel: PanelConfig{
			URL: "https://panel.example.com",
		},
		Cert: CertConfig{
			DNSEnv: map[string]string{
				"CF_Token": "original_token",
			},
		},
		Nodes: []NodeEntry{
			{NodeID: 10},
			{NodeID: 20},
		},
	}

	nodes := cfg.ExpandNodes()
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(nodes))
	}

	// Mutating node 0's DNSEnv must not affect node 1's DNSEnv or original cfg.Cert.DNSEnv
	nodes[0].Cert.DNSEnv["CF_Token"] = "mutated_token"
	if cfg.Cert.DNSEnv["CF_Token"] != "original_token" {
		t.Fatalf("parent DNSEnv was modified: %v", cfg.Cert.DNSEnv["CF_Token"])
	}
	if nodes[1].Cert.DNSEnv["CF_Token"] != "original_token" {
		t.Fatalf("sibling DNSEnv was modified: %v", nodes[1].Cert.DNSEnv["CF_Token"])
	}
}

func TestValidateStandaloneRejectsMachineMode(t *testing.T) {
	cfg := &Config{
		Kernel: KernelConfig{Type: "singbox"},
		Machine: &MachineConfig{
			MachineID: 42,
			Token:     "machine-token",
		},
		Standalone: &StandaloneConfig{
			Enabled: true,
			Node:    StandaloneNodeConfig{Protocol: "vless", ServerPort: 8443},
			Users:   []StandaloneUser{{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}},
		},
	}
	err := cfg.validateStandalone()
	if err == nil {
		t.Fatal("expected validateStandalone to reject machine mode")
	}
	if !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("unexpected error: %v", err)
	}

	path := filepath.Join(t.TempDir(), "config.yml")
	yamlContent := `
machine:
  machine_id: 42
  token: "machine-token"
standalone:
  enabled: true
  node:
    protocol: "vless"
    server_port: 8443
  users:
    - id: 1
      uuid: "11111111-1111-1111-1111-111111111111"
kernel:
  type: singbox
`
	if err := os.WriteFile(path, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected Load to reject standalone+machine, got: %v", err)
	}
}
