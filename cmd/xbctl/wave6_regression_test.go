package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"gopkg.in/yaml.v3"
)

func TestSanitizeEnvKey(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"node-1", "NODE_1"},
		{"node_panel.example.com_10_20", "NODE_PANEL_EXAMPLE_COM_10_20"},
		{"a:b/c.d@e", "A_B_C_D_E"},
		{"123-abc_XYZ", "123_ABC_XYZ"},
	}

	for _, tc := range tests {
		got := sanitizeEnvKey(tc.input)
		if got != tc.expected {
			t.Errorf("sanitizeEnvKey(%q) = %q; want %q", tc.input, got, tc.expected)
		}
	}
}

func TestRemoveBindingMultiNode(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yml")
	credPath := filepath.Join(dir, "credentials.env")
	metaPath := filepath.Join(dir, "install-meta.json")

	root := &config.RootConfig{
		Instances: []config.Config{
			{
				Panel: config.PanelConfig{
					URL:      "https://panel.example.com",
					TokenEnv: "INSTANCE_1_API_KEY",
				},
				Nodes: []config.NodeEntry{
					{NodeID: 10, NodeType: "vless"},
					{NodeID: 20, NodeType: "vmess"},
				},
			},
		},
	}
	data, err := yaml.Marshal(root)
	if err != nil {
		t.Fatalf("marshal error: %v", err)
	}
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatalf("write file error: %v", err)
	}
	if err := os.WriteFile(credPath, []byte("INSTANCE_1_API_KEY=secret\n"), 0o600); err != nil {
		t.Fatalf("write creds error: %v", err)
	}

	var svcActions []string
	svcStub := func(action string, _ ...string) error {
		svcActions = append(svcActions, action)
		return nil
	}

	if err := removeBindingAt(cfgPath, credPath, metaPath, svcStub, "https://panel.example.com", 10, 0, ""); err != nil {
		t.Fatalf("removeBindingAt error: %v", err)
	}
	if len(svcActions) != 1 || svcActions[0] != "restart" {
		t.Fatalf("expected restart action, got %v", svcActions)
	}

	updated, err := loadWritableRootConfig(cfgPath)
	if err != nil {
		t.Fatalf("reload config error: %v", err)
	}
	if len(updated.Instances) != 1 || len(updated.Instances[0].Nodes) != 1 || updated.Instances[0].Nodes[0].NodeID != 20 {
		t.Fatalf("expected only node 20 remaining, got %+v", updated.Instances)
	}
}

func TestConfigInit_TrimsInputsAndNormalizesKernel(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yml")
	credsPath := filepath.Join(dir, "credentials.env")
	metaPath := filepath.Join(dir, "install-meta.json")

	args := []string{
		"--mode", "node",
		"--panel-url", "  https://panel.example.com/  ",
		"--token", "  supersecret  ",
		"--node-id", "123",
		"--kernel", "sing-box",
		"--output", cfgPath,
		"--credentials-out", credsPath,
		"--meta", metaPath,
		"--install-root", dir,
	}

	if err := runConfigInit(args); err != nil {
		t.Fatalf("runConfigInit failed: %v", err)
	}

	root, err := loadWritableRootConfig(cfgPath)
	if err != nil {
		t.Fatalf("loadWritableRootConfig: %v", err)
	}
	if len(root.Instances) != 1 {
		t.Fatalf("expected 1 instance, got %d", len(root.Instances))
	}
	inst := root.Instances[0]
	if inst.Panel.URL != "https://panel.example.com/" {
		t.Errorf("panel.url not trimmed: %q", inst.Panel.URL)
	}
	if inst.Kernel.Type != "singbox" {
		t.Errorf("kernel.type not normalized to singbox: %q", inst.Kernel.Type)
	}

	// Verify credentials file doesn't have leading/trailing spaces around token
	credData, err := os.ReadFile(credsPath)
	if err != nil {
		t.Fatalf("read credentials: %v", err)
	}
	lines, err := credentialEnvironment(credData)
	if err != nil {
		t.Fatalf("parse credentials: %v", err)
	}
	found := false
	for _, line := range lines {
		if line == inst.Panel.TokenEnv+"=supersecret" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected clean token in credentials, got: %s", string(credData))
	}
}

func TestConfigInitSecondInstanceClearsHealthPortWhenFirstDisabled(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yml")
	credPath := filepath.Join(dir, "credentials.env")
	metaPath := filepath.Join(dir, "install-meta.json")

	if err := runConfigInit([]string{
		"--config", cfgPath, "--output", cfgPath,
		"--credentials-in", credPath, "--credentials-out", credPath,
		"--meta", metaPath,
		"--mode", "node", "--panel-url", "https://panel-a.example.com",
		"--node-id", "1", "--token", "tok1", "--health-port", "0",
		"--install-root", dir,
	}); err != nil {
		t.Fatalf("first init: %v", err)
	}

	if err := runConfigInit([]string{
		"--config", cfgPath, "--output", cfgPath,
		"--credentials-in", credPath, "--credentials-out", credPath,
		"--meta", metaPath,
		"--mode", "node", "--panel-url", "https://panel-b.example.com",
		"--node-id", "2", "--token", "tok2", "--health-port", "65530",
		"--install-root", dir,
	}); err != nil {
		t.Fatalf("second init: %v", err)
	}

	root, err := loadWritableRootConfig(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if len(root.Instances) != 2 {
		t.Fatalf("instances = %d, want 2", len(root.Instances))
	}
	if root.Instances[0].HealthPort != 0 || root.Instances[1].HealthPort != 0 {
		t.Fatalf("health ports = [%d, %d], want [0, 0]", root.Instances[0].HealthPort, root.Instances[1].HealthPort)
	}
}

func TestConfigInitRejectsInvalidModeAndEmptyToken(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yml")
	credPath := filepath.Join(dir, "credentials.env")
	metaPath := filepath.Join(dir, "install-meta.json")

	if err := runConfigInit([]string{
		"--mode", "nod",
		"--panel-url", "https://panel.example.com",
		"--node-id", "1",
		"--token", "tok",
		"--output", cfgPath,
		"--credentials-out", credPath,
		"--meta", metaPath,
	}); err == nil {
		t.Fatal("expected error for invalid --mode")
	}

	for _, tok := range []string{"", "   ", "\t\n"} {
		if err := runConfigInit([]string{
			"--mode", "node",
			"--panel-url", "https://panel.example.com",
			"--node-id", "1",
			"--token", tok,
			"--output", cfgPath,
			"--credentials-out", credPath,
			"--meta", metaPath,
		}); err == nil {
			t.Fatalf("expected error for empty/whitespace token %q", tok)
		}
	}

	for _, p := range []string{cfgPath, credPath, metaPath} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("unexpected file written on validation failure: %s", p)
		}
	}
}

func TestWriteInstallMetaVersionedPreservesExistingVersion(t *testing.T) {
	dir := t.TempDir()
	metaPath := filepath.Join(dir, "install-meta.json")

	root := &config.RootConfig{
		Instances: []config.Config{
			{
				Panel: config.PanelConfig{URL: "https://panel.example.com", NodeID: 1},
			},
		},
	}

	if err := writeInstallMetaVersioned(metaPath, root, "v1.2.3", ""); err != nil {
		t.Fatalf("writeInstallMetaVersioned initial: %v", err)
	}
	if err := writeInstallMetaVersioned(metaPath, root, "", "custom-latest"); err != nil {
		t.Fatalf("writeInstallMetaVersioned empty ver: %v", err)
	}
	meta, err := loadInstallMeta(metaPath)
	if err != nil {
		t.Fatalf("loadInstallMeta: %v", err)
	}
	if meta.Version != "v1.2.3" {
		t.Fatalf("Version = %q, want %q", meta.Version, "v1.2.3")
	}
	if meta.LatestInstanceID != "custom-latest" {
		t.Fatalf("LatestInstanceID = %q, want %q", meta.LatestInstanceID, "custom-latest")
	}

	if err := writeInstallMetaVersioned(metaPath, root, "   ", ""); err != nil {
		t.Fatalf("writeInstallMetaVersioned whitespace ver: %v", err)
	}
	meta, err = loadInstallMeta(metaPath)
	if err != nil {
		t.Fatalf("loadInstallMeta after whitespace: %v", err)
	}
	if meta.Version != "v1.2.3" {
		t.Fatalf("Version after whitespace = %q, want %q", meta.Version, "v1.2.3")
	}

	freshMeta := filepath.Join(dir, "fresh-meta.json")
	if err := writeInstallMetaVersioned(freshMeta, root, "", ""); err != nil {
		t.Fatalf("writeInstallMetaVersioned fresh: %v", err)
	}
	meta, err = loadInstallMeta(freshMeta)
	if err != nil {
		t.Fatalf("loadInstallMeta fresh: %v", err)
	}
	if meta.Version != "unknown" {
		t.Fatalf("fresh Version = %q, want %q", meta.Version, "unknown")
	}
}

func TestRemoveBindingNormalizesPanelURL(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yml")
	credPath := filepath.Join(dir, "credentials.env")
	metaPath := filepath.Join(dir, "install-meta.json")

	root := &config.RootConfig{
		Instances: []config.Config{
			{
				Panel: config.PanelConfig{
					URL:      "https://panel.example.com/",
					NodeID:   10,
					TokenEnv: "ENV_NODE_10",
				},
			},
			{
				Panel: config.PanelConfig{
					URL:      "HTTPS://Other.Example.COM/base/",
					TokenEnv: "ENV_MACHINE_20",
				},
				Machine: &config.MachineConfig{
					MachineID: 20,
					TokenEnv:  "ENV_MACHINE_20",
				},
			},
		},
	}
	if err := writeRootConfig(cfgPath, root); err != nil {
		t.Fatalf("writeRootConfig: %v", err)
	}
	if err := os.WriteFile(credPath, []byte("ENV_NODE_10=tok10\nENV_MACHINE_20=tok20\n"), 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}

	var svcActions []string
	svcStub := func(action string, _ ...string) error {
		svcActions = append(svcActions, action)
		return nil
	}

	// Remove node 10 using uppercase scheme/host and no trailing slash
	if err := removeBindingAt(cfgPath, credPath, metaPath, svcStub, "  HTTPS://Panel.Example.COM  ", 10, 0, ""); err != nil {
		t.Fatalf("removeBindingAt node: %v", err)
	}
	if len(svcActions) != 1 || svcActions[0] != "restart" {
		t.Fatalf("expected restart after removing first of two bindings, got %v", svcActions)
	}

	// Remove machine 20 using lowercase scheme/host and no trailing slash
	if err := removeBindingAt(cfgPath, credPath, metaPath, svcStub, "https://other.example.com/base", 0, 20, ""); err != nil {
		t.Fatalf("removeBindingAt machine: %v", err)
	}
	if len(svcActions) != 2 || svcActions[1] != "stop" {
		t.Fatalf("expected stop after removing last binding, got %v", svcActions)
	}

	loaded, err := loadWritableRootConfig(cfgPath)
	if err != nil {
		t.Fatalf("loadWritableRootConfig: %v", err)
	}
	if len(normalizeRootInstances(loaded)) != 0 {
		t.Fatalf("expected 0 remaining instances, got %d", len(normalizeRootInstances(loaded)))
	}
}

func TestInstanceModeReturnsStandalone(t *testing.T) {
	standaloneInst := config.Config{
		Standalone: &config.StandaloneConfig{
			Enabled: true,
			Node:    config.StandaloneNodeConfig{Protocol: "vless", ServerPort: 8443},
			Users:   []config.StandaloneUser{{ID: 1, UUID: "u1"}},
		},
	}
	if got := instanceMode(standaloneInst); got != "standalone" {
		t.Fatalf("instanceMode(standalone) = %q, want %q", got, "standalone")
	}
	machineInst := config.Config{Machine: &config.MachineConfig{MachineID: 5}}
	if got := instanceMode(machineInst); got != "machine" {
		t.Fatalf("instanceMode(machine) = %q, want %q", got, "machine")
	}
	nodeInst := config.Config{Panel: config.PanelConfig{URL: "https://p.example.com", NodeID: 1}}
	if got := instanceMode(nodeInst); got != "node" {
		t.Fatalf("instanceMode(node) = %q, want %q", got, "node")
	}

	metaPath := filepath.Join(t.TempDir(), "install-meta.json")
	root := &config.RootConfig{Instances: []config.Config{standaloneInst}}
	if err := writeInstallMetaVersioned(metaPath, root, "v1.0.0", ""); err != nil {
		t.Fatalf("writeInstallMetaVersioned: %v", err)
	}
	meta, err := loadInstallMeta(metaPath)
	if err != nil {
		t.Fatalf("loadInstallMeta: %v", err)
	}
	if len(meta.Instances) != 1 || meta.Instances[0].Mode != "standalone" {
		t.Fatalf("meta.Instances = %+v, want single standalone mode", meta.Instances)
	}
}
