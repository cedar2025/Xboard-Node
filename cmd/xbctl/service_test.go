package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
)

// TestConfigHealthPortMatchesFirstInstance 验证多实例及旧版配置的端口选择。
func TestConfigHealthPortMatchesFirstInstance(t *testing.T) {
	for _, tc := range []struct {
		name, config, want string
		flag               string
	}{
		{"first-disabled", "health_port: 4444\ninstances:\n  - health_port: 0\n  - health_port: 1234\n", "0\n", "--config"},
		{"first-missing", "health_port: 4444\ninstances:\n  - {}\n  - health_port: 1234\n", "0\n", "--config="},
		{"first-enabled", "instances:\n  - health_port: 4321\n  - health_port: 1234\n", "4321\n", "-c"},
		{"legacy-enabled", "health_port: 5678\n", "5678\n", "-c="},
		{"legacy-disabled", "{}\n", "0\n", "--config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yml")
			if err := os.WriteFile(path, []byte(tc.config), 0600); err != nil {
				t.Fatal(err)
			}
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			original := os.Stdout
			os.Stdout = writer
			var args []string
			if strings.HasSuffix(tc.flag, "=") {
				args = []string{tc.flag + path}
			} else {
				args = []string{tc.flag, path}
			}
			err = runConfigHealthPort(args)
			os.Stdout = original
			writer.Close()
			output, readErr := io.ReadAll(reader)
			reader.Close()
			if err != nil || readErr != nil || string(output) != tc.want {
				t.Fatalf("got %q, want %q: %v %v", output, tc.want, err, readErr)
			}
		})
	}
}

// TestCredentialEnvironment 验证特殊字符只作为原始数据读取。
func TestCredentialEnvironment(t *testing.T) {
	value := " token 'quoted' $(touch /tmp/never) `id` \\ end "
	got, err := credentialEnvironment([]byte("TOKEN=" + value + "\n"))
	if err != nil || !reflect.DeepEqual(got, []string{"TOKEN=" + value}) {
		t.Fatalf("got %q, err %v", got, err)
	}
	for _, input := range []string{"BAD-NAME=value\n", "1BAD=value\n", "TOKEN=x\ninjected\n", "TOKEN=x\x00y\n"} {
		if _, err := credentialEnvironment([]byte(input)); err == nil {
			t.Errorf("accepted invalid credentials %q", input)
		}
	}
}

// TestServiceCommand 验证两种服务管理器的命令映射。
func TestServiceCommand(t *testing.T) {
	for _, tc := range []struct {
		backend, action, name string
		args                  []string
	}{
		{"systemd", "restart", "systemctl", []string{"restart", serviceName}},
		{"openrc", "restart", "rc-service", []string{openRCName, "restart"}},
		{"openrc", "enable", "rc-update", []string{"add", openRCName, "default"}},
		{"openrc", "disable", "rc-update", []string{"del", openRCName, "default"}},
		{"openrc", "logs", "tail", []string{"-f", openRCLog}},
		{"systemd", "logs", "journalctl", []string{"-u", serviceName, "-f"}},
	} {
		name, args, err := serviceCommand(tc.backend, tc.action, nil)
		if err != nil || name != tc.name || !reflect.DeepEqual(args, tc.args) {
			t.Errorf("%s %s: got %s %q: %v", tc.backend, tc.action, name, args, err)
		}
	}
}

// TestOpenRCLogArguments 验证日志参数仅允许指定的安全子集。
func TestOpenRCLogArguments(t *testing.T) {
	for _, args := range [][]string{{"--since", "today"}, {"/etc/passwd"}, {"-n", "-1"}, {"-n"}, {"--lines=2"}} {
		if _, _, err := serviceCommand("openrc", "logs", args); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
	name, args, err := serviceCommand("openrc", "logs", []string{"-n", "20", "-f"})
	if err != nil || name != "tail" || !reflect.DeepEqual(args, []string{"-n", "20", "-f", openRCLog}) {
		t.Fatalf("unexpected command %s %q: %v", name, args, err)
	}
	_, args, err = serviceCommand("systemd", "logs", []string{"--since", "today"})
	if err != nil || !reflect.DeepEqual(args, []string{"-u", serviceName, "--since", "today"}) {
		t.Fatalf("systemd arguments changed: %q %v", args, err)
	}
}

// TestConfigInitRejectsInvalidTokenBeforeWrites 验证拒绝非法凭据时不修改已有文件。
func TestConfigInitRejectsInvalidTokenBeforeWrites(t *testing.T) {
	dir := t.TempDir()
	paths := []string{filepath.Join(dir, "config.yml"), filepath.Join(dir, "credentials.env"), filepath.Join(dir, "meta.json")}
	for _, path := range paths {
		if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	err := runConfigInit([]string{"--mode", "node", "--panel-url", "https://example.com", "--node-id", "1", "--token", "bad\ntoken", "--config", paths[0], "--output", paths[0], "--credentials-in", paths[1], "--credentials-out", paths[1], "--meta", paths[2]})
	if err == nil {
		t.Fatal("accepted multiline token")
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil || string(data) != "original" {
			t.Fatalf("modified %s: %q %v", path, data, err)
		}
	}
}

func requireBash(t *testing.T) string {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash unavailable")
	}
	if err := exec.Command(bash, "-c", "true").Run(); err != nil {
		t.Skipf("usable bash unavailable: %v", err)
	}
	return bash
}

// TestInstallerHealthPortUsesStagedCLI 验证升级读取新解析器的零端口。
func TestInstallerHealthPortUsesStagedCLI(t *testing.T) {
	bash := requireBash(t)
	script, err := os.ReadFile(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(script), "\r\n", "\n")
	start := strings.Index(text, "load_health_port_from_config() {")
	if start < 0 {
		t.Fatal("health port function missing")
	}
	end := strings.Index(text[start:], "\n}\n")
	if end < 0 {
		t.Fatal("health port function incomplete")
	}
	function := text[start : start+end+2]
	testScript := function + `
log_error() { printf '%s\n' "$1" >&2; }
TMP_DIR="$1/staged"
CLI_PATH="$1/old"
HEALTH_PORT=65530
HEALTH_ENABLED=1
load_health_port_from_config "$1/config"
[ "$HEALTH_PORT" = 0 ] && [ "$HEALTH_ENABLED" = 0 ]
`
	// 使用临时桩模拟旧版本无输出及新版本输出零。
	command := exec.Command(bash, "-c", `d=$(mktemp -d); trap 'rm -rf "$d"' EXIT; mkdir "$d/staged"; touch "$d/config"; printf '#!/bin/sh\nexit 0\n' > "$d/old"; printf '#!/bin/sh\nprintf "0\\n"\n' > "$d/staged/xbctl"; chmod +x "$d/old" "$d/staged/xbctl"; bash -c "$1" _ "$d"`, "_", testScript)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, output)
	}
}

// TestMergeCredentialsRejectsNewline 防止凭据被拆成额外环境变量。
func TestMergeCredentialsRejectsNewline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credentials.env")
	if err := mergeCredentials("", path, "TOKEN", "x\nOTHER=y"); err == nil {
		t.Fatal("accepted multiline token")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("unexpected output file: %v", err)
	}
}

// TestInstallShParseArgsInlineEquals 验证 install.sh 对 --flag=value 语法的正确解析。
func TestInstallShParseArgsInlineEquals(t *testing.T) {
	bash := requireBash(t)
	script, err := os.ReadFile(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(script), "\r\n", "\n")
	start := strings.Index(text, "parse_args() {")
	if start < 0 {
		t.Fatal("parse_args function missing")
	}
	end := strings.Index(text[start:], "\n}\n")
	if end < 0 {
		t.Fatal("parse_args function incomplete")
	}
	function := text[start : start+end+2]
	testScript := `log_error() { printf 'LOG_ERROR: %s\n' "$1" >&2; }
usage() { :; }
` + function + `
ACTION="install"
parse_args --mode=machine --panel=https://panel.test --token=sec123 --machine-id=42 --kernel=xray --health-port=8080 --gomemlimit=512MiB --gogc=100
[ "$ACTION" = "install" ] || exit 1
[ "$MODE" = "machine" ] || exit 2
[ "$PANEL_URL" = "https://panel.test" ] || exit 3
[ "$TOKEN" = "sec123" ] || exit 4
[ "$MACHINE_ID" = "42" ] || exit 5
[ "$KERNEL_TYPE" = "xray" ] || exit 6
[ "$HEALTH_PORT" = "8080" ] || exit 7
[ "$RUNTIME_GOMEMLIMIT" = "512MiB" ] || exit 8
[ "$RUNTIME_GOGC" = "100" ] || exit 9

ACTION="install"
parse_args --mode=node --panel=https://panel.node --token=tok456 --node-id=99 --node-type=vmess --kernel=sing-box
[ "$ACTION" = "install" ] || exit 10
[ "$MODE" = "node" ] || exit 11
[ "$PANEL_URL" = "https://panel.node" ] || exit 12
[ "$TOKEN" = "tok456" ] || exit 13
[ "$NODE_ID" = "99" ] || exit 14
[ "$NODE_TYPE" = "vmess" ] || exit 15
[ "$KERNEL_TYPE" = "singbox" ] || exit 16
`
	command := exec.Command(bash, "-s")
	command.Stdin = strings.NewReader(testScript)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s\nscript was:\n%s", err, output, testScript)
	}
}

func extractBashFunc(t *testing.T, text, name string) string {
	t.Helper()
	sig := name + "() {"
	start := strings.Index(text, sig)
	if start < 0 {
		t.Fatalf("%s function missing", name)
	}
	end := strings.Index(text[start:], "\n}\n")
	if end < 0 {
		t.Fatalf("%s function incomplete", name)
	}
	return text[start : start+end+2]
}

// TestInstallShParseArgsValidation 验证 install.sh 拒绝缺值参数、未知选项及多余位置参数。
func TestInstallShParseArgsValidation(t *testing.T) {
	bash := requireBash(t)
	script, err := os.ReadFile(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(script), "\r\n", "\n")
	parseArgsFn := extractBashFunc(t, text, "parse_args")

	badCases := [][]string{
		{"--token"},
		{"--mode"},
		{"--panel"},
		{"--node-id"},
		{"--machine-id"},
		{"--unknown-flag"},
		{"-Z"},
		{"install", "extra"},
		{"upgrade", "extra"},
		{"uninstall", "extra"},
		{"status", "extra"},
		{"help", "extra"},
		{"install", "status"},
		{"bogus"},
		{"--mode=node", "extra"},
	}
	for _, args := range badCases {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			testScript := `set -Eeuo pipefail
log_error() { printf 'LOG_ERROR: %s\n' "$1" >&2; }
usage() { :; }
ACTION="install"
MODE=""
KERNEL_TYPE="singbox"
` + parseArgsFn + "\nparse_args \"$@\"\n"
			cmdArgs := append([]string{"-s", "--"}, args...)
			command := exec.Command(bash, cmdArgs...)
			command.Stdin = strings.NewReader(testScript)
			if output, err := command.CombinedOutput(); err == nil {
				t.Fatalf("expected parse_args to reject %q, output: %s", args, output)
			}
		})
	}
}

// TestInstallShLogStderrAndWhitespaceToken 验证错误/警告日志输出到 stderr 且拒绝纯空白 token。
func TestInstallShLogStderrAndWhitespaceToken(t *testing.T) {
	bash := requireBash(t)
	script, err := os.ReadFile(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(script), "\r\n", "\n")

	if !strings.Contains(text, `log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1" >&2; }`) {
		t.Fatal("log_warn does not redirect to stderr")
	}
	if !strings.Contains(text, `log_error() { echo -e "${RED}[ERROR]${NC} $1" >&2; }`) {
		t.Fatal("log_error does not redirect to stderr")
	}

	selectFn := extractBashFunc(t, text, "select_binary_source")
	validateFn := extractBashFunc(t, text, "validate_install_request")

	testScript := `set -Eeuo pipefail
RED=''; YELLOW=''; NC=''
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1" >&2; }
log_error() { echo -e "${RED}[ERROR]${NC} $1" >&2; }
` + selectFn + "\n" + validateFn + `
# Verify log_error goes to stderr even inside $(select_binary_source)
BINARY_SOURCE="/nonexistent/path/xboard-node"
err_out=$( (out=$(select_binary_source)) 2>&1 >/dev/null || true )
[[ "$err_out" == *"[ERROR] Binary source not found"* ]] || { echo "stderr missing: $err_out"; exit 1; }

# Verify whitespace-only token is rejected
PANEL_URL="https://panel.example.com"
TOKEN="   	  "
HEALTH_PORT=65530
HEALTH_ENABLED=1
KERNEL_TYPE="singbox"
MODE="node"
NODE_ID=1
if (validate_install_request) >/dev/null 2>&1; then
    echo "whitespace token should fail"
    exit 2
fi
`
	command := exec.Command(bash, "-s")
	command.Stdin = strings.NewReader(testScript)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, output)
	}
}

// TestInstallShPerformInstallLoadsHealthPortAndSkipsDepsOnUninstall 验证 perform_install 加载健康端口及 uninstall/status 不安装依赖。
func TestInstallShPerformInstallLoadsHealthPortAndSkipsDepsOnUninstall(t *testing.T) {
	bash := requireBash(t)
	script, err := os.ReadFile(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(script), "\r\n", "\n")

	performInstallFn := extractBashFunc(t, text, "perform_install")
	stagedIdx := strings.Index(performInstallFn, "install_staged_files")
	loadIdx := strings.Index(performInstallFn, `load_health_port_from_config "$CONFIG_FILE"`)
	startIdx := strings.Index(performInstallFn, "start_service")
	if stagedIdx < 0 || loadIdx < 0 || startIdx < 0 || !(stagedIdx < loadIdx && loadIdx < startIdx) {
		t.Fatalf("perform_install must call load_health_port_from_config between install_staged_files and start_service:\n%s", performInstallFn)
	}

	mainFn := extractBashFunc(t, text, "main")
	testScript := `set -Eeuo pipefail
ACTION="uninstall"
log_error() { printf '%s\n' "$1" >&2; }
usage() { :; }
prompt_menu_if_empty() { :; }
parse_args() { :; }
check_root() { :; }
ensure_systemd() { :; }
detect_arch() { echo "detect_arch should not run for $ACTION" >&2; exit 10; }
detect_os() { echo "detect_os should not run for $ACTION" >&2; exit 11; }
install_dependencies() { echo "install_dependencies should not run for $ACTION" >&2; exit 12; }
perform_uninstall() { echo "uninstalled"; }
perform_status() { echo "status_ok"; }
` + mainFn + `
out=$(main)
[ "$out" = "uninstalled" ] || exit 20
ACTION="status"
out=$( (main) )
[ "$out" = "status_ok" ] || exit 21
`
	command := exec.Command(bash, "-s")
	command.Stdin = strings.NewReader(testScript)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, output)
	}
}

func TestUpgradeAndUninstallSafetyGuards(t *testing.T) {
	denied := errors.New("denied")
	root := func(string) error { return denied }
	if err := runUpgradeWith(nil, root, "amd64"); !errors.Is(err, denied) {
		t.Fatalf("upgrade root err = %v", err)
	}
	if err := runUninstallWith([]string{"--yes", "--purge"}, root, func() string {
		t.Fatal("should not prompt after permission denied")
		return ""
	}); !errors.Is(err, denied) {
		t.Fatalf("uninstall root err = %v", err)
	}
	if err := runUpgradeWith(nil, func(string) error { return nil }, "unsupported"); err == nil || !strings.Contains(err.Error(), "unsupported architecture") {
		t.Fatalf("unsupported arch err = %v", err)
	}
}

func TestUpgradeValidationFailureIsIsolated(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "node")
	cli := filepath.Join(dir, "cli")
	for _, path := range []string{binary, cli} {
		if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	calls := 0
	deps := upgradeDeps{
		root: func(string) error { return nil }, arch: "amd64",
		binaryPath: binary, cliPath: cli, symlinkPath: filepath.Join(dir, "link"),
		download:   func(_ string, path string) error { return os.WriteFile(path, []byte("download"), 0o600) },
		rename:     func(string, string) error { t.Fatal("should not rename after failed validation"); return nil },
		service:    func(string) error { t.Fatal("should not restart service after failed validation"); return nil },
		command:    func(string, ...string) ([]byte, error) { calls++; return []byte("invalid"), errors.New("invalid") },
		updateMeta: func(string) { t.Fatal("should not update meta after failed validation") },
	}
	if err := runUpgradeWithDeps(nil, deps); err == nil || !strings.Contains(err.Error(), "version check failed") {
		t.Fatalf("validation err = %v", err)
	}
	if calls != 1 {
		t.Fatalf("validation calls = %d", calls)
	}
	for _, path := range []string{binary, cli} {
		if data, err := os.ReadFile(path); err != nil || string(data) != "original" {
			t.Fatalf("original file %s = %q, %v", path, data, err)
		}
	}
}

func TestUninstallFilesIsolation(t *testing.T) {
	for _, purge := range []bool{false, true} {
		t.Run(map[bool]string{false: "preserve", true: "purge"}[purge], func(t *testing.T) {
			dir := t.TempDir()
			install := filepath.Join(dir, "install")
			if err := os.Mkdir(install, 0o700); err != nil {
				t.Fatal(err)
			}
			service := filepath.Join(dir, "service")
			binary := filepath.Join(dir, "binary")
			meta := filepath.Join(install, "meta")
			config := filepath.Join(install, "config")
			for _, path := range []string{service, binary, meta, config} {
				if err := os.WriteFile(path, []byte("data"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var actions []string
			deps := uninstallDeps{
				servicePath: service, openRCPath: filepath.Join(dir, "openrc"),
				binaryPaths: []string{binary}, installRoot: install, metaPath: meta,
				backend: func() (string, error) { return "systemd", nil },
				exists:  fileExists,
				manage:  func(action string) error { actions = append(actions, action); return nil },
				remove:  os.Remove, removeAll: os.RemoveAll,
			}
			if err := uninstallFiles(purge, deps); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(actions, []string{"stop", "disable", "reload"}) {
				t.Fatalf("service actions = %v", actions)
			}
			_, err := os.Stat(config)
			if purge && !os.IsNotExist(err) {
				t.Fatalf("config still exists after purge: %v", err)
			}
			if !purge && err != nil {
				t.Fatalf("config missing when purge=false: %v", err)
			}
		})
	}
}

func TestCollectRowsAndHealthIsolation(t *testing.T) {
	dir := t.TempDir()
	serviceCalls, healthCalls := 0, 0
	service := func() string { serviceCalls++; return "active" }
	health := func() string { healthCalls++; return "ok" }
	meta := filepath.Join(dir, "meta.json")
	if err := os.WriteFile(meta, []byte(`{"instances":[{"id":"z","mode":"machine","panel_url":"https://z","machine_id":7},{"id":"a","mode":"node","panel_url":"https://a","node_id":3}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	rows, err := collectRowsFromMetaAt(meta, service, health)
	want := []instanceRow{{ID: "a", Mode: "node", Panel: "https://a", Target: "node_id=3", Service: "active", Health: "ok"}, {ID: "z", Mode: "machine", Panel: "https://z", Target: "machine_id=7", Service: "active", Health: "ok"}}
	if err != nil || !reflect.DeepEqual(rows, want) {
		t.Fatalf("rows = %#v, err = %v", rows, err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	_, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf("instances:\n  - health_port: %d\n", port)), 0600); err != nil {
		t.Fatal(err)
	}
	if got := instanceAwareHealthAt(cfg, meta); got != "ok" {
		t.Fatalf("instance health = %q", got)
	}
	server.Close()
	if got := instanceAwareHealthAt(cfg, meta); got != "down" {
		t.Fatalf("stopped server health = %q", got)
	}
}

func TestRunConfigInitClearsHealthPortWhenReplacingNonFirstInstance(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yml")
	credPath := filepath.Join(dir, "credentials.env")
	metaPath := filepath.Join(dir, "install-meta.json")

	if err := runConfigInit([]string{
		"--output", cfgPath,
		"--credentials-out", credPath,
		"--meta", metaPath,
		"--mode", "node",
		"--panel-url", "https://a.example.com",
		"--token", "tok1",
		"--node-id", "1",
		"--health-port", "65530",
	}); err != nil {
		t.Fatalf("first init: %v", err)
	}

	// Append second instance and then replace it again with default non-zero health-port.
	for _, tok := range []string{"tok2", "tok2-updated"} {
		if err := runConfigInit([]string{
			"--config", cfgPath,
			"--output", cfgPath,
			"--credentials-in", credPath,
			"--credentials-out", credPath,
			"--meta", metaPath,
			"--mode", "node",
			"--panel-url", "https://b.example.com",
			"--token", tok,
			"--node-id", "2",
			"--health-port", "65530",
		}); err != nil {
			t.Fatalf("second instance init (%s): %v", tok, err)
		}
	}

	credData, err := os.ReadFile(credPath)
	if err != nil {
		t.Fatalf("ReadFile credentials: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(credData)), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			t.Setenv(k, v)
		}
	}

	root, err := config.LoadRoot(cfgPath)
	if err != nil {
		t.Fatalf("LoadRoot: %v", err)
	}
	instances, err := root.NormalizeInstances()
	if err != nil {
		t.Fatalf("NormalizeInstances: %v", err)
	}
	if len(instances) != 2 || instances[0].HealthPort != 65530 || instances[1].HealthPort != 0 {
		t.Fatalf("unexpected health ports: i0=%d i1=%d", instances[0].HealthPort, instances[1].HealthPort)
	}
	if err := config.ValidateStartupLayout(instances); err != nil {
		t.Fatalf("ValidateStartupLayout failed after replacing non-first instance: %v", err)
	}
}

func TestPanelAndPanelURLAliasesUnified(t *testing.T) {
	dir := t.TempDir()
	for i, flag := range []string{"--panel", "--panel-url"} {
		cfgPath := filepath.Join(dir, fmt.Sprintf("cfg-%d.yml", i))
		credPath := filepath.Join(dir, fmt.Sprintf("cred-%d.env", i))
		metaPath := filepath.Join(dir, fmt.Sprintf("meta-%d.json", i))
		if err := runConfigInit([]string{
			"--output", cfgPath,
			"--credentials-out", credPath,
			"--meta", metaPath,
			"--mode", "node",
			flag, "https://panel.example.com",
			"--token", "tok",
			"--node-id", "1",
		}); err != nil {
			t.Fatalf("runConfigInit with %s failed: %v", flag, err)
		}
		if gotPanel, gotID, err := parseRemoveNodeArgs([]string{flag, "https://panel.example.com", "--node-id", "1"}); err != nil || gotPanel != "https://panel.example.com" || gotID != 1 {
			t.Fatalf("parseRemoveNodeArgs(%s) = (%q, %d, %v)", flag, gotPanel, gotID, err)
		}
		if gotPanel, gotID, err := parseRemoveMachineArgs([]string{flag, "https://panel.example.com", "--machine-id", "2"}); err != nil || gotPanel != "https://panel.example.com" || gotID != 2 {
			t.Fatalf("parseRemoveMachineArgs(%s) = (%q, %d, %v)", flag, gotPanel, gotID, err)
		}
	}
}
