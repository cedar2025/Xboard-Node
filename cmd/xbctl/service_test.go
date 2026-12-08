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
	err := runConfigInit([]string{"--mode", "node", "--panel", "https://example.com", "--node-id", "1", "--token", "bad\ntoken", "--config", paths[0], "--output", paths[0], "--credentials-in", paths[1], "--credentials-out", paths[1], "--meta", paths[2]})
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

// TestBindAddRestartsService 验证 bind add-node 调用 config init 后重启服务，由外部脚本负责服务文件初始化。
func TestBindAddRestartsService(t *testing.T) {
	var actions []string
	err := runBindAddWith(
		"node",
		[]string{"--panel", "https://panel.example.com", "--token", "tok", "--node-id", "1"},
		func([]string) error { actions = append(actions, "init"); return nil },
		func(action string, _ ...string) error {
			actions = append(actions, action)
			return nil
		},
	)
	if err != nil {
		t.Fatalf("runBindAddWith: %v", err)
	}
	if !reflect.DeepEqual(actions, []string{"init", "restart"}) {
		t.Fatalf("actions = %v, want [init restart]", actions)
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
	parseArgsFn := extractBashFunc(t, text, "parse_args")
	testScript := `log_error() { printf 'LOG_ERROR: %s\n' "$1" >&2; }
usage() { :; }
` + parseArgsFn + `
ACTION="install"
HEALTH_PORT=65530
RELEASE_VERSION="latest"
VERSION_SET=0
BINARY_SOURCE=""
BINARY_EXPLICIT=0
CLI_BINARY_SOURCE=""
CLI_EXPLICIT=0
BINARIES_ONLY=0
parse_args --health-port=8080 --version=v3.0.0 --binary=/tmp/node --xbctl-binary=/tmp/xbctl --binaries-only
[ "$ACTION" = "install" ] || exit 1
[ "$HEALTH_PORT" = "8080" ] || exit 3
[ "$RELEASE_VERSION" = "v3.0.0" ] || exit 4
[ "$VERSION_SET" -eq 1 ] || exit 5
[ "$BINARY_SOURCE" = "/tmp/node" ] || exit 6
[ "$BINARY_EXPLICIT" -eq 1 ] || exit 7
[ "$CLI_BINARY_SOURCE" = "/tmp/xbctl" ] || exit 8
[ "$CLI_EXPLICIT" -eq 1 ] || exit 9
[ "$BINARIES_ONLY" -eq 1 ] || exit 10

ACTION="install"
parse_args --health-port=0
[ "$HEALTH_PORT" = "0" ] || exit 12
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
		{"--health-port"},
		{"--health-port", "-1"},
		{"--kernel", "singbox"},
		{"--version"},
		{"--binary"},
		{"--xbctl-binary"},
		{"--unknown-flag"},
		{"--panel", "https://panel.example.com"},
		{"--panel-url", "https://panel.example.com"},
		{"-Z"},
		{"upgrade"},
		{"uninstall"},
		{"status"},
		{"install", "extra"},
		{"help", "extra"},
		{"install", "help"},
		{"bogus"},
	}
	for _, args := range badCases {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			testScript := `set -Eeuo pipefail
log_error() { printf 'LOG_ERROR: %s\n' "$1" >&2; }
usage() { :; }
ACTION="install"
HEALTH_PORT=65530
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

// TestInstallShLogStderrAndPureScope 验证日志重定向到 stderr 且脚本只负责二进制下载、配置及服务文件初始化。
func TestInstallShLogStderrAndPureScope(t *testing.T) {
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
	parseArgsFn := extractBashFunc(t, text, "parse_args")
	performInstallFn := extractBashFunc(t, text, "perform_install")
	initCfgFn := extractBashFunc(t, text, "init_config_files")
	for _, forbidden := range []string{"service install", "--panel-url"} {
		if strings.Contains(parseArgsFn+performInstallFn+initCfgFn, forbidden) {
			t.Fatalf("install.sh executable functions must not contain %q", forbidden)
		}
	}
	if strings.Contains(parseArgsFn, "--panel") {
		t.Fatal("install.sh parse_args must not accept binding flag --panel")
	}
	svcGo, err := os.ReadFile("service.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"systemdServiceUnit", "openRCServiceScript", "runServiceInstall"} {
		if strings.Contains(string(svcGo), forbidden) {
			t.Fatalf("service.go must not contain %q", forbidden)
		}
	}

	selectFn := extractBashFunc(t, text, "select_binary_source")
	testScript := `set -Eeuo pipefail
RED=''; YELLOW=''; NC=''
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1" >&2; }
log_error() { echo -e "${RED}[ERROR]${NC} $1" >&2; }
` + selectFn + `
BINARY_SOURCE="/nonexistent/path/xboard-node"
err_out=$( (out=$(select_binary_source)) 2>&1 >/dev/null || true )
[[ "$err_out" == *"[ERROR] Binary source not found"* ]] || { echo "stderr missing: $err_out"; exit 1; }
`
	command := exec.Command(bash, "-s")
	command.Stdin = strings.NewReader(testScript)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, output)
	}
}

// TestInstallShDefaultChecksExistenceAndInitializesMissing 验证 install.sh 默认检查二进制、配置与服务文件是否存在，缺失时下载或初始化，已存在则跳过。
func TestInstallShDefaultChecksExistenceAndInitializesMissing(t *testing.T) {
	bash := requireBash(t)
	script, err := os.ReadFile(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(script), "\r\n", "\n")

	needBinFn := extractBashFunc(t, text, "need_binary_install")
	initCfgFn := extractBashFunc(t, text, "init_config_files")
	initSvcFn := extractBashFunc(t, text, "init_service_file")
	performInstallFn := extractBashFunc(t, text, "perform_install")
	parseArgsFn := extractBashFunc(t, text, "parse_args")
	mainFn := extractBashFunc(t, text, "main")

	testScript := `set -Eeuo pipefail
root_dir=$(mktemp -d)
trap 'rm -rf "$root_dir"' EXIT
INSTALL_ROOT="$root_dir/etc"
INSTALL_META="$INSTALL_ROOT/install-meta.json"
CONFIG_FILE="$INSTALL_ROOT/config.yml"
CREDENTIALS_FILE="$INSTALL_ROOT/credentials.env"
BINARY_PATH="$root_dir/bin/xboard-node"
CLI_PATH="$root_dir/bin/xbctl"
SYSTEMD_SERVICE_PATH="$root_dir/systemd/xboard-node.service"
OPENRC_SERVICE_PATH="$root_dir/openrc/xboard-node"
OPENRC_LOG_PATH="/var/log/xboard-node.log"
INIT_BACKEND=""
mkdir -p "$root_dir/bin"

reset_state() {
	ACTION="install"
	HEALTH_PORT=65530
	RELEASE_VERSION="latest"
	VERSION_SET=0
	BINARY_SOURCE=""
	BINARY_EXPLICIT=0
	CLI_BINARY_SOURCE=""
	CLI_EXPLICIT=0
	BINARIES_ONLY=0
	ARCH="amd64"
	OS="debian"
	TMP_DIR=""
}

STAGE_LOG=""
SVC_CMDS=""
MOCK_BACKEND="systemd"
log_info() { :; }
log_warn() { :; }
log_step() { :; }
log_error() { printf '%s\n' "$1" >&2; }
usage() { :; }
check_root() { :; }
detect_arch() { ARCH="amd64"; }
detect_init_backend() { INIT_BACKEND="$MOCK_BACKEND"; }
systemctl() { SVC_CMDS="${SVC_CMDS}systemctl:$*;"; }
rc-update() { SVC_CMDS="${SVC_CMDS}rc-update:$*;"; }
stage_artifact() {
	STAGE_LOG="${STAGE_LOG}$1,"
	printf '#!/usr/bin/env bash\nexit 0\n' > "$TMP_DIR/$1"
	chmod +x "$TMP_DIR/$1"
}
` + needBinFn + "\n" + initCfgFn + "\n" + initSvcFn + "\n" + performInstallFn + "\n" + parseArgsFn + "\n" + mainFn + `

# 1) Fresh install with no args (systemd): installs binaries, initializes config & systemd unit (enables, does not start).
reset_state
main
[ "$STAGE_LOG" = "xboard-node,xbctl," ] || { echo "fresh stage=$STAGE_LOG"; exit 1; }
[ -x "$BINARY_PATH" ] && [ -x "$CLI_PATH" ] || { echo "binaries missing"; exit 2; }
[ -f "$CONFIG_FILE" ] && [ -f "$CREDENTIALS_FILE" ] && [ -f "$INSTALL_META" ] || { echo "config missing"; exit 3; }
[ -f "$SYSTEMD_SERVICE_PATH" ] || { echo "systemd unit missing"; exit 4; }
grep -q "ExecStart=${BINARY_PATH} -c ${CONFIG_FILE}" "$SYSTEMD_SERVICE_PATH" || { echo "bad ExecStart"; exit 5; }
[ "$SVC_CMDS" = "systemctl:daemon-reload;systemctl:enable xboard-node.service;" ] || { echo "unexpected svc cmds: $SVC_CMDS"; exit 6; }

# 2) Second run with no args: skips binaries, config, and existing service file.
STAGE_LOG=""
SVC_CMDS=""
printf 'custom-keep\n' > "$CONFIG_FILE"
printf 'unit-keep\n' > "$SYSTEMD_SERVICE_PATH"
reset_state
main
[ -z "$STAGE_LOG" ] || { echo "expected no stage when binaries exist, got $STAGE_LOG"; exit 7; }
[ -z "$SVC_CMDS" ] || { echo "expected no svc cmds when unit exists, got $SVC_CMDS"; exit 8; }
grep -qx 'custom-keep' "$CONFIG_FILE" || { echo "existing config overwritten"; exit 9; }
grep -qx 'unit-keep' "$SYSTEMD_SERVICE_PATH" || { echo "existing unit overwritten"; exit 10; }

# 3) Missing config + OpenRC service file: skips binary install, initializes missing config & OpenRC script.
rm -f "$CONFIG_FILE" "$CREDENTIALS_FILE" "$INSTALL_META"
MOCK_BACKEND="openrc"
STAGE_LOG=""
SVC_CMDS=""
reset_state
main --health-port 0
[ -z "$STAGE_LOG" ] || { echo "expected no binary stage when binaries exist, got $STAGE_LOG"; exit 11; }
grep -q "log_level: warn" "$CONFIG_FILE" || { echo "kernel log_level not written"; exit 12; }
grep -q "health_port: 0" "$CONFIG_FILE" || { echo "health_port 0 not written"; exit 13; }
[ -x "$OPENRC_SERVICE_PATH" ] || { echo "openrc script missing or not executable"; exit 14; }
grep -q "supervisor=supervise-daemon" "$OPENRC_SERVICE_PATH" || { echo "missing supervise-daemon"; exit 15; }
[ "$SVC_CMDS" = "rc-update:add xboard-node default;" ] || { echo "unexpected openrc cmds: $SVC_CMDS"; exit 16; }

# 4) Explicit --version forces binary download and --binaries-only skips config/service init.
STAGE_LOG=""
SVC_CMDS=""
reset_state
main --version v3.0.0 --binaries-only
[ "$STAGE_LOG" = "xboard-node,xbctl," ] || { echo "expected forced download, got $STAGE_LOG"; exit 17; }
[ -z "$SVC_CMDS" ] || { echo "binaries-only should not run svc cmds"; exit 18; }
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
		"--panel", "https://a.example.com",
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
			"--panel", "https://b.example.com",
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

func TestPanelFlagAcceptedAndPanelURLRejected(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yml")
	credPath := filepath.Join(dir, "cred.env")
	metaPath := filepath.Join(dir, "meta.json")

	if err := runConfigInit([]string{
		"--output", cfgPath,
		"--credentials-out", credPath,
		"--meta", metaPath,
		"--mode", "node",
		"--panel", "https://panel.example.com",
		"--token", "tok",
		"--node-id", "1",
	}); err != nil {
		t.Fatalf("runConfigInit with --panel failed: %v", err)
	}
	if err := runConfigInit([]string{
		"--output", cfgPath,
		"--credentials-out", credPath,
		"--meta", metaPath,
		"--mode", "node",
		"--panel-url", "https://panel.example.com",
		"--token", "tok",
		"--node-id", "1",
	}); err == nil {
		t.Fatal("expected runConfigInit to reject --panel-url")
	}

	if gotPanel, gotID, err := parseRemoveTargetArgs([]string{"--panel", "https://panel.example.com", "--node-id", "1"}, "--node-id", "-n", "usage: xbctl bind remove-node --panel URL --node-id ID"); err != nil || gotPanel != "https://panel.example.com" || gotID != 1 {
		t.Fatalf("parseRemoveTargetArgs(node, --panel) = (%q, %d, %v)", gotPanel, gotID, err)
	}
	if _, _, err := parseRemoveTargetArgs([]string{"--panel-url", "https://panel.example.com", "--node-id", "1"}, "--node-id", "-n", "usage: xbctl bind remove-node --panel URL --node-id ID"); err == nil {
		t.Fatal("expected parseRemoveTargetArgs(node) to reject --panel-url")
	}

	if gotPanel, gotID, err := parseRemoveTargetArgs([]string{"--panel", "https://panel.example.com", "--machine-id", "2"}, "--machine-id", "", "usage: xbctl bind remove-machine --panel URL --machine-id ID"); err != nil || gotPanel != "https://panel.example.com" || gotID != 2 {
		t.Fatalf("parseRemoveTargetArgs(machine, --panel) = (%q, %d, %v)", gotPanel, gotID, err)
	}
	if _, _, err := parseRemoveTargetArgs([]string{"--panel-url", "https://panel.example.com", "--machine-id", "2"}, "--machine-id", "", "usage: xbctl bind remove-machine --panel URL --machine-id ID"); err == nil {
		t.Fatal("expected parseRemoveTargetArgs(machine) to reject --panel-url")
	}
}

func TestConfigInitInheritsInitializedDefaults(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yml")
	credPath := filepath.Join(dir, "credentials.env")
	metaPath := filepath.Join(dir, "install-meta.json")

	if err := os.WriteFile(cfgPath, []byte("log:\n  level: info\n  output: stdout\nkernel:\n  log_level: warn\nhealth_port: 65530\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := runConfigInit([]string{
		"--mode", "node",
		"--panel", "https://panel.example.com",
		"--token", "tok1",
		"--node-id", "7",
		"--config", cfgPath,
		"--output", cfgPath,
		"--credentials-in", credPath,
		"--credentials-out", credPath,
		"--meta", metaPath,
		"--install-root", dir,
	}); err != nil {
		t.Fatalf("runConfigInit: %v", err)
	}
	root, err := loadWritableRootConfig(cfgPath)
	if err != nil {
		t.Fatalf("loadWritableRootConfig: %v", err)
	}
	if len(root.Instances) != 1 || root.Instances[0].HealthPort != 65530 || root.Instances[0].Kernel.LogLevel != "warn" {
		t.Fatalf("unexpected bound instance: %+v", root.Instances)
	}
}
