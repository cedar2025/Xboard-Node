package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/cedar2025/xboard-node/internal/config"
	"gopkg.in/yaml.v3"
)

const (
	defaultConfigPath      = "/etc/xboard-node/config.yml"
	defaultMetaPath        = "/etc/xboard-node/install-meta.json"
	defaultCredentialsPath = "/etc/xboard-node/credentials.env"
	defaultBinaryPath      = "/usr/local/bin/xboard-node"
	defaultCLIPath         = "/usr/local/bin/xbctl"
	serviceName            = "xboard-node.service"
	serviceFilePath        = "/etc/systemd/system/xboard-node.service"
	defaultInstallRoot     = "/etc/xboard-node"
	downloadBase           = "https://github.com/coder6380/Xboard-Node/releases"
)

var (
	version   = "dev"
	buildTime = "unknown"
)

type instanceRow struct {
	ID      string `json:"id"`
	Mode    string `json:"mode"`
	Panel   string `json:"panel"`
	Target  string `json:"target"`
	Service string `json:"service"`
	Health  string `json:"health"`
}

type fileRootConfig struct {
	Log        *fileLogConfig     `yaml:"log,omitempty"`
	Kernel     *fileKernelConfig  `yaml:"kernel,omitempty"`
	Node       *fileNodeConfig    `yaml:"node,omitempty"`
	WS         *config.WSConfig   `yaml:"ws,omitempty"`
	Runtime    *fileRuntimeConfig `yaml:"runtime,omitempty"`
	Cert       *config.CertConfig `yaml:"cert,omitempty"`
	HealthPort int                `yaml:"health_port,omitempty"`
	Instances  []fileInstance     `yaml:"instances,omitempty"`
}

type fileInstance struct {
	ID         string                   `yaml:"id,omitempty"`
	Panel      filePanelConfig          `yaml:"panel"`
	Node       *fileNodeConfig          `yaml:"node,omitempty"`
	Kernel     fileKernelConfig         `yaml:"kernel"`
	Log        fileLogConfig            `yaml:"log"`
	Runtime    *fileRuntimeConfig       `yaml:"runtime,omitempty"`
	HealthPort int                      `yaml:"health_port,omitempty"`
	Machine    *fileMachineConfig       `yaml:"machine,omitempty"`
	Standalone *config.StandaloneConfig `yaml:"standalone,omitempty"`
	Cert       *config.CertConfig       `yaml:"cert,omitempty"`
	WS         *config.WSConfig         `yaml:"ws,omitempty"`
	Nodes      []config.NodeEntry       `yaml:"nodes,omitempty"`
}

type filePanelConfig struct {
	URL      string `yaml:"url"`
	Token    string `yaml:"token,omitempty"`
	TokenEnv string `yaml:"token_env,omitempty"`
	NodeID   int    `yaml:"node_id,omitempty"`
	NodeType string `yaml:"node_type,omitempty"`
}

type fileMachineConfig struct {
	MachineID int    `yaml:"machine_id"`
	Token     string `yaml:"token,omitempty"`
	TokenEnv  string `yaml:"token_env,omitempty"`
}

type fileNodeConfig struct {
	PushInterval         int `yaml:"push_interval,omitempty"`
	PullInterval         int `yaml:"pull_interval,omitempty"`
	TrackInterval        int `yaml:"track_interval,omitempty"`
	DeviceReportInterval int `yaml:"device_report_interval,omitempty"`
}

type fileKernelConfig struct {
	Type         string           `yaml:"type"`
	ConfigDir    string           `yaml:"config_dir"`
	LogLevel     string           `yaml:"log_level,omitempty"`
	GeoDataDir   string           `yaml:"geo_data_dir,omitempty"`
	CustomConfig string           `yaml:"custom_config,omitempty"`
	CustomRoute  []map[string]any `yaml:"custom_route,omitempty"`
	CustomOut    []map[string]any `yaml:"custom_outbound,omitempty"`
}

type fileLogConfig struct {
	Level  string `yaml:"level,omitempty"`
	Output string `yaml:"output,omitempty"`
}

type fileRuntimeConfig struct {
	GoMemLimit  string `yaml:"gomemlimit,omitempty"`
	GoGCPercent int    `yaml:"gogc,omitempty"`
}

type instanceSummary struct {
	ID         string `json:"id"`
	PanelURL   string `json:"panel_url"`
	Mode       string `json:"mode"`
	NodeID     *int   `json:"node_id"`
	MachineID  *int   `json:"machine_id"`
	HealthPort int    `json:"health_port"`
}

type installMeta struct {
	ConfigMode       string            `json:"config_mode"`
	Version          string            `json:"version"`
	LatestInstanceID string            `json:"latest_instance_id"`
	InstanceCount    int               `json:"instance_count"`
	Instances        []instanceSummary `json:"instances"`
	UpdatedAt        string            `json:"updated_at"`
}

func loadInstallMeta(path string) (*installMeta, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	meta := &installMeta{}
	if err := json.Unmarshal(data, meta); err != nil {
		return nil, fmt.Errorf("parse install meta: %w", err)
	}
	return meta, nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		printUsage()
		return nil
	}
	switch args[0] {
	case "start-managed":
		return startManagedProcess()
	case "status":
		return runStatus()
	case "list":
		return runList(args[1:])
	case "instance":
		return runInstance(args[1:])
	case "service":
		return runService(args[1:])
	case "logs", "log":
		return runService(append([]string{"logs"}, args[1:]...))
	case "health":
		return runHealth()
	case "bind":
		return runBind(args[1:])
	case "bind-node":
		if err := ensureRoot("bind-node"); err != nil {
			return err
		}
		return runBind(append([]string{"add-node"}, args[1:]...))
	case "bind-machine":
		if err := ensureRoot("bind-machine"); err != nil {
			return err
		}
		return runBind(append([]string{"add-machine"}, args[1:]...))
	case "unbind-node":
		if err := ensureRoot("unbind-node"); err != nil {
			return err
		}
		return runBind(append([]string{"remove-node"}, args[1:]...))
	case "unbind-machine":
		if err := ensureRoot("unbind-machine"); err != nil {
			return err
		}
		return runBind(append([]string{"remove-machine"}, args[1:]...))
	case "start", "stop", "restart", "enable", "disable":
		return runService(args)
	case "upgrade":
		return runUpgrade(args[1:])
	case "uninstall":
		return runUninstall(args[1:])
	case "version", "-v", "--version":
		fmt.Printf("xbctl %s (built %s)\n", version, buildTime)
		return nil
	case "config":
		return runConfig(args[1:])
	case "help", "-h", "--help":
		printUsage()
		return nil
	default:
		return fmt.Errorf("unknown command: %s", args[0])
	}
}

func printUsage() {
	fmt.Println(`xbctl commands:
  xbctl help
  xbctl status
  xbctl list [--output text|json]
  xbctl instance list [--output text|json]
  xbctl instance get <id> [--output text|json]
  xbctl config init --mode node|machine --panel URL --token TOKEN [flags]
  xbctl config health-port [--config PATH]
  xbctl service status|start|stop|restart|enable|disable|logs
  xbctl health
  xbctl bind add-node --panel URL --token TOKEN --node-id ID [--node-type TYPE] [--kernel singbox|xray]
  xbctl bind add-machine --panel URL --token TOKEN --machine-id ID [--kernel singbox|xray]
  xbctl bind remove <instance-id>
  xbctl bind remove-node --panel URL --node-id ID
  xbctl bind remove-machine --panel URL --machine-id ID
  xbctl upgrade [--version VERSION]
  xbctl uninstall [--purge] [--yes]
  xbctl version

shortcuts:
  xbctl start|stop|restart        = xbctl service start|stop|restart
  xbctl log|logs                  = xbctl service logs
  xbctl bind-node ...             = xbctl bind add-node ...
  xbctl bind-machine ...          = xbctl bind add-machine ...
  xbctl unbind-node ...           = xbctl bind remove-node ...
  xbctl unbind-machine ...        = xbctl bind remove-machine ...`)
}

func runStatus() error {
	return runStatusWith(defaultMetaPath, systemctlState, instanceAwareHealth, collectInstanceRows)
}

// runStatusWith 注入文件路径和探测函数，避免测试访问实际系统。
func runStatusWith(metaPath string, service, healthProbe func() string, collect func() ([]instanceRow, error)) error {
	fmt.Println("xboard-node status")
	fmt.Println()

	// Version from install-meta.json
	ver := "unknown"
	if meta, err := loadInstallMeta(metaPath); err == nil {
		ver = meta.Version
	}
	fmt.Printf("  version:  %s\n", ver)

	// Service status
	svc := service()
	fmt.Printf("  service:  %s\n", svc)

	// Health
	health := healthProbe()
	fmt.Printf("  health:   %s\n", health)
	fmt.Println()

	// Instance list
	rows, err := collect()
	if err != nil {
		fmt.Printf("  (no instances found: %v)\n", err)
		return nil
	}
	return printRows(rows, "text")
}

func runList(args []string) error {
	return runListWith(args, collectInstanceRows)
}

// runListWith 注入实例收集函数，避免测试访问系统服务。
func runListWith(args []string, collect func() ([]instanceRow, error)) error {
	output := parseOutput(args)
	rows, err := collect()
	if err != nil {
		return err
	}
	return printRows(rows, output)
}

func runInstance(args []string) error {
	return runInstanceWith(args, collectInstanceRows)
}

// runInstanceWith 注入实例收集函数，隔离服务和健康探测。
func runInstanceWith(args []string, collect func() ([]instanceRow, error)) error {
	if len(args) == 0 {
		return runListWith(nil, collect)
	}
	if args[0] == "list" {
		return runListWith(args[1:], collect)
	}
	if args[0] != "get" {
		return fmt.Errorf("unknown instance command: %s", args[0])
	}
	if len(args) < 2 {
		return errors.New("usage: xbctl instance get <id> [--output text|json]")
	}
	id := args[1]
	output := parseOutput(args[2:])
	rows, err := collect()
	if err != nil {
		return err
	}
	for _, row := range rows {
		if row.ID == id {
			return printRows([]instanceRow{row}, output)
		}
	}
	return fmt.Errorf("instance not found: %s", id)
}

func runService(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: xbctl service <status|start|stop|restart|enable|disable|logs>")
	}
	sub := args[0]
	switch sub {
	case "status", "start", "stop", "restart", "enable", "disable", "logs":
		return manageService(sub, args[1:]...)
	default:
		return fmt.Errorf("unknown service command: %s", sub)
	}
}

func runHealth() error {
	return runHealthWith(instanceAwareHealth)
}

// runHealthWith 注入健康状态探测，避免测试访问实际端点。
func runHealthWith(probe func() string) error {
	h := probe()
	fmt.Println(h)
	if h == "down" {
		return errors.New("health check failed")
	}
	return nil
}

func runBind(args []string) error {
	return runBindWith(args, ensureRoot, runBindAdd, removeBinding)
}

// runBindWith 注入权限检查及绑定操作，隔离真实系统配置与服务。
func runBindWith(args []string, root func(string) error, add func(string, []string) error, remove func(string, int, int, string) error) error {
	if len(args) == 0 {
		return errors.New("usage: xbctl bind <add-node|add-machine|remove-node|remove-machine> ...")
	}
	if err := root("bind"); err != nil {
		return err
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "add-node":
		return add("node", rest)
	case "add-machine":
		return add("machine", rest)
	case "remove-node":
		panel, nodeID, err := parseRemoveNodeArgs(rest)
		if err != nil {
			return err
		}
		return remove(panel, nodeID, 0, "")
	case "remove-machine":
		panel, machineID, err := parseRemoveMachineArgs(rest)
		if err != nil {
			return err
		}
		return remove(panel, 0, machineID, "")
	case "remove":
		if len(rest) == 0 {
			return errors.New("usage: xbctl bind remove <instance-id>")
		}
		return remove("", 0, 0, rest[0])
	default:
		return fmt.Errorf("unknown bind command: %s", sub)
	}
}

func runBindAdd(mode string, args []string) error {
	return runBindAddWith(mode, args, runConfigInit, manageService)
}

// runBindAddWith 注入配置和服务操作，以便在不触碰系统服务时验证调用顺序。
func runBindAddWith(mode string, args []string, initConfig func([]string) error, service func(string, ...string) error) error {
	// Build configInit args from bind args
	initArgs := []string{
		"--mode", mode,
		"--config", defaultConfigPath,
		"--output", defaultConfigPath,
		"--credentials-in", defaultCredentialsPath,
		"--credentials-out", defaultCredentialsPath,
		"--meta", defaultMetaPath,
		"--install-root", defaultInstallRoot,
	}
	// Pass through remaining args (--panel-url, --token, --node-id, --machine-id, --kernel, etc.)
	initArgs = append(initArgs, args...)

	if err := initConfig(initArgs); err != nil {
		return fmt.Errorf("bind failed: %w", err)
	}
	// Restart service to pick up new config
	fmt.Println("Restarting service...")
	if err := service("restart"); err != nil {
		return fmt.Errorf("service restart failed: %w", err)
	}
	fmt.Println("Binding added successfully")
	return nil
}

func runUpgrade(args []string) error {
	return runUpgradeWith(args, ensureRoot, runtime.GOARCH)
}

// parseUpgradeVersion 保持既有参数解析行为，提取请求的版本。
func parseUpgradeVersion(args []string) string {
	version := "latest"
	for i := 0; i < len(args); i++ {
		if (args[i] == "--version" || args[i] == "-v") && i+1 < len(args) {
			version = strings.TrimSpace(args[i+1])
			i++
		} else if strings.HasPrefix(args[i], "--version=") {
			version = strings.TrimSpace(strings.TrimPrefix(args[i], "--version="))
		} else if strings.HasPrefix(args[i], "-v=") {
			version = strings.TrimSpace(strings.TrimPrefix(args[i], "-v="))
		}
	}

	return version
}

// runUpgradeWith 注入权限检查和架构，使前置拒绝无需访问系统资源。
func runUpgradeWith(args []string, root func(string) error, arch string) error {
	return runUpgradeWithDeps(args, upgradeDeps{
		root: root, arch: arch, binaryPath: defaultBinaryPath, cliPath: defaultCLIPath,
		symlinkPath: "/usr/bin/xbctl", download: downloadFile, rename: os.Rename, service: func(action string) error { return manageService(action) },
		command: func(path string, args ...string) ([]byte, error) { return exec.Command(path, args...).CombinedOutput() },
		updateMeta: func(version string) {
			if root, err := loadWritableRootConfig(defaultConfigPath); err == nil {
				instances, _ := root.NormalizeInstances()
				writeInstallMetaVersioned(defaultMetaPath, root, version, latestInstanceID(instances))
			}
		},
	})
}

// upgradeDeps 将升级的外部副作用限制在显式依赖内。
type upgradeDeps struct {
	root                             func(string) error
	arch                             string
	binaryPath, cliPath, symlinkPath string
	download                         func(string, string) error
	rename                           func(string, string) error
	service                          func(string) error
	command                          func(string, ...string) ([]byte, error)
	updateMeta                       func(string)
}

// runUpgradeWithDeps 使用指定依赖执行升级及失败回滚。
func runUpgradeWithDeps(args []string, deps upgradeDeps) error {
	if err := deps.root("upgrade"); err != nil {
		return err
	}
	version := parseUpgradeVersion(args)
	if deps.arch != "amd64" && deps.arch != "arm64" {
		return fmt.Errorf("unsupported architecture: %s", deps.arch)
	}

	fmt.Println("Starting upgrade...")

	binaryDir := filepath.Dir(deps.binaryPath)
	cliDir := filepath.Dir(deps.cliPath)
	newBinary := filepath.Join(binaryDir, ".xboard-node.new")
	newCLI := filepath.Join(cliDir, ".xbctl.new")

	binaryURL := resolveDownloadURL(fmt.Sprintf("xboard-node-linux-%s", deps.arch), version)
	cliURL := resolveDownloadURL(fmt.Sprintf("xbctl-linux-%s", deps.arch), version)

	fmt.Printf("Downloading %s...\n", binaryURL)
	if err := deps.download(binaryURL, newBinary); err != nil {
		return fmt.Errorf("download binary: %w", err)
	}

	fmt.Printf("Downloading %s...\n", cliURL)
	if err := deps.download(cliURL, newCLI); err != nil {
		os.Remove(newBinary)
		return fmt.Errorf("download xbctl: %w", err)
	}

	if err := os.Chmod(newBinary, 0o755); err != nil {
		return cleanupFiles(newBinary, newCLI, fmt.Errorf("chmod binary: %w", err))
	}
	if err := os.Chmod(newCLI, 0o755); err != nil {
		return cleanupFiles(newBinary, newCLI, fmt.Errorf("chmod xbctl: %w", err))
	}

	// Validate downloaded binaries
	if out, err := deps.command(newBinary, "-v"); err != nil {
		return cleanupFiles(newBinary, newCLI, fmt.Errorf("binary version check failed: %s", string(out)))
	}
	if out, err := deps.command(newCLI, "version"); err != nil {
		return cleanupFiles(newBinary, newCLI, fmt.Errorf("xbctl version check failed: %s", string(out)))
	}

	// Backup existing binaries
	backupBinary := deps.binaryPath + ".bak"
	backupCLI := deps.cliPath + ".bak"
	// Backup existing binaries
	if fileExists(deps.binaryPath) {
		if err := copyFile(deps.binaryPath, backupBinary); err != nil {
			return cleanupFiles(newBinary, newCLI, fmt.Errorf("backup binary: %w", err))
		}
	}
	if fileExists(deps.cliPath) {
		if err := copyFile(deps.cliPath, backupCLI); err != nil {
			return cleanupFiles(newBinary, newCLI, fmt.Errorf("backup xbctl: %w", err))
		}
	}

	// Atomic rename
	if err := deps.rename(newBinary, deps.binaryPath); err != nil {
		return cleanupFiles(newBinary, newCLI, fmt.Errorf("replace binary: %w", err))
	}
	if err := deps.rename(newCLI, deps.cliPath); err != nil {
		if fileExists(backupBinary) {
			deps.rename(backupBinary, deps.binaryPath)
		}
		os.Remove(newCLI)
		return fmt.Errorf("replace xbctl: %w", err)
	}

	// Recreate /usr/bin/xbctl symlink
	os.Remove(deps.symlinkPath)
	os.Symlink(deps.cliPath, deps.symlinkPath)

	// Restart service
	fmt.Println("Restarting service...")
	deps.service("reload")
	if err := deps.service("restart"); err != nil {
		fmt.Println("Restart failed, rolling back...")
		rollbackOK := true
		if fileExists(backupBinary) {
			if e := deps.rename(backupBinary, deps.binaryPath); e != nil {
				fmt.Printf("Warning: rollback binary failed: %v\n", e)
				rollbackOK = false
			}
		}
		if fileExists(backupCLI) {
			if e := deps.rename(backupCLI, deps.cliPath); e != nil {
				fmt.Printf("Warning: rollback xbctl failed: %v\n", e)
				rollbackOK = false
			}
		}
		deps.service("reload")
		if e := deps.service("restart"); e != nil {
			return fmt.Errorf("upgrade and rollback restart both failed: %w", e)
		}
		if rollbackOK {
			return errors.New("upgrade failed: service restart failed, rolled back successfully")
		}
		return errors.New("upgrade failed: partial rollback, check binary state manually")
	}

	// Clean up backups
	os.Remove(backupBinary)
	os.Remove(backupCLI)

	// Update install-meta.json
	newVer := "unknown"
	if out, err := deps.command(deps.binaryPath, "-v"); err == nil {
		fields := strings.Fields(string(out))
		if len(fields) >= 2 {
			newVer = fields[1]
		} else {
			newVer = strings.TrimSpace(string(out))
		}
	}
	deps.updateMeta(newVer)

	fmt.Printf("Upgrade complete (version: %s)\n", newVer)
	return nil
}

func runUninstall(args []string) error {
	return runUninstallWith(args, ensureRoot, func() string {
		var answer string
		fmt.Scanln(&answer)
		return answer
	})
}

// runUninstallWith 注入权限检查和确认输入，使取消操作不触及系统资源。
func runUninstallWith(args []string, root func(string) error, confirm func() string) error {
	if err := root("uninstall"); err != nil {
		return err
	}

	purge := false
	yes := false
	for _, a := range args {
		switch a {
		case "--purge":
			purge = true
		case "--yes", "-y":
			yes = true
		}
	}

	if !yes {
		fmt.Print("Proceed with uninstall? [y/N]: ")
		answer := confirm()
		if answer != "y" && answer != "Y" {
			fmt.Println("Uninstall cancelled")
			return nil
		}
	}

	return uninstallFiles(purge, uninstallDeps{
		servicePath: serviceFilePath, openRCPath: openRCPath,
		binaryPaths: []string{defaultBinaryPath, defaultCLIPath, "/usr/bin/xbctl"},
		installRoot: defaultInstallRoot, metaPath: defaultMetaPath,
		backend: serviceBackend, exists: fileExists, manage: func(action string) error { return manageService(action) },
		remove: os.Remove, removeAll: os.RemoveAll,
	})
}

// uninstallDeps 将卸载的系统操作和路径隔离，生产环境使用原有实现。
type uninstallDeps struct {
	servicePath, openRCPath, installRoot, metaPath string
	binaryPaths                                    []string
	backend                                        func() (string, error)
	exists                                         func(string) bool
	manage                                         func(string) error
	remove                                         func(string) error
	removeAll                                      func(string) error
}

// uninstallFiles 执行已确认的卸载，并保留非致命错误的警告行为。
func uninstallFiles(purge bool, deps uninstallDeps) error {
	var warnings []string
	path := deps.servicePath
	if backend, err := deps.backend(); err == nil && backend == "openrc" {
		path = deps.openRCPath
	}
	if deps.exists(path) {
		if err := deps.manage("stop"); err != nil {
			warnings = append(warnings, fmt.Sprintf("stop service: %v", err))
		}
		if err := deps.manage("disable"); err != nil {
			warnings = append(warnings, fmt.Sprintf("disable service: %v", err))
		}
		if err := deps.remove(path); err != nil {
			warnings = append(warnings, fmt.Sprintf("remove service file: %v", err))
		}
		deps.manage("reload")
	}

	for _, p := range deps.binaryPaths {
		if err := deps.remove(p); err != nil && !os.IsNotExist(err) {
			warnings = append(warnings, fmt.Sprintf("remove %s: %v", p, err))
		}
	}

	if purge {
		if err := deps.removeAll(deps.installRoot); err != nil {
			warnings = append(warnings, fmt.Sprintf("remove %s: %v", deps.installRoot, err))
		} else {
			fmt.Printf("Removed %s\n", deps.installRoot)
		}
	} else {
		deps.remove(deps.metaPath)
		fmt.Printf("Config preserved under %s\n", deps.installRoot)
	}

	if len(warnings) > 0 {
		fmt.Println("Uninstall completed with warnings:")
		for _, w := range warnings {
			fmt.Printf("  - %s\n", w)
		}
		return nil
	}

	fmt.Println("Uninstall complete")
	return nil
}

func ensureRoot(cmd string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("%s requires root privileges; run with sudo", cmd)
	}
	return nil
}

func resolveDownloadURL(artifact, version string) string {
	if version == "latest" {
		return downloadBase + "/latest/download/" + artifact
	}
	return downloadBase + "/download/" + version + "/" + artifact
}

func downloadFile(url, dest string) error {
	client := &http.Client{Timeout: 120 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	f, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(f, resp.Body)
	return err
}

func cleanupFiles(a, b string, err error) error {
	os.Remove(a)
	os.Remove(b)
	return err
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o755)
}

func runCommand(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	return cmd.Run()
}

func parseOutput(args []string) string {
	for i := 0; i < len(args); i++ {
		if (args[i] == "--output" || args[i] == "-o") && i+1 < len(args) {
			return strings.TrimSpace(args[i+1])
		}
		if strings.HasPrefix(args[i], "--output=") {
			return strings.TrimSpace(strings.TrimPrefix(args[i], "--output="))
		}
		if strings.HasPrefix(args[i], "-o=") {
			return strings.TrimSpace(strings.TrimPrefix(args[i], "-o="))
		}
	}
	return "text"
}

func parseRemoveNodeArgs(args []string) (string, int, error) {
	var panel string
	var nodeID int
	for i := 0; i < len(args); i++ {
		arg := args[i]
		val := ""
		hasInline := false
		if eq := strings.IndexByte(arg, '='); eq >= 0 {
			val = arg[eq+1:]
			arg = arg[:eq]
			hasInline = true
		}
		nextVal := func(name string) (string, error) {
			if hasInline {
				return val, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("missing value for %s", name)
			}
			i++
			return args[i], nil
		}
		switch arg {
		case "--panel", "--panel-url", "-a", "--api":
			v, err := nextVal(arg)
			if err != nil {
				return "", 0, err
			}
			panel = v
		case "--node-id", "-n":
			v, err := nextVal(arg)
			if err != nil {
				return "", 0, err
			}
			var err2 error
			nodeID, err2 = parsePositiveInt(v, "node-id")
			if err2 != nil {
				return "", 0, err2
			}
		default:
			return "", 0, fmt.Errorf("unknown remove-node arg: %s", args[i])
		}
	}
	if strings.TrimSpace(panel) == "" || nodeID <= 0 {
		return "", 0, errors.New("usage: xbctl bind remove-node --panel URL --node-id ID")
	}
	return strings.TrimSpace(panel), nodeID, nil
}

func parseRemoveMachineArgs(args []string) (string, int, error) {
	var panel string
	var machineID int
	for i := 0; i < len(args); i++ {
		arg := args[i]
		val := ""
		hasInline := false
		if eq := strings.IndexByte(arg, '='); eq >= 0 {
			val = arg[eq+1:]
			arg = arg[:eq]
			hasInline = true
		}
		nextVal := func(name string) (string, error) {
			if hasInline {
				return val, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("missing value for %s", name)
			}
			i++
			return args[i], nil
		}
		switch arg {
		case "--panel", "--panel-url", "-a", "--api":
			v, err := nextVal(arg)
			if err != nil {
				return "", 0, err
			}
			panel = v
		case "--machine-id":
			v, err := nextVal(arg)
			if err != nil {
				return "", 0, err
			}
			var err2 error
			machineID, err2 = parsePositiveInt(v, "machine-id")
			if err2 != nil {
				return "", 0, err2
			}
		default:
			return "", 0, fmt.Errorf("unknown remove-machine arg: %s", args[i])
		}
	}
	if strings.TrimSpace(panel) == "" || machineID <= 0 {
		return "", 0, errors.New("usage: xbctl bind remove-machine --panel URL --machine-id ID")
	}
	return strings.TrimSpace(panel), machineID, nil
}

func parsePositiveInt(raw string, field string) (int, error) {
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || value <= 0 {
		return 0, fmt.Errorf("invalid %s: %s", field, raw)
	}
	return value, nil
}

func normalizePanelURL(raw string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return trimmed
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = strings.TrimRight(u.RawPath, "/")
	return u.String()
}

func removeBinding(panelURL string, nodeID int, machineID int, instanceID string) error {
	return removeBindingAt(defaultConfigPath, defaultCredentialsPath, defaultMetaPath, manageService, panelURL, nodeID, machineID, instanceID)
}

func removeBindingAt(configPath, credentialsPath, metaPath string, svcFn func(string, ...string) error, panelURL string, nodeID int, machineID int, instanceID string) error {
	root, err := loadWritableRootConfig(configPath)
	if err != nil {
		return err
	}
	instances := normalizeRootInstances(root)
	if len(instances) == 0 {
		return errors.New("no instances configured")
	}

	targetPanel := normalizePanelURL(panelURL)
	kept := make([]config.Config, 0, len(instances))
	removed := make([]config.Config, 0, 1)
	for _, inst := range instances {
		if instanceID != "" {
			// Match by instance ID
			id, _ := inst.AutoInstanceID()
			if id == instanceID || inst.InstanceID == instanceID {
				removed = append(removed, inst)
				continue
			}
			kept = append(kept, inst)
			continue
		}

		samePanel := normalizePanelURL(inst.Panel.URL) == targetPanel
		if !samePanel {
			kept = append(kept, inst)
			continue
		}

		if machineID > 0 {
			if inst.IsMachineMode() && inst.Machine != nil && inst.Machine.MachineID == machineID {
				removed = append(removed, inst)
				continue
			}
			kept = append(kept, inst)
			continue
		}

		if nodeID > 0 && !inst.IsMachineMode() {
			if len(inst.Nodes) > 0 {
				var remainingNodes []config.NodeEntry
				var foundNode bool
				for _, entry := range inst.Nodes {
					if entry.NodeID == nodeID {
						foundNode = true
					} else {
						remainingNodes = append(remainingNodes, entry)
					}
				}
				if foundNode {
					removedEntryCfg := inst
					removedEntryCfg.Panel.NodeID = nodeID
					removed = append(removed, removedEntryCfg)
					if len(remainingNodes) > 0 {
						inst.Nodes = remainingNodes
						kept = append(kept, inst)
					}
					continue
				}
			} else if inst.Panel.NodeID == nodeID {
				removed = append(removed, inst)
				continue
			}
		}

		kept = append(kept, inst)
	}
	if len(removed) == 0 {
		if instanceID != "" {
			return fmt.Errorf("binding not found: id=%s", instanceID)
		}
		if nodeID > 0 {
			return fmt.Errorf("binding not found: panel=%s node_id=%d", panelURL, nodeID)
		}
		return fmt.Errorf("binding not found: panel=%s machine_id=%d", panelURL, machineID)
	}
	if len(kept) == 0 {
		// Last binding removed — clear legacy top-level binding too so
		// writeRootConfig / writeInstallMeta do not resurrect it.
		root.Instances = nil
		root.Config.Panel = config.PanelConfig{}
		root.Config.Machine = nil
		root.Config.Nodes = nil
		root.Config.Standalone = nil
		if err := writeRootConfig(configPath, root); err != nil {
			return err
		}
		if err := pruneCredentialKeys(credentialsPath, removed, nil); err != nil {
			return err
		}
		if err := writeInstallMeta(metaPath, root); err != nil {
			return err
		}
		if svcFn != nil {
			svcFn("stop")
		}
		fmt.Printf("removed %d binding(s)\n", len(removed))
		fmt.Println("All bindings removed. Service stopped.")
		fmt.Println("Use 'xbctl bind add-node/add-machine' to add a new binding, or 'xbctl uninstall' to fully uninstall.")
		return nil
	}

	if len(root.Instances) == 0 {
		// Transitioning from legacy single-instance config: clear root.Config
		// so instance-specific settings are not promoted to global inherited defaults.
		root.Config = config.Config{}
	}
	root.Instances = kept
	// Preserve top-level shared settings (log, kernel, etc.) — instances inherit from these.
	if err := writeRootConfig(configPath, root); err != nil {
		return err
	}
	if err := pruneCredentialKeys(credentialsPath, removed, kept); err != nil {
		return err
	}
	if err := writeInstallMeta(metaPath, root); err != nil {
		return err
	}
	if svcFn != nil {
		if err := svcFn("restart"); err != nil {
			return err
		}
	}
	fmt.Printf("removed %d binding(s)\n", len(removed))
	return nil
}

func loadWritableRootConfig(path string) (*config.RootConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}
	rc := &config.RootConfig{}
	if err := yaml.Unmarshal(data, rc); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if len(rc.Instances) == 0 {
		legacy := &config.Config{}
		if err := yaml.Unmarshal(data, legacy); err != nil {
			return nil, fmt.Errorf("parse legacy config: %w", err)
		}
		rc.Config = *legacy
	}
	return rc, nil
}

func normalizeRootInstances(root *config.RootConfig) []config.Config {
	if len(root.Instances) > 0 {
		return append([]config.Config(nil), root.Instances...)
	}
	// Only treat legacy single-config mode if the embedded Config is valid
	if root.Config.Panel.URL != "" || root.Config.IsStandalone() {
		return []config.Config{root.Config}
	}
	return nil
}

func hasWSConfig(ws config.WSConfig) bool {
	return ws.StatusInterval != 0 || ws.HandshakeTimeout != 0 || ws.BackoffInitial != 0 || ws.BackoffMax != 0 || ws.DiscoveryInterval != 0
}

func hasCertConfig(c config.CertConfig) bool {
	return c.CertMode != "" || c.Domain != "" || c.Email != "" ||
		c.CertFile != "" || c.KeyFile != "" || c.CertDir != "" ||
		c.CertContent != "" || c.KeyContent != "" ||
		c.DNSProvider != "" || len(c.DNSEnv) > 0 ||
		c.HTTPPort != 0 || c.AutoTLS || c.ACMEStorageDir != ""
}

func hasKernelConfig(k config.KernelConfig) bool {
	return k.Type != "" || k.LogLevel != "" || k.GeoDataDir != "" ||
		k.CustomConfig != "" || len(k.CustomRoute) > 0 || len(k.CustomOutbound) > 0
}

func writeRootConfig(path string, root *config.RootConfig) error {
	instances := root.Instances
	if len(instances) == 0 && (root.Config.Panel.URL != "" || root.Config.IsStandalone()) {
		instances = []config.Config{root.Config}
	}
	out := fileRootConfig{
		HealthPort: root.Config.HealthPort,
		Instances:  make([]fileInstance, 0, len(instances)),
	}

	// Preserve top-level shared settings so instances can inherit them.
	p := &root.Config
	if p.Log.Level != "" || p.Log.Output != "" {
		out.Log = &fileLogConfig{Level: p.Log.Level, Output: p.Log.Output}
	}
	if hasKernelConfig(p.Kernel) {
		out.Kernel = &fileKernelConfig{
			Type:         p.Kernel.Type,
			LogLevel:     p.Kernel.LogLevel,
			GeoDataDir:   p.Kernel.GeoDataDir,
			CustomConfig: p.Kernel.CustomConfig,
			CustomRoute:  p.Kernel.CustomRoute,
			CustomOut:    p.Kernel.CustomOutbound,
		}
	}
	if p.Node.PushInterval != 0 || p.Node.PullInterval != 0 || p.Node.TrackInterval != 0 || p.Node.DeviceReportInterval != 0 {
		out.Node = &fileNodeConfig{
			PushInterval:         p.Node.PushInterval,
			PullInterval:         p.Node.PullInterval,
			TrackInterval:        p.Node.TrackInterval,
			DeviceReportInterval: p.Node.DeviceReportInterval,
		}
	}
	if p.Runtime.GoMemLimit != "" || p.Runtime.GoGCPercent != 0 {
		out.Runtime = &fileRuntimeConfig{GoMemLimit: p.Runtime.GoMemLimit, GoGCPercent: p.Runtime.GoGCPercent}
	}
	if hasWSConfig(p.WS) {
		wsCopy := p.WS
		out.WS = &wsCopy
	}
	if hasCertConfig(p.Cert) {
		certCopy := p.Cert
		out.Cert = &certCopy
	}

	for _, inst := range instances {
		fi := fileInstance{
			ID: inst.InstanceID,
			Panel: filePanelConfig{
				URL:      inst.Panel.URL,
				Token:    inst.Panel.Token,
				TokenEnv: inst.Panel.TokenEnv,
				NodeID:   inst.Panel.NodeID,
				NodeType: inst.Panel.NodeType,
			},
			Kernel: fileKernelConfig{
				Type:         inst.Kernel.Type,
				ConfigDir:    inst.Kernel.ConfigDir,
				LogLevel:     inst.Kernel.LogLevel,
				GeoDataDir:   inst.Kernel.GeoDataDir,
				CustomConfig: inst.Kernel.CustomConfig,
				CustomRoute:  inst.Kernel.CustomRoute,
				CustomOut:    inst.Kernel.CustomOutbound,
			},
			Log: fileLogConfig{
				Level:  inst.Log.Level,
				Output: inst.Log.Output,
			},
			HealthPort: inst.HealthPort,
			Standalone: inst.Standalone,
		}
		if inst.Node.PushInterval != 0 || inst.Node.PullInterval != 0 || inst.Node.TrackInterval != 0 || inst.Node.DeviceReportInterval != 0 {
			fi.Node = &fileNodeConfig{
				PushInterval:         inst.Node.PushInterval,
				PullInterval:         inst.Node.PullInterval,
				TrackInterval:        inst.Node.TrackInterval,
				DeviceReportInterval: inst.Node.DeviceReportInterval,
			}
		}
		if inst.Runtime.GoMemLimit != "" || inst.Runtime.GoGCPercent != 0 {
			fi.Runtime = &fileRuntimeConfig{
				GoMemLimit:  inst.Runtime.GoMemLimit,
				GoGCPercent: inst.Runtime.GoGCPercent,
			}
		}
		if inst.IsMachineMode() && inst.Machine != nil {
			fi.Machine = &fileMachineConfig{
				MachineID: inst.Machine.MachineID,
				Token:     inst.Machine.Token,
				TokenEnv:  inst.Machine.TokenEnv,
			}
			fi.Panel.NodeID = 0
			fi.Panel.NodeType = ""
		}
		if hasCertConfig(inst.Cert) {
			certCopy := inst.Cert
			fi.Cert = &certCopy
		}
		if hasWSConfig(inst.WS) {
			wsCopy := inst.WS
			fi.WS = &wsCopy
		}
		if len(inst.Nodes) > 0 {
			fi.Nodes = inst.Nodes
		}
		out.Instances = append(out.Instances, fi)
	}
	data, err := yaml.Marshal(&out)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	return os.WriteFile(path, data, 0o600)
}

func pruneCredentialKeys(path string, removed []config.Config, remaining []config.Config) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read credentials: %w", err)
	}
	stillUsed := map[string]struct{}{}
	for _, inst := range remaining {
		if env := strings.TrimSpace(inst.Panel.TokenEnv); env != "" {
			stillUsed[env] = struct{}{}
		}
		if inst.Machine != nil {
			if env := strings.TrimSpace(inst.Machine.TokenEnv); env != "" {
				stillUsed[env] = struct{}{}
			}
		}
	}
	removeKeys := map[string]struct{}{}
	for _, inst := range removed {
		if env := strings.TrimSpace(inst.Panel.TokenEnv); env != "" {
			if _, keep := stillUsed[env]; !keep {
				removeKeys[env] = struct{}{}
			}
		}
		if inst.Machine != nil {
			if env := strings.TrimSpace(inst.Machine.TokenEnv); env != "" {
				if _, keep := stillUsed[env]; !keep {
					removeKeys[env] = struct{}{}
				}
			}
		}
	}
	lines := strings.Split(string(data), "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		key := trimmed
		if idx := strings.Index(trimmed, "="); idx >= 0 {
			key = trimmed[:idx]
		}
		if _, ok := removeKeys[key]; ok {
			continue
		}
		kept = append(kept, line)
	}
	output := strings.Join(kept, "\n")
	if output != "" {
		output += "\n"
	}
	return os.WriteFile(path, []byte(output), 0o600)
}

func writeInstallMeta(path string, root *config.RootConfig) error {
	ver := "unknown"
	if meta, err := loadInstallMeta(path); err == nil && strings.TrimSpace(meta.Version) != "" {
		ver = meta.Version
	}
	return writeInstallMetaVersioned(path, root, ver, "")
}

func instanceMode(inst config.Config) string {
	if inst.IsStandalone() {
		return "standalone"
	}
	if inst.IsMachineMode() {
		return "machine"
	}
	return "node"
}

func collectInstanceRows() ([]instanceRow, error) {
	return collectInstanceRowsWith(collectRowsFromMeta, collectRowsFromConfig)
}

// collectInstanceRowsWith 优先使用元数据，并在其不可用时回退到配置。
func collectInstanceRowsWith(meta, config func() ([]instanceRow, error)) ([]instanceRow, error) {
	rows, err := meta()
	if err == nil && len(rows) > 0 {
		return rows, nil
	}
	return config()
}

func collectRowsFromMeta() ([]instanceRow, error) {
	return collectRowsFromMetaAt(defaultMetaPath, systemctlState, healthStatus)
}

// collectRowsFromMetaAt 从指定元数据路径收集实例状态，并通过回调隔离服务探测。
func collectRowsFromMetaAt(path string, serviceProbe, healthProbe func() string) ([]instanceRow, error) {
	meta, err := loadInstallMeta(path)
	if err != nil {
		return nil, err
	}
	serviceStatus := serviceProbe()
	healthStatus := healthProbe()
	rows := make([]instanceRow, 0, len(meta.Instances))
	for _, inst := range meta.Instances {
		rows = append(rows, instanceRow{
			ID:      inst.ID,
			Mode:    inst.Mode,
			Panel:   inst.PanelURL,
			Target:  formatTarget(inst.NodeID, inst.MachineID),
			Service: serviceStatus,
			Health:  healthStatus,
		})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	return rows, nil
}

func collectRowsFromConfig() ([]instanceRow, error) {
	return collectRowsFromConfigAt(defaultConfigPath, systemctlState, healthStatus)
}

// collectRowsFromConfigAt 从指定配置路径收集实例状态，并通过回调隔离服务探测。
func collectRowsFromConfigAt(path string, serviceProbe, healthProbe func() string) ([]instanceRow, error) {
	root, err := loadWritableRootConfig(path)
	if err != nil {
		return nil, err
	}
	instances := normalizeRootInstances(root)
	serviceStatus := serviceProbe()
	healthStatus := healthProbe()
	rows := make([]instanceRow, 0, len(instances))
	for _, inst := range instances {
		id := inst.InstanceID
		if id == "" {
			if autoID, err := inst.AutoInstanceID(); err == nil {
				id = autoID
			}
		}
		mode := instanceMode(inst)
		instCopy := inst
		rows = append(rows, instanceRow{
			ID:      id,
			Mode:    mode,
			Panel:   inst.Panel.URL,
			Target:  formatTarget(intPtr(inst.Panel.NodeID), machineIDPtr(&instCopy)),
			Service: serviceStatus,
			Health:  healthStatus,
		})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	return rows, nil
}

func printRows(rows []instanceRow, output string) error {
	if output == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rows)
	}
	var buf bytes.Buffer
	tw := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tMODE\tPANEL\tTARGET\tSERVICE\tHEALTH")
	for _, row := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", row.ID, row.Mode, row.Panel, row.Target, row.Service, row.Health)
	}
	tw.Flush()
	_, err := fmt.Print(buf.String())
	return err
}

func systemctlState() string {
	return systemctlStateWith(serviceBackend, func(name string, args ...string) ([]byte, error) {
		return exec.Command(name, args...).CombinedOutput()
	})
}

// systemctlStateWith 注入后端检测和命令执行，供隔离测试使用。
func systemctlStateWith(backendFunc func() (string, error), run func(string, ...string) ([]byte, error)) string {
	backend, err := backendFunc()
	if err != nil {
		return "unknown"
	}
	if backend == "openrc" {
		if _, err := run("rc-service", openRCName, "status"); err == nil {
			return "active"
		}
		return "inactive"
	}
	out, err := run("systemctl", "is-active", serviceName)
	state := strings.TrimSpace(string(out))
	if state != "" {
		return state
	}
	if err != nil {
		return "unknown"
	}
	return state
}

func healthStatus() string {
	return instanceAwareHealth()
}

func instanceAwareHealth() string {
	return instanceAwareHealthAt(defaultConfigPath, defaultMetaPath)
}

// instanceAwareHealthAt 使用指定配置和元数据路径检查本地健康端点。
func instanceAwareHealthAt(configPath, metaPath string) string {
	// Match xboard-node & runConfigHealthPort: when instances are configured,
	// only instances[0].HealthPort is served; otherwise fall back to top-level HealthPort.
	port := 0
	if root, err := loadWritableRootConfig(configPath); err == nil {
		instances := normalizeRootInstances(root)
		if len(instances) > 0 {
			port = instances[0].HealthPort
		} else {
			port = root.HealthPort
		}
	} else if meta, err := loadInstallMeta(metaPath); err == nil && len(meta.Instances) > 0 {
		port = meta.Instances[0].HealthPort
	}
	if port <= 0 {
		return "disabled"
	}
	url := fmt.Sprintf("http://127.0.0.1:%d/healthz", port)
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return "down"
	}
	resp.Body.Close()
	if resp.StatusCode == 200 {
		return "ok"
	}
	return "down"
}

func formatTarget(nodeID *int, machineID *int) string {
	if nodeID != nil && *nodeID > 0 {
		return fmt.Sprintf("node_id=%d", *nodeID)
	}
	if machineID != nil && *machineID > 0 {
		return fmt.Sprintf("machine_id=%d", *machineID)
	}
	return ""
}

func intPtr(v int) *int {
	if v <= 0 {
		return nil
	}
	vv := v
	return &vv
}

func latestInstanceID(instances []*config.Config) string {
	if len(instances) > 0 {
		id, _ := instances[len(instances)-1].AutoInstanceID()
		return id
	}
	return ""
}

func regenerateServiceFile() error {
	return regenerateServiceFileWith(writeServiceFile)
}

// regenerateServiceFileWith 注入写入操作，避免测试改动系统服务文件。
func regenerateServiceFileWith(write func(string) error) error {
	return write(serviceFilePath)
}

// writeServiceFile 将服务定义写入指定路径，生产环境仍使用原有路径。
func writeServiceFile(path string) error {
	unit := fmt.Sprintf(`[Unit]
Description=Xboard Node Backend
Documentation=https://github.com/coder6380/Xboard-Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=%s
EnvironmentFile=-%s
ExecStart=%s -c %s
Restart=always
RestartSec=5
LimitNOFILE=1048576
NoNewPrivileges=true
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
`, defaultInstallRoot, defaultCredentialsPath, defaultBinaryPath, defaultConfigPath)
	return os.WriteFile(path, []byte(unit), 0o644)
}

func machineIDPtr(cfg *config.Config) *int {
	if cfg.Machine == nil || cfg.Machine.MachineID <= 0 {
		return nil
	}
	vv := cfg.Machine.MachineID
	return &vv
}

// ── config subcommand ─────────────────────────────────────────────────

func runConfig(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: xbctl config <init|health-port>")
	}
	switch args[0] {
	case "init":
		return runConfigInit(args[1:])
	case "health-port":
		return runConfigHealthPort(args[1:])
	default:
		return fmt.Errorf("unknown config command: %s", args[0])
	}
}

// runConfigInit generates/merges an instance into config.yml, writes
// credentials.env and install-meta.json. It replaces the Python PY_INST,
// PY_CFG, PY_ENV, and PY_META heredoc blocks in install.sh.
//
// Output (stdout, one per line):
//
//	INSTANCE_ID=<generated-id>
//	ENV_KEY=<credential-env-var-name>
func runConfigInit(args []string) error {
	var (
		configIn       string
		configOut      string
		credentialsIn  string
		credentialsOut string
		metaPath       string
		mode           string
		panelURL       string
		nodeID         int
		nodeType       string
		machineID      int
		kernelType     string
		healthPort     int
		gomemlimit     string
		gogc           int
		installRoot    string
		token          string
		releaseVersion string
	)

	for i := 0; i < len(args); i++ {
		flagName := args[i]
		var val string
		hasInline := false
		if eq := strings.IndexByte(flagName, '='); eq >= 0 {
			val = flagName[eq+1:]
			flagName = flagName[:eq]
			hasInline = true
		}
		nextVal := func() (string, error) {
			if hasInline {
				return val, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("missing value for flag %s", flagName)
			}
			i++
			return args[i], nil
		}
		switch flagName {
		case "--config":
			v, err := nextVal()
			if err != nil {
				return err
			}
			configIn = v
		case "--output":
			v, err := nextVal()
			if err != nil {
				return err
			}
			configOut = v
		case "--credentials-in":
			v, err := nextVal()
			if err != nil {
				return err
			}
			credentialsIn = v
		case "--credentials-out":
			v, err := nextVal()
			if err != nil {
				return err
			}
			credentialsOut = v
		case "--meta":
			v, err := nextVal()
			if err != nil {
				return err
			}
			metaPath = v
		case "--mode":
			v, err := nextVal()
			if err != nil {
				return err
			}
			mode = v
		case "--panel", "--panel-url", "-a", "--api":
			v, err := nextVal()
			if err != nil {
				return err
			}
			panelURL = v
		case "--node-id":
			raw, err := nextVal()
			if err != nil {
				return err
			}
			v, err := strconv.Atoi(raw)
			if err != nil {
				return fmt.Errorf("invalid --node-id: %w", err)
			}
			nodeID = v
		case "--node-type":
			v, err := nextVal()
			if err != nil {
				return err
			}
			nodeType = v
		case "--machine-id":
			raw, err := nextVal()
			if err != nil {
				return err
			}
			v, err := strconv.Atoi(raw)
			if err != nil {
				return fmt.Errorf("invalid --machine-id: %w", err)
			}
			machineID = v
		case "--kernel":
			v, err := nextVal()
			if err != nil {
				return err
			}
			kernelType = v
		case "--health-port":
			raw, err := nextVal()
			if err != nil {
				return err
			}
			v, err := strconv.Atoi(raw)
			if err != nil {
				return fmt.Errorf("invalid --health-port: %w", err)
			}
			healthPort = v
		case "--gomemlimit":
			v, err := nextVal()
			if err != nil {
				return err
			}
			gomemlimit = v
		case "--gogc":
			raw, err := nextVal()
			if err != nil {
				return err
			}
			v, err := strconv.Atoi(raw)
			if err != nil {
				return fmt.Errorf("invalid --gogc: %w", err)
			}
			gogc = v
		case "--install-root":
			v, err := nextVal()
			if err != nil {
				return err
			}
			installRoot = v
		case "--token":
			v, err := nextVal()
			if err != nil {
				return err
			}
			token = v
		case "--version":
			v, err := nextVal()
			if err != nil {
				return err
			}
			releaseVersion = v
		default:
			return fmt.Errorf("unknown flag: %s", flagName)
		}
	}

	// 在写入任何文件前校验凭据，避免绑定失败后配置已经改变。
	if strings.ContainsAny(token, "\r\n\x00") {
		return errors.New("credential value contains a newline or NUL")
	}
	token = strings.TrimSpace(token)
	panelURL = strings.TrimSpace(panelURL)
	if mode == "" {
		return errors.New("--mode is required (node or machine)")
	}
	if mode != "node" && mode != "machine" {
		return fmt.Errorf("unsupported --mode: %s (must be node or machine)", mode)
	}
	if panelURL == "" {
		return errors.New("--panel is required")
	}
	if token == "" {
		return errors.New("--token is required")
	}
	if mode == "node" && nodeID <= 0 {
		return errors.New("--node-id is required for node mode")
	}
	if mode == "machine" && machineID <= 0 {
		return errors.New("--machine-id is required for machine mode")
	}

	kt := strings.ToLower(strings.TrimSpace(kernelType))
	switch kt {
	case "xray", "xray-core":
		kernelType = "xray"
	default:
		kernelType = "singbox"
	}

	// Build the new instance.
	inst := config.Config{
		Panel: config.PanelConfig{URL: panelURL},
		Kernel: config.KernelConfig{
			Type:     kernelType,
			LogLevel: "warn",
		},
		Log:        config.LogConfig{Level: "info", Output: "stdout"},
		HealthPort: healthPort,
	}

	if mode == "machine" {
		inst.Machine = &config.MachineConfig{MachineID: machineID}
	} else {
		inst.Panel.NodeID = nodeID
		if nodeType != "" {
			inst.Panel.NodeType = nodeType
		}
	}

	// Generate deterministic instance ID.
	instanceID, err := inst.AutoInstanceID()
	if err != nil {
		return fmt.Errorf("generate instance ID: %w", err)
	}
	inst.InstanceID = instanceID

	if installRoot == "" {
		installRoot = "/etc/xboard-node"
	}
	inst.Kernel.ConfigDir = filepath.Join(installRoot, "instances", instanceID)

	// Build credential env key.
	envKey := "INSTANCE_" + sanitizeEnvKey(instanceID)
	if mode == "machine" {
		envKey += "_MACHINE_TOKEN"
		inst.Machine.TokenEnv = envKey
	} else {
		envKey += "_API_KEY"
		inst.Panel.TokenEnv = envKey
	}

	if gomemlimit != "" {
		inst.Runtime.GoMemLimit = gomemlimit
	}
	if gogc > 0 {
		inst.Runtime.GoGCPercent = gogc
	}

	// Load existing config (if any). Fail on parse/IO errors instead of
	// silently overwriting an existing config.yml and destroying prior instances.
	root := &config.RootConfig{}
	hasExisting := false
	wasLegacySingle := false
	if configIn != "" {
		loaded, loadErr := loadWritableRootConfig(configIn)
		if loadErr != nil {
			if !errors.Is(loadErr, os.ErrNotExist) {
				return fmt.Errorf("load existing config %s: %w", configIn, loadErr)
			}
		} else {
			root = loaded
			wasLegacySingle = len(root.Instances) == 0 && (root.Config.Panel.URL != "" || root.Config.IsStandalone())
			hasExisting = len(root.Instances) > 0 || wasLegacySingle
		}
	}

	// Normalise existing instance IDs so dedup works correctly.
	var instances []config.Config
	if hasExisting {
		instances = normalizeRootInstances(root)
		if wasLegacySingle {
			// Clear root.Config after moving legacy single-instance settings into
			// instances[0] so they don't leak into top-level inherited defaults.
			root.Config = config.Config{}
		}
		seen := make(map[string]bool)
		deduped := make([]config.Config, 0, len(instances))
		for _, existing := range instances {
			autoID, idErr := existing.AutoInstanceID()
			if idErr == nil && autoID != "" {
				existing.InstanceID = autoID
			}
			id := existing.InstanceID
			if id != "" && seen[id] {
				continue
			}
			if id != "" {
				seen[id] = true
			}
			deduped = append(deduped, existing)
		}
		instances = deduped
	}

	// Merge: replace if same ID exists, otherwise append.
	replaced := false
	for i, existing := range instances {
		if existing.InstanceID == instanceID {
			if i > 0 {
				inst.HealthPort = 0
			}
			instances[i] = inst
			replaced = true
			break
		}
	}
	if !replaced {
		// xboard-node serves /healthz on instances[0].HealthPort only; clear
		// health_port when appending a subsequent instance (even if instances[0] disabled it).
		if len(instances) > 0 {
			inst.HealthPort = 0
		}
		instances = append(instances, inst)
	}
	root.Instances = instances

	// Write config.
	if configOut == "" {
		configOut = configIn
	}
	if configOut == "" {
		return errors.New("--output (or --config) is required")
	}
	if err := writeRootConfig(configOut, root); err != nil {
		return err
	}

	// Write credentials.
	if token != "" && credentialsOut != "" {
		if err := mergeCredentials(credentialsIn, credentialsOut, envKey, token); err != nil {
			return err
		}
	}

	// Write install-meta.json.
	if metaPath != "" {
		if err := writeInstallMetaVersioned(metaPath, root, releaseVersion, instanceID); err != nil {
			return err
		}
	}

	// Output for bash capture.
	fmt.Printf("INSTANCE_ID=%s\n", instanceID)
	fmt.Printf("ENV_KEY=%s\n", envKey)
	return nil
}

// mergeCredentials reads existing key=value credentials, adds/replaces
// the given key, and writes the result preserving insertion order.
func mergeCredentials(srcPath, dstPath, key, value string) error {
	if strings.ContainsAny(value, "\r\n\x00") {
		return errors.New("credential value contains a newline or NUL")
	}
	entries := make(map[string]string)
	var order []string
	if srcPath != "" {
		data, err := os.ReadFile(srcPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("read credentials %s: %w", srcPath, err)
			}
		} else {
			for _, raw := range strings.Split(string(data), "\n") {
				line := strings.TrimSuffix(raw, "\r")
				if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
					continue
				}
				k, v, _ := strings.Cut(line, "=")
				if _, exists := entries[k]; !exists {
					order = append(order, k)
				}
				entries[k] = v
			}
		}
	}
	if _, exists := entries[key]; !exists {
		order = append(order, key)
	}
	entries[key] = value

	var buf strings.Builder
	for _, k := range order {
		fmt.Fprintf(&buf, "%s=%s\n", k, entries[k])
	}
	return os.WriteFile(dstPath, []byte(buf.String()), 0o600)
}

// writeInstallMetaVersioned writes install-meta.json with an explicit
// version and latest-instance-ID. When latestID is empty, the last
// instance in the config is used (backward compat with writeInstallMeta).
func writeInstallMetaVersioned(path string, root *config.RootConfig, ver, latestID string) error {
	ver = strings.TrimSpace(ver)
	if ver == "" {
		if meta, err := loadInstallMeta(path); err == nil && strings.TrimSpace(meta.Version) != "" {
			ver = strings.TrimSpace(meta.Version)
		} else {
			ver = "unknown"
		}
	}
	instances := normalizeRootInstances(root)
	items := make([]instanceSummary, 0, len(instances))
	autoLatest := ""
	for _, inst := range instances {
		id, err := inst.AutoInstanceID()
		if err != nil {
			return err
		}
		autoLatest = id
		item := instanceSummary{
			ID:         id,
			PanelURL:   inst.Panel.URL,
			Mode:       instanceMode(inst),
			NodeID:     intPtr(inst.Panel.NodeID),
			MachineID:  machineIDPtr(&inst),
			HealthPort: inst.HealthPort,
		}
		if item.Mode == "machine" {
			item.NodeID = nil
		}
		items = append(items, item)
	}
	if latestID == "" {
		latestID = autoLatest
	}
	meta := installMeta{
		ConfigMode:       "instances",
		Version:          ver,
		LatestInstanceID: latestID,
		InstanceCount:    len(items),
		Instances:        items,
		UpdatedAt:        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
	}
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal install meta: %w", err)
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}

// runConfigHealthPort 输出主程序实际使用的第一个实例或旧版配置的健康端口。
func runConfigHealthPort(args []string) error {
	cfgPath := defaultConfigPath
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "--config=") {
			cfgPath = strings.TrimPrefix(args[i], "--config=")
		} else if strings.HasPrefix(args[i], "-c=") {
			cfgPath = strings.TrimPrefix(args[i], "-c=")
		} else if (args[i] == "--config" || args[i] == "-c") && i+1 < len(args) {
			i++
			cfgPath = args[i]
		}
	}
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil // file not found → no health port
	}
	root := &config.RootConfig{}
	if err := yaml.Unmarshal(data, root); err != nil {
		return nil
	}
	// 主程序只为第一个实例启动健康检查，顶层端口不向实例继承。
	if len(root.Instances) > 0 {
		fmt.Println(root.Instances[0].HealthPort)
	} else {
		fmt.Println(root.Config.HealthPort)
	}
	return nil
}

// sanitizeEnvKey ensures the string contains only alphanumeric characters and underscores,
// converting all other runes (e.g. hyphens, commas, colons) to underscores.
func sanitizeEnvKey(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(unicode.ToUpper(r))
		} else {
			b.WriteRune('_')
		}
	}
	return b.String()
}
