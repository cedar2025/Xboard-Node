#!/usr/bin/env bash
set -Eeuo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

INSTALL_ROOT="/etc/xboard-node"
INSTALL_META="${INSTALL_ROOT}/install-meta.json"
CONFIG_FILE="${INSTALL_ROOT}/config.yml"
CREDENTIALS_FILE="${INSTALL_ROOT}/credentials.env"
BINARY_PATH="/usr/local/bin/xboard-node"
CLI_PATH="/usr/local/bin/xbctl"
SERVICE_NAME="xboard-node.service"
SERVICE_PATH="/etc/systemd/system/${SERVICE_NAME}"
INIT_BACKEND=""
SERVICE_MODE=644
DEFAULT_DOWNLOAD_BASE="https://github.com/coder6380/Xboard-Node/releases"

ACTION="install"
MODE=""
MODE_SET=0
PANEL_URL=""
TOKEN=""
NODE_ID=""
NODE_TYPE=""
MACHINE_ID=""
KERNEL_TYPE="singbox"
KERNEL_SET=0
RELEASE_VERSION="latest"
HEALTH_PORT=65530
HEALTH_SET=0
HEALTH_ENABLED=1
RUNTIME_GOMEMLIMIT=""
RUNTIME_GOGC=""
BINARY_SOURCE=""
CLI_BINARY_SOURCE=""
PURGE=0
YES=0
ARCH=""
OS=""
TMP_DIR=""

log_info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1" >&2; }
log_error() { echo -e "${RED}[ERROR]${NC} $1" >&2; }
log_step()  { echo -e "${CYAN}[STEP]${NC} ${BOLD}$1${NC}"; }

cleanup_tmp() {
    [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ] && rm -rf "$TMP_DIR" || true
}
trap cleanup_tmp EXIT

usage() {
    cat <<'HELP'

  xboard-node Installer

  ACTIONS:
    install      Install or update binding/config (default)
    upgrade      Upgrade binaries (delegates to xbctl unless --binary/--xbctl-binary is set)
    uninstall    Remove installed service and binaries (config kept unless --purge)
    status       Show current installation status
    help         Show this help

  REQUIRED FOR INSTALL (node: --panel --token --node-id; machine: --panel --token --machine-id):
    --mode               node (default) or machine (auto-detected from --machine-id)
    --panel, -a          Panel URL
    --token, -t          Panel or machine token
    --node-id, -n        Node ID
    --machine-id         Machine ID

  OPTIONAL:
    --node-type, -T      Explicit node type for node mode
    --kernel, -k         singbox (default) or xray
    --version            Release version or latest (default: latest)
    --binary             Local xboard-node binary path
    --xbctl-binary       Local xbctl binary path
    --health-port        Local health port (default: 65530, use 0 to disable)
    --gomemlimit         Runtime GOMEMLIMIT, e.g. 256MiB
    --gogc               Runtime GOGC, e.g. 50
    --purge              With uninstall, delete /etc/xboard-node too
    --yes, -y            Non-interactive confirmation
    --force-reconfigure  Kept for CLI compatibility

  EXAMPLES:
    sudo bash install.sh
    sudo bash install.sh --panel https://panel.example.com --token TOKEN --node-id 1
    sudo bash install.sh --panel https://panel.example.com --token TOKEN --machine-id 1
    sudo bash install.sh upgrade
    sudo bash install.sh uninstall --purge --yes

HELP
}

parse_args() {
    local positional=() action_set=0
    require_val() { [ "$1" -ge 2 ] || { log_error "Missing value for $2"; exit 1; }; }

    while [ $# -gt 0 ]; do
        case "$1" in
            install|upgrade|uninstall|status|help)
                if [ "$action_set" -eq 1 ]; then
                    log_error "Unexpected positional argument: $1"; usage; exit 1
                fi
                ACTION="$1"; action_set=1; shift
                ;;
            --mode=*)         MODE="${1#*=}"; MODE_SET=1; shift ;;
            --mode)           require_val $# "$1"; MODE="$2"; MODE_SET=1; shift 2 ;;
            --panel=*|--panel-url=*|-a=*|--api=*) PANEL_URL="${1#*=}"; shift ;;
            --panel|--panel-url|-a|--api) require_val $# "$1"; PANEL_URL="$2"; shift 2 ;;
            --token=*|-t=*)   TOKEN="${1#*=}"; shift ;;
            --token|-t)       require_val $# "$1"; TOKEN="$2"; shift 2 ;;
            --node-id=*|-n=*) NODE_ID="${1#*=}"; shift ;;
            --node-id|-n)     require_val $# "$1"; NODE_ID="$2"; shift 2 ;;
            --node-type=*|-T=*) NODE_TYPE="${1#*=}"; shift ;;
            --node-type|-T)   require_val $# "$1"; NODE_TYPE="$2"; shift 2 ;;
            --machine-id=*)   MACHINE_ID="${1#*=}"; shift ;;
            --machine-id)     require_val $# "$1"; MACHINE_ID="$2"; shift 2 ;;
            --kernel=*|-k=*)  KERNEL_TYPE="${1#*=}"; KERNEL_SET=1; shift ;;
            --kernel|-k)      require_val $# "$1"; KERNEL_TYPE="$2"; KERNEL_SET=1; shift 2 ;;
            --version=*)      RELEASE_VERSION="${1#*=}"; shift ;;
            --version)        require_val $# "$1"; RELEASE_VERSION="$2"; shift 2 ;;
            --binary=*)       BINARY_SOURCE="${1#*=}"; shift ;;
            --binary)         require_val $# "$1"; BINARY_SOURCE="$2"; shift 2 ;;
            --xbctl-binary=*) CLI_BINARY_SOURCE="${1#*=}"; shift ;;
            --xbctl-binary)   require_val $# "$1"; CLI_BINARY_SOURCE="$2"; shift 2 ;;
            --health-port=*)  HEALTH_PORT="${1#*=}"; HEALTH_SET=1; shift ;;
            --health-port)    require_val $# "$1"; HEALTH_PORT="$2"; HEALTH_SET=1; shift 2 ;;
            --gomemlimit=*)   RUNTIME_GOMEMLIMIT="${1#*=}"; shift ;;
            --gomemlimit)     require_val $# "$1"; RUNTIME_GOMEMLIMIT="$2"; shift 2 ;;
            --gogc=*)         RUNTIME_GOGC="${1#*=}"; shift ;;
            --gogc)           require_val $# "$1"; RUNTIME_GOGC="$2"; shift 2 ;;
            --force-reconfigure) shift ;;
            --purge)          PURGE=1; shift ;;
            --yes|-y)         YES=1; shift ;;
            --help|-h)        ACTION="help"; shift ;;
            -*)               log_error "Unknown option: $1"; usage; exit 1 ;;
            *)                positional+=("$1"); shift ;;
        esac
    done

    if [ ${#positional[@]} -gt 0 ]; then
        if [ "$action_set" -eq 0 ]; then
            log_error "Unknown action or unexpected argument: ${positional[0]}"
        else
            log_error "Unexpected positional argument: ${positional[0]}"
        fi
        usage; exit 1
    fi

    case "$KERNEL_TYPE" in
        singbox|SingBox|SINGBOX|sing-box|Sing-Box) KERNEL_TYPE="singbox" ;;
        xray|Xray|XRAY|xray-core|Xray-Core)        KERNEL_TYPE="xray" ;;
    esac

    if [ -z "$MODE" ]; then
        [ -n "$MACHINE_ID" ] && MODE="machine" || MODE="node"
    fi
    case "$MODE" in
        node|machine) ;;
        *) log_error "Unsupported mode: $MODE"; usage; exit 1 ;;
    esac
}

check_root() {
    [ "$(id -u)" -eq 0 ] || { log_error "Please run as root or with sudo"; exit 1; }
}

detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64)  ARCH="amd64" ;;
        aarch64|arm64) ARCH="arm64" ;;
        *) log_error "Unsupported architecture: $(uname -m)"; exit 1 ;;
    esac
}

detect_os() {
    OS="unknown"
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        OS="${ID:-unknown}"
    fi
}

ensure_systemd() {
    if [ -d /run/systemd/system ] && type -P systemctl >/dev/null 2>&1; then
        INIT_BACKEND=systemd
        SERVICE_MODE=644
    elif [ -f /run/openrc/softlevel ] && command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1 && command -v supervise-daemon >/dev/null 2>&1 && rc-status --runlevel >/dev/null 2>&1; then
        INIT_BACKEND=openrc
        SERVICE_NAME=xboard-node
        SERVICE_PATH=/etc/init.d/xboard-node
        SERVICE_MODE=755
    else
        log_error "A running systemd or OpenRC with supervise-daemon is required"
        exit 1
    fi
}

systemctl() {
    if [ "$INIT_BACKEND" = systemd ]; then
        command systemctl "$@"
        return
    fi
    local action="$1"
    shift
    case "$action" in
        daemon-reload|reset-failed) return 0 ;;
        enable)     rc-update add "$SERVICE_NAME" default ;;
        disable)    rc-update del "$SERVICE_NAME" default ;;
        is-enabled) rc-update show default | grep -q "^[[:space:]]*${SERVICE_NAME}[[:space:]]" ;;
        is-active)  rc-service "$SERVICE_NAME" status >/dev/null 2>&1 ;;
        status)     rc-service "$SERVICE_NAME" status ;;
        start|stop|restart) rc-service "$SERVICE_NAME" "$action" ;;
        *) log_error "Unsupported service action: $action"; return 1 ;;
    esac
}

install_dependencies() {
    if command -v curl >/dev/null 2>&1; then
        return 0
    fi
    case "$OS" in
        alpine)
            apk add --no-cache bash curl ca-certificates >/dev/null ;;
        ubuntu|debian)
            DEBIAN_FRONTEND=noninteractive apt-get update -qq
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates >/dev/null 2>&1 ;;
        centos|rhel|rocky|almalinux|fedora)
            if command -v dnf >/dev/null 2>&1; then
                dnf install -y -q curl ca-certificates >/dev/null 2>&1
            else
                yum install -y -q curl ca-certificates >/dev/null 2>&1
            fi ;;
        *)
            log_warn "OS ${OS} unsupported for auto-deps; ensure curl is installed" ;;
    esac
}

validate_positive_int() {
    if ! [[ "$2" =~ ^[0-9]+$ ]] || [ "$2" -le 0 ]; then
        log_error "${1} must be a positive integer, got: ${2}"; exit 1
    fi
}

validate_install_request() {
    [ -n "$PANEL_URL" ] || { log_error "Panel URL is required (use --panel URL or run interactively; see 'install.sh --help')"; exit 1; }
    TOKEN="${TOKEN#"${TOKEN%%[![:space:]]*}"}"
    TOKEN="${TOKEN%"${TOKEN##*[![:space:]]}"}"
    [ -n "$TOKEN" ] || { log_error "Token is required"; exit 1; }
    [[ "$HEALTH_PORT" =~ ^[0-9]+$ ]] || { log_error "health-port must be a non-negative integer"; exit 1; }
    if [ "$HEALTH_PORT" -eq 0 ]; then
        HEALTH_ENABLED=0
    fi
    case "$KERNEL_TYPE" in
        singbox|xray) ;;
        *) log_error "Kernel must be singbox or xray"; exit 1 ;;
    esac
    if [ "$MODE" = machine ]; then
        validate_positive_int "Machine ID" "$MACHINE_ID"
    else
        validate_positive_int "Node ID" "$NODE_ID"
    fi
}

select_binary_source() {
    local explicit name="${2:-xboard-node}"
    if [ $# -gt 0 ]; then
        explicit="$1"
    else
        explicit="$BINARY_SOURCE"
    fi
    if [ -n "$explicit" ]; then
        [ -f "$explicit" ] || { log_error "Binary source not found: $explicit"; exit 1; }
        echo "$explicit"; return
    fi
    if [ -f "./${name}" ]; then
        echo "./${name}"; return
    fi
    if [ -f "./${name}-linux-${ARCH}" ]; then
        echo "./${name}-linux-${ARCH}"; return
    fi
    echo ""
}

stage_artifact() {
    local name="$1" explicit="$2" ver_flag="$3"
    local staged="$TMP_DIR/$name" src url
    src=$(select_binary_source "$explicit" "$name")
    if [ -n "$src" ]; then
        log_step "Using local ${name}: ${src}"
        cp "$src" "$staged"
    else
        if [ "$RELEASE_VERSION" = "latest" ]; then
            url="${DEFAULT_DOWNLOAD_BASE}/latest/download/${name}-linux-${ARCH}"
        else
            url="${DEFAULT_DOWNLOAD_BASE}/download/${RELEASE_VERSION}/${name}-linux-${ARCH}"
        fi
        log_step "Downloading ${name}: ${url}"
        curl -fsSL "$url" -o "$staged" || { log_error "Failed to download ${name} from ${url}"; exit 1; }
    fi
    chmod +x "$staged"
    "$staged" "$ver_flag" >/dev/null 2>&1 || { log_error "Downloaded ${name} failed version check"; exit 1; }
}

load_health_port_from_config() {
    local cfg_path="$1" parsed
    [ -f "$cfg_path" ] || return 0
    if [ -n "$TMP_DIR" ] && [ -x "$TMP_DIR/xbctl" ]; then
        parsed=$("$TMP_DIR/xbctl" config health-port --config "$cfg_path" 2>/dev/null) || return 1
    elif [ -x "$CLI_PATH" ]; then
        parsed=$("$CLI_PATH" config health-port --config "$cfg_path" 2>/dev/null) || return 1
    else
        log_error "Cannot read health port without xbctl"; return 1
    fi
    [ -n "$parsed" ] || { log_error "Cannot determine the configured health port"; return 1; }
    if [ "$parsed" -ge 0 ] 2>/dev/null; then
        HEALTH_PORT="$parsed"
        [ "$HEALTH_PORT" -eq 0 ] && HEALTH_ENABLED=0 || HEALTH_ENABLED=1
    fi
}

render_config() {
    local init_args=(
        config init --mode "$MODE" --panel "$PANEL_URL"
        --kernel "${KERNEL_TYPE:-singbox}" --health-port "${HEALTH_PORT:-0}"
        --token "$TOKEN" --version "$RELEASE_VERSION"
        --output "$TMP_DIR/config.yml" --credentials-out "$TMP_DIR/credentials.env"
        --meta "$TMP_DIR/install-meta.json" --install-root "$INSTALL_ROOT"
    )
    if [ -f "$CONFIG_FILE" ]; then
        init_args+=(--config "$CONFIG_FILE")
    fi
    if [ -f "$CREDENTIALS_FILE" ]; then
        init_args+=(--credentials-in "$CREDENTIALS_FILE")
    fi
    if [ "$MODE" = machine ]; then
        init_args+=(--machine-id "$MACHINE_ID")
    else
        init_args+=(--node-id "$NODE_ID")
        if [ -n "$NODE_TYPE" ]; then
            init_args+=(--node-type "$NODE_TYPE")
        fi
    fi
    if [ -n "$RUNTIME_GOMEMLIMIT" ]; then
        init_args+=(--gomemlimit "$RUNTIME_GOMEMLIMIT")
    fi
    if [ -n "$RUNTIME_GOGC" ] && [ "$RUNTIME_GOGC" -gt 0 ] 2>/dev/null; then
        init_args+=(--gogc "$RUNTIME_GOGC")
    fi

    "$TMP_DIR/xbctl" "${init_args[@]}" >/dev/null || { log_error "xbctl config init failed"; exit 1; }
    chmod 600 "$TMP_DIR/credentials.env"
}

render_service() {
    if [ "$INIT_BACKEND" = openrc ]; then
        cat >"$TMP_DIR/${SERVICE_NAME}" <<EOF_OPENRC
#!/sbin/openrc-run
name="Xboard Node Backend"
supervisor=supervise-daemon
command="${CLI_PATH}"
command_args="start-managed"
command_chdir="${INSTALL_ROOT}"
rc_ulimit="-n 1048576"
command_background=false
output_log="/var/log/xboard-node.log"
error_log="/var/log/xboard-node.log"
respawn_delay=5
respawn_max=0

depend() { need net; }

start_pre() {
    cd "${INSTALL_ROOT}" || return 1
    touch /var/log/xboard-node.log && chmod 600 /var/log/xboard-node.log
}
EOF_OPENRC
        return
    fi
    cat >"$TMP_DIR/${SERVICE_NAME}" <<EOF_UNIT
[Unit]
Description=Xboard Node Backend
Documentation=https://github.com/coder6380/Xboard-Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_ROOT}
EnvironmentFile=-${CREDENTIALS_FILE}
ExecStart=${BINARY_PATH} -c ${CONFIG_FILE}
Restart=always
RestartSec=5
LimitNOFILE=1048576
NoNewPrivileges=true
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF_UNIT
}

install_staged_files() {
    if [ -f "$SERVICE_PATH" ] || systemctl is-active "$SERVICE_NAME" >/dev/null 2>&1; then
        systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    mkdir -p "$INSTALL_ROOT" && chmod 700 "$INSTALL_ROOT"
    install -m 755 "$TMP_DIR/xboard-node" "${BINARY_PATH}.new" && mv -f "${BINARY_PATH}.new" "$BINARY_PATH"
    install -m 755 "$TMP_DIR/xbctl" "${CLI_PATH}.new" && mv -f "${CLI_PATH}.new" "$CLI_PATH"
    ln -sf "$CLI_PATH" /usr/bin/xbctl 2>/dev/null || true
    if [ -f "$TMP_DIR/config.yml" ]; then
        install -m 600 "$TMP_DIR/config.yml" "$CONFIG_FILE"
        install -m 600 "$TMP_DIR/credentials.env" "$CREDENTIALS_FILE"
        install -m 644 "$TMP_DIR/install-meta.json" "$INSTALL_META"
    fi
    install -m "$SERVICE_MODE" "$TMP_DIR/${SERVICE_NAME}" "$SERVICE_PATH"
    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME" >/dev/null 2>&1
}

wait_for_health() {
    systemctl is-active "$SERVICE_NAME" >/dev/null 2>&1 || return 1
    if [ "$HEALTH_ENABLED" -eq 0 ]; then
        return 0
    fi
    local attempt=0
    while [ "$attempt" -lt 30 ]; do
        systemctl is-active "$SERVICE_NAME" >/dev/null 2>&1 || return 1
        if curl -fsS "http://127.0.0.1:${HEALTH_PORT}/healthz" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
        attempt=$((attempt + 1))
    done
    return 1
}

start_service() {
    if systemctl is-enabled "$SERVICE_NAME" >/dev/null 2>&1; then
        systemctl restart "$SERVICE_NAME"
    else
        systemctl start "$SERVICE_NAME"
    fi
    if ! wait_for_health; then
        log_error "Service failed health check"
        if [ "$INIT_BACKEND" = openrc ]; then
            [ -f /var/log/xboard-node.log ] && tail -n 30 /var/log/xboard-node.log || true
        elif command -v journalctl >/dev/null 2>&1; then
            journalctl -u "$SERVICE_NAME" -n 30 --no-pager || true
        fi
        return 1
    fi
}

perform_install() {
    validate_install_request
    TMP_DIR=$(mktemp -d)
    stage_artifact "xboard-node" "$BINARY_SOURCE" "-v"
    stage_artifact "xbctl" "$CLI_BINARY_SOURCE" "version"
    render_config
    render_service
    install_staged_files
    load_health_port_from_config "$CONFIG_FILE"
    start_service

    log_info "Installation succeeded (${SERVICE_NAME}, ${CONFIG_FILE})"
    if [ "$HEALTH_ENABLED" -eq 1 ]; then
        log_info "Health: http://127.0.0.1:${HEALTH_PORT}/healthz"
    fi
    log_info "CLI: ${CLI_PATH}"
}

perform_upgrade() {
    if [ ! -x "$BINARY_PATH" ] || [ ! -f "$CONFIG_FILE" ]; then
        log_warn "No existing install found; falling back to install"
        perform_install
        return
    fi
    # 在线升级直接交给 xbctl（内置校验、回滚和元信息更新）。
    if [ -x "$CLI_PATH" ] && [ -z "$BINARY_SOURCE" ] && [ -z "$CLI_BINARY_SOURCE" ]; then
        local args=(upgrade)
        if [ -n "$RELEASE_VERSION" ] && [ "$RELEASE_VERSION" != "latest" ]; then
            args+=(--version "$RELEASE_VERSION")
        fi
        exec "$CLI_PATH" "${args[@]}"
    fi
    TMP_DIR=$(mktemp -d)
    stage_artifact "xboard-node" "$BINARY_SOURCE" "-v"
    stage_artifact "xbctl" "$CLI_BINARY_SOURCE" "version"
    render_service
    load_health_port_from_config "$CONFIG_FILE"
    install_staged_files
    start_service
    log_info "Upgrade succeeded"
}

perform_uninstall() {
    if [ -x "$CLI_PATH" ]; then
        local args=(uninstall)
        if [ "$PURGE" -eq 1 ]; then
            args+=(--purge)
        fi
        if [ "$YES" -eq 1 ]; then
            args+=(--yes)
        fi
        exec "$CLI_PATH" "${args[@]}"
    fi
    if [ "$YES" -ne 1 ]; then
        read -r -p "Proceed with uninstall? [y/N]: " answer
        [[ "$answer" =~ ^[Yy]$ ]] || { log_warn "Uninstall cancelled"; exit 0; }
    fi
    if [ -f "$SERVICE_PATH" ]; then
        systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
        systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
        rm -f "$SERVICE_PATH" && systemctl daemon-reload || true
    fi
    rm -f "$BINARY_PATH" "$CLI_PATH" /usr/bin/xbctl 2>/dev/null || true
    if [ "$PURGE" -eq 1 ]; then
        rm -rf "$INSTALL_ROOT"
    else
        rm -f "$INSTALL_META"
    fi
    log_info "Uninstall complete"
}

perform_status() {
    if [ -x "$CLI_PATH" ]; then
        exec "$CLI_PATH" status
    fi
    log_warn "xboard-node is not installed (xbctl not found at ${CLI_PATH})"
}

prompt_menu_if_empty() {
    if [ "$#" -eq 0 ] && [ -t 0 ]; then
        echo
        echo -e "${BOLD}xboard-node 安装与管理${NC}"
        echo "  1) 安装 / 新增绑定 (默认)"
        echo "  2) 升级"
        echo "  3) 查看状态"
        echo "  4) 卸载"
        local choice=""
        read -r -p "请选择操作 [1-4]: " choice || exit 1
        case "${choice:-1}" in
            1) ACTION="install" ;;
            2) ACTION="upgrade" ;;
            3) ACTION="status" ;;
            4) ACTION="uninstall" ;;
            *) log_error "无效选择: ${choice}"; exit 1 ;;
        esac
    fi
}

prompt_install_args() {
    [ -t 0 ] || return 0
    local prompted=0
    if [ "${MODE_SET:-0}" -eq 0 ] && [ -z "$NODE_ID" ] && [ -z "$MACHINE_ID" ]; then
        local mode_choice=""
        echo
        echo "选择部署模式:"
        echo "  1) node 单节点模式 (默认)"
        echo "  2) machine 机器模式"
        read -r -p "请选择 [1-2]: " mode_choice || exit 1
        case "${mode_choice:-1}" in
            1|node)    MODE="node" ;;
            2|machine) MODE="machine" ;;
            *) log_error "无效模式: ${mode_choice}"; exit 1 ;;
        esac
        prompted=1
    fi
    if [ -z "$PANEL_URL" ]; then
        read -r -p "面板地址 (例如 https://panel.example.com): " PANEL_URL || exit 1
        prompted=1
    fi
    if [ -z "$TOKEN" ]; then
        read -r -p "面板 Token: " TOKEN || exit 1
        prompted=1
    fi
    if [ "$MODE" = machine ]; then
        if [ -z "$MACHINE_ID" ]; then
            read -r -p "机器 ID (Machine ID): " MACHINE_ID || exit 1
            prompted=1
        fi
    else
        if [ -z "$NODE_ID" ]; then
            read -r -p "节点 ID (Node ID): " NODE_ID || exit 1
            prompted=1
        fi
    fi
    if [ "$prompted" -eq 1 ]; then
        if [ "${KERNEL_SET:-0}" -eq 0 ]; then
            local k_choice=""
            read -r -p "选择内核 [1=singbox(默认), 2=xray]: " k_choice || exit 1
            case "${k_choice:-1}" in
                1|singbox|sing-box) KERNEL_TYPE="singbox" ;;
                2|xray|xray-core)   KERNEL_TYPE="xray" ;;
                *) log_error "无效内核: ${k_choice}"; exit 1 ;;
            esac
        fi
        if [ "${HEALTH_SET:-0}" -eq 0 ] && [ ! -f "$CONFIG_FILE" ]; then
            local hp_input=""
            read -r -p "健康检查端口 [默认 65530, 0=禁用]: " hp_input || exit 1
            if [ -n "$hp_input" ]; then
                HEALTH_PORT="$hp_input"
            fi
        fi
    fi
}

main() {
    prompt_menu_if_empty "$@"
    if [ "$#" -gt 0 ]; then
        parse_args "$@"
    fi
    case "$ACTION" in
        help)      usage; exit 0 ;;
        status)    ensure_systemd; perform_status; exit 0 ;;
        install)
            check_root
            prompt_install_args
            validate_install_request
            ensure_systemd; detect_arch; detect_os; install_dependencies; perform_install
            ;;
        upgrade)   check_root; ensure_systemd; detect_arch; detect_os; install_dependencies; perform_upgrade ;;
        uninstall) check_root; ensure_systemd; perform_uninstall ;;
        *)         log_error "Unknown action: $ACTION"; usage; exit 1 ;;
    esac
}

main "$@"
