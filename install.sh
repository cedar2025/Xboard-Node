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
SYSTEMD_SERVICE_PATH="/etc/systemd/system/xboard-node.service"
OPENRC_SERVICE_PATH="/etc/init.d/xboard-node"
OPENRC_LOG_PATH="/var/log/xboard-node.log"
INIT_BACKEND=""
DEFAULT_DOWNLOAD_BASE="https://github.com/coder6380/Xboard-Node/releases"

ACTION="install"
KERNEL_TYPE="singbox"
HEALTH_PORT=65530
RELEASE_VERSION="latest"
VERSION_SET=0
BINARY_SOURCE=""
BINARY_EXPLICIT=0
CLI_BINARY_SOURCE=""
CLI_EXPLICIT=0
BINARIES_ONLY=0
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
  Checks binaries (/usr/local/bin/xboard-node, /usr/local/bin/xbctl), config
  (/etc/xboard-node/config.yml, credentials.env, install-meta.json), and service
  file (systemd or OpenRC), downloading or initializing any missing items.
  Binding and service lifecycle control are handled by xbctl.

  USAGE:
    sudo bash install.sh [OPTIONS]

  OPTIONS:
    --kernel, -k         Default kernel for initial config: singbox (default) or xray
    --health-port        Default health port for initial config (default: 65530, 0 to disable)
    --version            Release version or latest (forces binary download)
    --binary             Local xboard-node binary path (forces install)
    --xbctl-binary       Local xbctl binary path (forces install)
    --binaries-only      Only check/install binaries, skip config and service file init
    --help, -h           Show this help

  EXAMPLES:
    sudo bash install.sh
    sudo bash install.sh --version v3.0.0

  NEXT STEPS (via xbctl):
    sudo xbctl bind add-node --panel URL --token TOKEN --node-id ID
    sudo xbctl bind add-machine --panel URL --token TOKEN --machine-id ID
    sudo xbctl service status|start|stop|restart|logs
    sudo xbctl upgrade
    sudo xbctl uninstall

HELP
}

parse_args() {
    local positional=() action_set=0
    require_val() { [ "$1" -ge 2 ] || { log_error "Missing value for $2"; exit 1; }; }

    while [ $# -gt 0 ]; do
        case "$1" in
            install|help)
                if [ "$action_set" -eq 1 ]; then
                    log_error "Unexpected positional argument: $1"; usage; exit 1
                fi
                ACTION="$1"; action_set=1; shift
                ;;
            --kernel=*|-k=*)  KERNEL_TYPE="${1#*=}"; shift ;;
            --kernel|-k)      require_val $# "$1"; KERNEL_TYPE="$2"; shift 2 ;;
            --health-port=*)  HEALTH_PORT="${1#*=}"; shift ;;
            --health-port)    require_val $# "$1"; HEALTH_PORT="$2"; shift 2 ;;
            --version=*)      RELEASE_VERSION="${1#*=}"; VERSION_SET=1; shift ;;
            --version)        require_val $# "$1"; RELEASE_VERSION="$2"; VERSION_SET=1; shift 2 ;;
            --binary=*)       BINARY_SOURCE="${1#*=}"; BINARY_EXPLICIT=1; shift ;;
            --binary)         require_val $# "$1"; BINARY_SOURCE="$2"; BINARY_EXPLICIT=1; shift 2 ;;
            --xbctl-binary=*) CLI_BINARY_SOURCE="${1#*=}"; CLI_EXPLICIT=1; shift ;;
            --xbctl-binary)   require_val $# "$1"; CLI_BINARY_SOURCE="$2"; CLI_EXPLICIT=1; shift 2 ;;
            --binaries-only)  BINARIES_ONLY=1; shift ;;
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
        *) log_error "Kernel must be singbox or xray"; exit 1 ;;
    esac

    [[ "$HEALTH_PORT" =~ ^[0-9]+$ ]] || { log_error "health-port must be a non-negative integer"; exit 1; }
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

install_dependencies() {
    if command -v curl >/dev/null 2>&1; then
        return 0
    fi
    detect_os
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
        install_dependencies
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

need_binary_install() {
    local target="$1" explicit_flag="$2"
    [ "$explicit_flag" -eq 1 ] || [ "$VERSION_SET" -eq 1 ] || [ ! -x "$target" ]
}

init_config_files() {
    local had_config=0 now
    [ -f "$CONFIG_FILE" ] && had_config=1

    if [ "$had_config" -eq 1 ] && [ -f "$CREDENTIALS_FILE" ] && [ -f "$INSTALL_META" ]; then
        log_info "Config already exists: ${CONFIG_FILE}"
        return 0
    fi

    mkdir -p "$INSTALL_ROOT" && chmod 700 "$INSTALL_ROOT"

    if [ "$had_config" -eq 0 ]; then
        printf 'log:\n  level: info\n  output: stdout\nkernel:\n  type: %s\n  log_level: warn\nhealth_port: %s\n' \
            "$KERNEL_TYPE" "$HEALTH_PORT" > "$TMP_DIR/config.yml"
        install -m 600 "$TMP_DIR/config.yml" "$CONFIG_FILE"
        log_info "Config initialized: ${CONFIG_FILE}"
    fi

    if [ ! -f "$CREDENTIALS_FILE" ]; then
        : > "$TMP_DIR/credentials.env"
        install -m 600 "$TMP_DIR/credentials.env" "$CREDENTIALS_FILE"
        log_info "Credentials initialized: ${CREDENTIALS_FILE}"
    fi

    if [ ! -f "$INSTALL_META" ]; then
        now=$(date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo "1970-01-01T00:00:00Z")
        printf '{\n  "config_mode": "instances",\n  "version": "%s",\n  "latest_instance_id": "",\n  "instance_count": 0,\n  "instances": [],\n  "updated_at": "%s"\n}\n' \
            "$RELEASE_VERSION" "$now" > "$TMP_DIR/install-meta.json"
        install -m 644 "$TMP_DIR/install-meta.json" "$INSTALL_META"
        log_info "Install meta initialized: ${INSTALL_META}"
    fi

    if [ "$had_config" -eq 0 ]; then
        log_info "Bind a node or machine to start the service:"
        log_info "  sudo xbctl bind add-node --panel URL --token TOKEN --node-id ID"
        log_info "  sudo xbctl bind add-machine --panel URL --token TOKEN --machine-id ID"
    fi
}

detect_init_backend() {
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        INIT_BACKEND="systemd"
    elif [ -f /run/openrc/softlevel ] && command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1 && command -v supervise-daemon >/dev/null 2>&1; then
        INIT_BACKEND="openrc"
    else
        INIT_BACKEND=""
    fi
}

init_service_file() {
    detect_init_backend
    case "$INIT_BACKEND" in
        systemd)
            if [ -f "$SYSTEMD_SERVICE_PATH" ]; then
                log_info "Service file already exists: ${SYSTEMD_SERVICE_PATH}"
                return 0
            fi
            cat > "$TMP_DIR/xboard-node.service" <<EOF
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
EOF
            mkdir -p "$(dirname "$SYSTEMD_SERVICE_PATH")"
            install -m 644 "$TMP_DIR/xboard-node.service" "$SYSTEMD_SERVICE_PATH"
            systemctl daemon-reload
            systemctl enable xboard-node.service >/dev/null 2>&1 || true
            log_info "Service file initialized: ${SYSTEMD_SERVICE_PATH}"
            ;;
        openrc)
            if [ -f "$OPENRC_SERVICE_PATH" ]; then
                log_info "Service file already exists: ${OPENRC_SERVICE_PATH}"
                return 0
            fi
            printf '#!/sbin/openrc-run\nname="Xboard Node Backend"\nsupervisor=supervise-daemon\ncommand="%s"\ncommand_args="start-managed"\ncommand_chdir="%s"\nrc_ulimit="-n 1048576"\ncommand_background=false\noutput_log="%s"\nerror_log="%s"\nrespawn_delay=5\nrespawn_max=0\n\ndepend() { need net; }\n\nstart_pre() {\n    cd "%s" || return 1\n    touch %s && chmod 600 %s\n}\n' \
                "$CLI_PATH" "$INSTALL_ROOT" "$OPENRC_LOG_PATH" "$OPENRC_LOG_PATH" "$INSTALL_ROOT" "$OPENRC_LOG_PATH" "$OPENRC_LOG_PATH" \
                > "$TMP_DIR/xboard-node.openrc"
            mkdir -p "$(dirname "$OPENRC_SERVICE_PATH")"
            install -m 755 "$TMP_DIR/xboard-node.openrc" "$OPENRC_SERVICE_PATH"
            rc-update add xboard-node default >/dev/null 2>&1 || true
            log_info "Service file initialized: ${OPENRC_SERVICE_PATH}"
            ;;
        *)
            log_warn "No running systemd or OpenRC (with supervise-daemon) detected; skipped service file initialization."
            ;;
    esac
}

perform_install() {
    local install_node=0 install_cli=0

    need_binary_install "$BINARY_PATH" "$BINARY_EXPLICIT" && install_node=1
    need_binary_install "$CLI_PATH" "$CLI_EXPLICIT" && install_cli=1

    if [ "$install_node" -eq 1 ] || [ "$install_cli" -eq 1 ]; then
        detect_arch
    fi

    TMP_DIR=$(mktemp -d)
    if [ "$install_node" -eq 1 ]; then
        stage_artifact "xboard-node" "$BINARY_SOURCE" "-v"
        install -m 755 "$TMP_DIR/xboard-node" "${BINARY_PATH}.new" && mv -f "${BINARY_PATH}.new" "$BINARY_PATH"
        log_info "Binary installed: ${BINARY_PATH}"
    else
        log_info "Binary already exists: ${BINARY_PATH}"
    fi

    if [ "$install_cli" -eq 1 ]; then
        stage_artifact "xbctl" "$CLI_BINARY_SOURCE" "version"
        install -m 755 "$TMP_DIR/xbctl" "${CLI_PATH}.new" && mv -f "${CLI_PATH}.new" "$CLI_PATH"
        ln -sf "$CLI_PATH" /usr/bin/xbctl 2>/dev/null || true
        log_info "Binary installed: ${CLI_PATH}"
    else
        ln -sf "$CLI_PATH" /usr/bin/xbctl 2>/dev/null || true
        log_info "Binary already exists: ${CLI_PATH}"
    fi

    if [ "$BINARIES_ONLY" -eq 1 ]; then
        log_info "Skipped config and service file initialization (--binaries-only)."
        return 0
    fi

    init_config_files
    init_service_file
}

main() {
    if [ "$#" -gt 0 ]; then
        parse_args "$@"
    fi
    case "$ACTION" in
        help)    usage; exit 0 ;;
        install) check_root; perform_install ;;
        *)       log_error "Unknown action: $ACTION"; usage; exit 1 ;;
    esac
}

main "$@"
