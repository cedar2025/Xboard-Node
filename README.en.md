# Xboard Node

[简体中文](README.md) | **English**

A [Xboard](https://github.com/cedar2025/Xboard) node backend powered by sing-box, supporting single/multi-node and machine modes on a single host.

## Features

- **Protocols**: VMess, VLESS, Trojan, Shadowsocks, Hysteria / Hysteria2, TUIC, AnyTLS, Naive, Mieru, SOCKS, HTTP.
- **Modes**: Node, machine, and standalone modes with multi-instance support in a single process.
- **Capabilities**: WebSocket push + REST polling, user speed limits, device limits, online IP tracking, custom routes/outbounds, and TLS (including Cloudflare DNS-01).

## Installation

Requirements: Linux (`amd64` / `arm64`), systemd or OpenRC, root privileges (on Alpine, install `bash curl ca-certificates` first).

```bash
sudo bash <(curl -fsSL https://raw.githubusercontent.com/coder6380/Xboard-Node/sing-box/install.sh)
```

Install a specific version or pass options:

```bash
sudo bash <(curl -fsSL https://raw.githubusercontent.com/coder6380/Xboard-Node/sing-box/install.sh) --version v3.0.0
```

## Usage

### Bind node or machine

```bash
# Node mode
sudo xbctl bind add-node --panel https://panel.example.com --token TOKEN --node-id 1

# Machine mode
sudo xbctl bind add-machine --panel https://panel.example.com --token MACHINE_TOKEN --machine-id 1

# List & remove
xbctl list
sudo xbctl bind remove INSTANCE_ID
sudo xbctl bind remove-node --panel https://panel.example.com --node-id 1
sudo xbctl bind remove-machine --panel https://panel.example.com --machine-id 1
```

### Service, upgrade, and uninstall

```bash
xbctl status
xbctl health
xbctl service status|start|stop|restart|enable|disable|logs

sudo xbctl upgrade                    # Upgrade to latest Release
sudo xbctl upgrade --version v3.0.0   # Upgrade to a specific version
sudo xbctl uninstall                  # Keep /etc/xboard-node config
sudo xbctl uninstall --purge --yes    # Remove config and binaries
```

Default paths: binaries in `/usr/local/bin/{xboard-node,xbctl}`, config and credentials in `/etc/xboard-node/{config.yml,credentials.env}`. See [config.yml.example](config.yml.example) for config structure and `xbctl help` for all CLI flags.

## Extension Guides

- [Custom routes](docs/custom-routes.md)
- [Custom outbounds](docs/custom-outbounds.md)
- [Cloudflare ACME DNS-01](docs/dns-providers.md)

## Development

```bash
make build
make test
```

## License

MPL-2.0
