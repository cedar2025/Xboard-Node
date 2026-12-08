# Xboard Node

**简体中文** | [English](README.en.md)

基于 sing-box 内核的 [Xboard](https://github.com/cedar2025/Xboard) 节点后端，支持单机单/多节点与机器模式部署。

## 功能特性

- **协议支持**：VMess、VLESS、Trojan、Shadowsocks、Hysteria / Hysteria2、TUIC、AnyTLS、Naive、Mieru、SOCKS、HTTP。
- **运行模式**：节点模式、机器模式、独立模式，单进程可管理多个实例。
- **核心能力**：WebSocket 推送与 REST 轮询、用户限速、设备数限制、在线 IP 统计、自定义路由/出站与 TLS（含 Cloudflare DNS-01）。

## 安装

环境要求：Linux（`amd64` / `arm64`）、systemd 或 OpenRC、root 权限（Alpine 需先安装 `bash curl ca-certificates`）。

```bash
sudo bash <(curl -fsSL https://raw.githubusercontent.com/coder6380/Xboard-Node/sing-box/install.sh)
```

指定版本或参数安装：

```bash
sudo bash <(curl -fsSL https://raw.githubusercontent.com/coder6380/Xboard-Node/sing-box/install.sh) --version v3.0.0
```

## 使用与管理

### 绑定节点 / 机器

```bash
# 节点模式
sudo xbctl bind add-node --panel https://panel.example.com --token TOKEN --node-id 1

# 机器模式
sudo xbctl bind add-machine --panel https://panel.example.com --token MACHINE_TOKEN --machine-id 1

# 查看与解绑
xbctl list
sudo xbctl bind remove INSTANCE_ID
sudo xbctl bind remove-node --panel https://panel.example.com --node-id 1
sudo xbctl bind remove-machine --panel https://panel.example.com --machine-id 1
```

### 服务、升级与卸载

```bash
xbctl status
xbctl health
xbctl service status|start|stop|restart|enable|disable|logs

sudo xbctl upgrade                    # 升级到最新 Release
sudo xbctl upgrade --version v3.0.0   # 升级到指定版本
sudo xbctl uninstall                  # 保留配置卸载
sudo xbctl uninstall --purge --yes    # 彻底删除配置与程序
```

默认路径：二进制位于 `/usr/local/bin/{xboard-node,xbctl}`，配置与凭据位于 `/etc/xboard-node/{config.yml,credentials.env}`。详细配置格式见 [config.yml.example](config.yml.example)，更多参数见 `xbctl help`。

## 扩展文档

- [自定义路由](docs/custom-routes.md)
- [自定义出站](docs/custom-outbounds.md)
- [Cloudflare ACME DNS-01](docs/dns-providers.md)

## 开发构建

```bash
make build
make test
```

## 许可证

MPL-2.0
