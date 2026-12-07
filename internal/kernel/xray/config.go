package xray

import (
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

// M is a shorthand for building JSON-like maps
type M = map[string]interface{}

func buildConfig(kcfg config.KernelConfig, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	var outbounds []M
	tags := make(map[string]bool)

	customCfg, err := kernel.LoadCustomConfig(kcfg.CustomConfig)
	if err != nil {
		nlog.Core().Error("failed to load custom xray config", "error", err)
	}
	for tag := range kernel.CustomConfigOutboundTags(customCfg) {
		tags[tag] = true
	}

	// Panel-defined custom outbounds (structured, converted to Xray native)
	for _, co := range nc.CustomOutbounds {
		outbounds = append(outbounds, outboundConfigToXray(co))
		if tag := strings.TrimSpace(co.Tag); tag != "" {
			tags[tag] = true
		}
	}

	// Static outbounds from local config file
	for _, co := range kcfg.CustomOutbound {
		if tag, _ := co["tag"].(string); strings.TrimSpace(tag) != "" {
			tags[strings.TrimSpace(tag)] = true
		}
		outbounds = append(outbounds, M(co))
	}

	// Add default outbounds only if exact lowercase "direct"/"block" is not already defined
	if !tags["direct"] {
		outbounds = append([]M{{"protocol": "freedom", "tag": "direct"}}, outbounds...)
	}
	if !tags["block"] {
		// block is often added after direct but before others for safety
		outbounds = append(outbounds, M{"protocol": "blackhole", "tag": "block"})
	}

	cfg := M{
		"log": M{
			"loglevel": xrayLogLevel(kcfg.LogLevel),
			"error":    "",
			"access":   "",
		},
		"stats": M{},
		"policy": M{
			"levels": M{
				"0": M{
					"statsUserUplink":   true,
					"statsUserDownlink": true,
				},
			},
			"system": M{
				"statsInboundUplink":    true,
				"statsInboundDownlink":  true,
				"statsOutboundUplink":   true,
				"statsOutboundDownlink": true,
			},
		},
		"outbounds": outbounds,
	}

	inbound := buildInbound(nc, users, tc)
	if inbound != nil {
		cfg["inbounds"] = []M{inbound}
	} else {
		nlog.Core().Warn("xray: unsupported protocol, no inbound configured — node will not accept connections",
			"protocol", nc.Protocol,
			"supported", "vmess, vless, trojan, shadowsocks, hysteria, socks, http")
	}

	// Merge panel routes and static config routes
	cfg["routing"] = buildRouting(nc.Routes, nc.CustomRouteRules, mergeRouteList(nc.CustomRoutes, kcfg.CustomRoute))

	mergeCustomXrayMap(cfg, customCfg)
	return cfg
}

// outboundConfigToXray converts a structured OutboundConfig (from the panel)
// into an Xray outbound object. Xray uses a nested layout where protocol-
// specific fields go inside a "settings" key, and chain proxying uses "proxySettings".
func outboundConfigToXray(oc model.OutboundConfig) M {
	m := M{
		"protocol": strings.ToLower(strings.TrimSpace(oc.Protocol)),
		"tag":      strings.TrimSpace(oc.Tag),
	}
	if len(oc.Settings) > 0 {
		m["settings"] = oc.Settings
	}
	if proxyTag := strings.TrimSpace(oc.ProxyTag); proxyTag != "" {
		m["proxySettings"] = M{"tag": proxyTag}
	}
	return m
}

func mergeRouteList(a, b []map[string]any) []map[string]any {
	res := make([]map[string]any, 0, len(a)+len(b))
	res = append(res, a...)
	res = append(res, b...)
	return res
}

// mergeCustomXray deep-merges a custom Xray config file into the generated config.
// Merge strategy (compatible with V2bX/XrayR custom DNS etc.):
//   - dns: custom replaces auto-generated
//   - outbounds: custom entries appended
//   - routing.rules: custom rules prepended (matched first)
//   - policy, api: custom deep-merges
//   - inbounds: NOT merged (panel-managed, authoritative)
func mergeCustomXray(cfg M, kcfg config.KernelConfig) {
	custom, err := kernel.LoadCustomConfig(kcfg.CustomConfig)
	if err != nil {
		nlog.Core().Error("failed to load custom xray config", "error", err)
		return
	}
	mergeCustomXrayMap(cfg, custom)
}

func mergeCustomXrayMap(cfg M, custom map[string]any) {
	if custom == nil {
		return
	}

	// dns — custom replaces (same as V2bX DnsConfigPath)
	if v, ok := custom["dns"]; ok {
		cfg["dns"] = v
	}

	// outbounds — append custom entries
	if v, ok := custom["outbounds"]; ok {
		if existing, ok := cfg["outbounds"].([]M); ok {
			cfg["outbounds"] = kernel.MergeAppendList(existing, v)
		}
	}

	// routing — merge sub-fields
	if customRouting, ok := custom["routing"]; ok {
		if customRoutingMap, ok := customRouting.(map[string]any); ok {
			mergeCustomXrayRouting(cfg, customRoutingMap)
		}
	}

	// other top-level keys (policy, api, transport, etc.) — custom overrides,
	// but we protect auto-generated inbounds, stats, log, routing, outbounds
	protected := map[string]bool{
		"inbounds": true, "outbounds": true, "routing": true,
		"dns": true, "log": true, "stats": true, "policy": true,
	}
	for k, v := range custom {
		if !protected[k] {
			cfg[k] = v
		}
	}
}

func mergeCustomXrayRouting(cfg M, customRouting map[string]any) {
	routing, ok := cfg["routing"].(M)
	if !ok {
		routing = M{}
		cfg["routing"] = routing
	}

	// rules — custom rules prepended (so they match before panel rules)
	if v, ok := customRouting["rules"]; ok {
		if existing, ok := routing["rules"].([]M); ok {
			routing["rules"] = kernel.MergePrependList(existing, v)
		}
	}

	// domainStrategy, balancers, etc. — custom overrides
	for k, v := range customRouting {
		if k == "rules" {
			continue
		}
		routing[k] = v
	}
}

func xrayLogLevel(singboxLevel string) string {
	switch singboxLevel {
	case "trace", "debug":
		return "debug"
	case "info":
		return "info"
	case "warn":
		return "warning"
	case "error":
		return "error"
	case "fatal", "panic":
		return "error"
	default:
		return "warning"
	}
}

func buildInbound(nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	listenAddr := "::"
	if nc.ListenIP != "" {
		listenAddr = nc.ListenIP
	}
	base := M{
		"tag":      nc.Protocol + "-in",
		"listen":   listenAddr,
		"port":     nc.ServerPort,
		"protocol": nc.Protocol,
		"streamSettings": M{
			"sockopt": M{
				"reusePort": true,
			},
		},
	}

	switch nc.Protocol {
	case "vmess":
		return buildVMess(base, nc, users, tc)
	case "vless":
		return buildVLESS(base, nc, users, tc)
	case "trojan":
		return buildTrojan(base, nc, users, tc)
	case "shadowsocks":
		return buildShadowsocks(base, nc, users)
	case "socks":
		return buildSocks(base, users)
	case "http":
		return buildHTTP(base, nc, users, tc)
	case "hysteria", "hysteria2":
		return buildHysteria(base, nc, users, tc)
	default:
		return nil
	}
}

// userEmail returns the stats-tracking email for a user.
// Format: "user@<id>" so we can parse back the user ID from stats counters.
func userEmail(userID int) string {
	return fmt.Sprintf("user@%d", userID)
}

func buildVMess(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	clients := make([]M, 0, len(users))
	for _, u := range users {
		clients = append(clients, M{
			"id":      u.UUID,
			"alterId": 0,
			"email":   userEmail(u.ID),
		})
	}
	base["settings"] = M{"clients": clients}

	applyStreamSettings(base, nc, tc)
	return base
}

func buildVLESS(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	clients := make([]M, 0, len(users))
	for _, u := range users {
		client := M{
			"id":    u.UUID,
			"email": userEmail(u.ID),
		}
		if nc.Flow != "" {
			client["flow"] = nc.Flow
		}
		clients = append(clients, client)
	}
	decryption := "none"
	if nc.Decryption != "" {
		decryption = nc.Decryption
	}
	base["settings"] = M{
		"clients":    clients,
		"decryption": decryption,
	}

	applyStreamSettings(base, nc, tc)
	return base
}

func buildTrojan(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	clients := make([]M, len(users))
	for i := range users {
		u := &users[i]
		clients[i] = M{
			"password": u.UUID,
			"email":    userEmail(u.ID),
		}
	}
	base["settings"] = M{"clients": clients}

	applyStreamSettings(base, nc, tc)

	// Trojan requires TLS or Reality to be enabled.
	// If the panel didn't explicitly set TLS=1 or TLS=2, but we have certs,
	// we should enable a default TLS config to ensure the inbound can start.
	ss, _ := base["streamSettings"].(M)
	if security, ok := ss["security"].(string); !ok || (security != "tls" && security != "reality") {
		ncCopy := *nc
		ncCopy.TLS = 1 // Force TLS build without mutating caller's NodeSpec
		applyStreamSettings(base, &ncCopy, tc)
	}

	return base
}

type ss2022Config struct {
	method string
	size   int
}

var ss2022Methods = map[string]ss2022Config{
	"2022-blake3-aes-128-gcm":       {"2022-blake3-aes-128-gcm", 16},
	"2022-blake3-aes-256-gcm":       {"2022-blake3-aes-256-gcm", 32},
	"2022-blake3-chacha20-poly1305": {"2022-blake3-chacha20-poly1305", 32},
}

func buildShadowsocks(base M, nc *model.NodeSpec, users []model.UserSpec) M {
	if _, ok := base["streamSettings"]; !ok {
		base["streamSettings"] = M{
			"sockopt": M{
				"reusePort": true,
			},
		}
	}
	if nc.GetProxyProtocol() {
		ss, _ := base["streamSettings"].(M)
		if ss == nil {
			ss = M{}
			base["streamSettings"] = ss
		}
		sockopt, _ := ss["sockopt"].(M)
		if sockopt == nil {
			sockopt = M{}
			ss["sockopt"] = sockopt
		}
		sockopt["acceptProxyProtocol"] = true
	}

	ss2022, isSS2022 := ss2022Methods[nc.Cipher]

	clients := make([]M, 0, len(users))

	if isSS2022 {
		// SS2022: server key at top level, per-user key must be Base64 of fixed-length raw bytes.
		// Only blake3-aes-* supports multi-user in Xray; chacha20 variant is single-user only.
		rawBuf := make([]byte, ss2022.size)
		for i := range users {
			u := &users[i]
			for j := range rawBuf {
				rawBuf[j] = 0
			}
			copy(rawBuf, u.UUID)
			clients = append(clients, M{
				"password": base64.StdEncoding.EncodeToString(rawBuf),
				"email":    userEmail(u.ID),
			})
		}
		base["settings"] = M{
			"method":   nc.Cipher,
			"password": nc.ServerKey,
			"clients":  clients,
			"network":  "tcp,udp",
		}
	} else {
		// Traditional ciphers: multi-user via clients array.
		// Each entry must carry its own "method" field for Xray to parse correctly.
		for i := range users {
			u := &users[i]
			clients = append(clients, M{
				"method":   nc.Cipher,
				"password": u.UUID,
				"email":    userEmail(u.ID),
			})
		}
		base["settings"] = M{
			"method":  nc.Cipher,
			"clients": clients,
			"network": "tcp,udp",
		}
	}
	return base
}

func buildSocks(base M, users []model.UserSpec) M {
	base["protocol"] = "socks"
	if _, ok := base["streamSettings"]; !ok {
		base["streamSettings"] = M{
			"sockopt": M{
				"reusePort": true,
			},
		}
	}
	accounts := make([]M, 0, len(users))
	for _, u := range users {
		accounts = append(accounts, M{
			"user":  u.UUID,
			"pass":  u.UUID,
			"email": userEmail(u.ID),
		})
	}
	base["settings"] = M{
		"auth":     "password",
		"accounts": accounts,
		"udp":      true,
	}
	return base
}

func buildHTTP(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	base["protocol"] = "http"
	accounts := make([]M, 0, len(users))
	for _, u := range users {
		accounts = append(accounts, M{
			"user":  u.UUID,
			"pass":  u.UUID,
			"email": userEmail(u.ID),
		})
	}
	base["settings"] = M{
		"accounts": accounts,
	}

	if nc.TLS == 1 {
		applyStreamSettings(base, nc, tc)
	} else {
		if _, ok := base["streamSettings"]; !ok {
			base["streamSettings"] = M{
				"sockopt": M{
					"reusePort": true,
				},
			}
		}
		if nc.GetProxyProtocol() {
			ss, _ := base["streamSettings"].(M)
			if ss == nil {
				ss = M{}
				base["streamSettings"] = ss
			}
			sockopt, _ := ss["sockopt"].(M)
			if sockopt == nil {
				sockopt = M{}
				ss["sockopt"] = sockopt
			}
			sockopt["acceptProxyProtocol"] = true
		}
	}
	return base
}

// buildHysteria creates a Hysteria v2 inbound for xray-core.
func buildHysteria(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	if nc.Protocol != "hysteria2" && nc.Version != 2 {
		nlog.Core().Warn("xray: only supports hysteria v2, skipping v1 inbound")
		return nil
	}
	base["protocol"] = "hysteria"

	clients := make([]M, 0, len(users))
	for _, u := range users {
		clients = append(clients, M{
			"auth":  u.UUID,
			"email": userEmail(u.ID),
		})
	}
	base["settings"] = M{"clients": clients}

	ss := M{
		"network": "hysteria",
		"hysteriaSettings": M{
			"version":        2,
			"udpIdleTimeout": 60,
		},
	}

	finalMask := M{}
	if nc.UpMbps > 0 || nc.DownMbps > 0 {
		quicParams := M{}
		if nc.UpMbps > 0 {
			quicParams["brutalUp"] = fmt.Sprintf("%d mbps", nc.UpMbps)
		}
		if nc.DownMbps > 0 {
			quicParams["brutalDown"] = fmt.Sprintf("%d mbps", nc.DownMbps)
		}
		finalMask["quicParams"] = quicParams
	}
	if strings.EqualFold(strings.TrimSpace(nc.Obfs), "salamander") && strings.TrimSpace(nc.ObfsPassword) != "" {
		finalMask["udp"] = []M{
			{
				"type": "salamander",
				"settings": M{
					"password": nc.ObfsPassword,
				},
			},
		}
	}
	if len(finalMask) > 0 {
		ss["finalmask"] = finalMask
	}

	if tc.HasCert() {
		ss["security"] = "tls"
		tlsCert := M{
			"certificate": []string{string(tc.CertPEM)},
			"key":         []string{string(tc.KeyPEM)},
		}
		tlsSettings := M{
			"certificates": []M{tlsCert},
			"alpn":         []string{"h3"},
		}
		serverName := nc.ServerName
		if serverName == "" && nc.Host != "" {
			serverName = nc.Host
		}
		if serverName != "" {
			tlsSettings["serverName"] = serverName
		}
		if nc.TLSSettings != nil {
			if sn, ok := nc.TLSSettings["server_name"]; ok && sn != nil && sn != "" {
				tlsSettings["serverName"] = sn
			}
			if alpn, ok := nc.TLSSettings["alpn"]; ok && alpn != nil {
				tlsSettings["alpn"] = alpn
			}
			if echKeys := extractECHServerKeys(nc.TLSSettings); echKeys != "" {
				tlsSettings["echServerKeys"] = echKeys
			}
		}
		ss["tlsSettings"] = tlsSettings
	} else {
		nlog.Core().Warn("hysteria requires TLS certificate files; configure cert_mode (self, file, http, dns, or content)")
	}

	if baseSS, ok := base["streamSettings"].(M); ok {
		if existingSockopt, ok := baseSS["sockopt"].(M); ok && len(existingSockopt) > 0 {
			sockopt := make(M, len(existingSockopt)+1)
			for k, v := range existingSockopt {
				sockopt[k] = v
			}
			ss["sockopt"] = sockopt
		}
	}
	if nc.GetProxyProtocol() {
		sockopt, ok := ss["sockopt"].(M)
		if !ok {
			sockopt = M{}
		}
		sockopt["acceptProxyProtocol"] = true
		ss["sockopt"] = sockopt
	}

	base["streamSettings"] = ss
	return base
}

func applyStreamSettings(base M, nc *model.NodeSpec, tc kernel.TLSCert) {
	ss := M{}
	if baseSS, ok := base["streamSettings"].(M); ok {
		if existingSockopt, ok := baseSS["sockopt"].(M); ok && len(existingSockopt) > 0 {
			sockopt := make(M, len(existingSockopt)+1)
			for k, v := range existingSockopt {
				sockopt[k] = v
			}
			ss["sockopt"] = sockopt
		}
	}

	// Network / transport
	network := nc.Network
	if network == "" {
		network = "tcp"
	}
	ss["network"] = network

	switch network {
	case "ws":
		wsSettings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["path"]; ok {
				wsSettings["path"] = v
			}
			headers := M{}
			if v, ok := nc.NetworkSettings["headers"]; ok {
				if headersMap, ok := v.(map[string]interface{}); ok {
					for k, val := range headersMap {
						headers[k] = val
					}
				}
			}
			if v, ok := nc.NetworkSettings["host"]; ok && v != nil {
				if hostStr := strings.TrimSpace(fmt.Sprintf("%v", v)); hostStr != "" {
					headers["Host"] = hostStr
				}
			}
			if len(headers) > 0 {
				wsSettings["headers"] = headers
			}
		}
		ss["wsSettings"] = wsSettings

	case "grpc":
		grpcSettings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["serviceName"]; ok && v != nil {
				grpcSettings["serviceName"] = v
			} else if v, ok := nc.NetworkSettings["service_name"]; ok && v != nil {
				grpcSettings["serviceName"] = v
			}
		}
		ss["grpcSettings"] = grpcSettings

	case "httpupgrade":
		huSettings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["path"]; ok {
				huSettings["path"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				huSettings["host"] = v
			}
		}
		ss["httpupgradeSettings"] = huSettings

	case "h2", "http":
		nlog.Core().Warn("xray: h2/http transport has been removed from xray-core; use singbox kernel instead", "network", nc.Network)

	case "xhttp", "splithttp":
		ss["network"] = "xhttp"
		xhttpSettings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["path"]; ok {
				xhttpSettings["path"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				xhttpSettings["host"] = v
			}
			if v, ok := nc.NetworkSettings["mode"]; ok {
				xhttpSettings["mode"] = v
			}
			if v, ok := nc.NetworkSettings["extra"]; ok {
				// PHP sends empty arrays [] instead of {} for empty objects;
				// xray rejects [] for fields that expect objects (e.g. sockopt, tlsSettings).
				// Deep-copy and strip empty arrays without mutating nc.NetworkSettings in-place.
				if m, ok := v.(map[string]interface{}); ok && len(m) > 0 {
					sanitized := sanitizeEmptyArrays(m)
					if len(sanitized) > 0 {
						xhttpSettings["extra"] = sanitized
					}
				}
			}
		}
		ss["xhttpSettings"] = xhttpSettings

	case "tcp":
		// default, no extra settings
	}

	// TLS
	if nc.TLS == 1 {
		tlsSettings := M{}
		serverName := nc.ServerName
		if serverName == "" && nc.Host != "" {
			serverName = nc.Host
		}
		if serverName != "" {
			tlsSettings["serverName"] = serverName
		}
		if nc.TLSSettings != nil {
			if sn, ok := nc.TLSSettings["server_name"]; ok && sn != nil && sn != "" {
				tlsSettings["serverName"] = sn
			}
			if alpn, ok := nc.TLSSettings["alpn"]; ok && alpn != nil {
				tlsSettings["alpn"] = alpn
			}
			// ECH server-side: extract key from tls_settings.ech
			if echKeys := extractECHServerKeys(nc.TLSSettings); echKeys != "" {
				tlsSettings["echServerKeys"] = echKeys
			}
		}
		if tc.HasCert() {
			tlsCert := M{
				"certificate": []string{string(tc.CertPEM)},
				"key":         []string{string(tc.KeyPEM)},
			}
			tlsSettings["certificates"] = []M{tlsCert}
		} else {
			// Fallback placeholder for auto-TLS environments.
			// Xray allows empty certificates array in more cases than sing-box,
			// but providing a placeholder helps documentation.
		}
		ss["security"] = "tls"
		ss["tlsSettings"] = tlsSettings
	} else if nc.TLS == 2 {
		ss["security"] = "reality"
		ss["realitySettings"] = buildRealitySettings(nc)
	}

	// Proxy Protocol
	if nc.GetProxyProtocol() {
		sockopt, ok := ss["sockopt"].(M)
		if !ok {
			sockopt = M{}
		}
		sockopt["acceptProxyProtocol"] = true
		ss["sockopt"] = sockopt
	}

	base["streamSettings"] = ss
}

func buildRealitySettings(nc *model.NodeSpec) M {
	reality := M{"show": false}

	if nc.TLSSettings == nil {
		return reality
	}

	if pk, ok := nc.TLSSettings["private_key"]; ok && pk != nil {
		reality["privateKey"] = pk
	}
	if sid, ok := nc.TLSSettings["short_id"]; ok && sid != nil {
		switch v := sid.(type) {
		case string:
			reality["shortIds"] = []string{v}
		case []string:
			reality["shortIds"] = copyStrings(v)
		case []interface{}:
			ids := make([]string, 0, len(v))
			for _, item := range v {
				if item == nil {
					continue
				}
				ids = append(ids, fmt.Sprintf("%v", item))
			}
			reality["shortIds"] = ids
		}
	}

	defaultPort := "443"
	if sp, ok := nc.TLSSettings["server_port"]; ok && sp != nil {
		if portStr := strings.TrimSpace(fmt.Sprintf("%v", sp)); portStr != "" && portStr != "0" {
			defaultPort = portStr
		}
	}

	if dest, ok := nc.TLSSettings["dest"]; ok && dest != nil {
		destStr := strings.TrimSpace(fmt.Sprintf("%v", dest))
		if destStr != "" {
			if _, _, err := net.SplitHostPort(destStr); err != nil {
				destStr = net.JoinHostPort(strings.Trim(destStr, "[]"), defaultPort)
			}
			reality["dest"] = destStr
		}
	}
	if sn, ok := nc.TLSSettings["server_name"]; ok && sn != nil {
		snStr := strings.TrimSpace(fmt.Sprintf("%v", sn))
		if snStr != "" {
			reality["serverNames"] = []string{snStr}
			if _, exists := reality["dest"]; !exists {
				reality["dest"] = net.JoinHostPort(strings.Trim(snStr, "[]"), defaultPort)
			}
		}
	}

	return reality
}

func buildRouting(rules []model.RouteRule, customRouteRules []model.CustomRouteRule, customRules []map[string]any) M {
	var xrayRules []M

	// Structured custom routes now take the highest priority for panel-managed overrides.
	for _, rule := range customRouteRules {
		if rule.Disabled {
			continue
		}
		xrayRules = append(xrayRules, compileCustomRouteRule(rule)...)
	}

	// Raw custom routes remain the escape hatch, but no longer outrank structured rules.
	for _, cr := range customRules {
		xrayRules = append(xrayRules, M(cr))
	}

	xrayRules = append(xrayRules, M{
		"type": "field",
		"ip": []string{
			"10.0.0.0/8",
			"100.64.0.0/10",
			"127.0.0.0/8",
			"169.254.0.0/16",
			"172.16.0.0/12",
			"192.0.0.0/24",
			"192.168.0.0/16",
			"198.18.0.0/15",
			"fc00::/7",
			"fe80::/10",
			"::1/128",
		},
		"outboundTag": "block",
	})

	for _, rule := range rules {
		xrayRules = append(xrayRules, compilePanelRouteRule(rule)...)
	}

	return M{
		"domainStrategy": "AsIs",
		"rules":          xrayRules,
	}
}

func compilePanelRouteRule(rule model.RouteRule) []M {
	if len(rule.Match) == 0 {
		return nil
	}
	match := model.RouteMatch{}
	for _, item := range rule.Match {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.HasPrefix(item, "geoip:") || strings.Contains(item, "/") || net.ParseIP(item) != nil {
			match.IPCIDRs = append(match.IPCIDRs, item)
			continue
		}
		if strings.HasPrefix(item, "geosite:") {
			match.Domains = append(match.Domains, item)
			continue
		}
		match.DomainSuffixes = append(match.DomainSuffixes, strings.TrimPrefix(item, "*."))
	}
	action := model.RouteAction{Type: "block"}
	switch strings.ToLower(strings.TrimSpace(rule.Action)) {
	case "direct":
		action.Type = "direct"
	case "proxy":
		action.Type = "route"
		action.Target = rule.ActionValue
	case "dns":
		if strings.TrimSpace(rule.ActionValue) != "" {
			action.Type = "route"
			action.Target = rule.ActionValue
		} else {
			action.Type = "direct"
		}
	}
	return compileCustomRouteRule(model.CustomRouteRule{Match: match, Action: action})
}

func formatXrayExactDomain(value string) string {
	for _, prefix := range []string{"geosite:", "full:", "domain:", "regexp:", "keyword:"} {
		if strings.HasPrefix(value, prefix) {
			return value
		}
	}
	return "full:" + value
}

func formatXraySuffixDomain(value string) string {
	for _, prefix := range []string{"geosite:", "full:", "domain:", "regexp:", "keyword:"} {
		if strings.HasPrefix(value, prefix) {
			return value
		}
	}
	return "domain:" + value
}

func compileCustomRouteRule(rule model.CustomRouteRule) []M {
	outbound := xrayOutboundForAction(rule.Action)

	var domains []string
	for _, value := range rule.Match.Domains {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		domains = append(domains, formatXrayExactDomain(value))
	}
	for _, value := range rule.Match.DomainSuffixes {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		domains = append(domains, formatXraySuffixDomain(value))
	}

	var ips []string
	for _, value := range rule.Match.IPCIDRs {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		ips = append(ips, value)
	}

	buildBase := func() (M, bool) {
		entry := M{
			"type":        "field",
			"outboundTag": outbound,
		}
		hasConstraint := false
		if portSpec := kernel.FormatXrayPortSpecs(rule.Match.Ports); portSpec != "" {
			entry["port"] = portSpec
			hasConstraint = true
		}
		if nets := kernel.NormalizeNetworks(rule.Match.Networks); len(nets) > 0 {
			entry["network"] = strings.Join(nets, ",")
			hasConstraint = true
		}
		if srcCIDRs := kernel.TrimNonEmpty(rule.Match.SourceCIDRs); len(srcCIDRs) > 0 {
			entry["source"] = srcCIDRs
			hasConstraint = true
		}
		if srcPortSpec := kernel.FormatXrayPortSpecs(rule.Match.SourcePorts); srcPortSpec != "" {
			entry["sourcePort"] = srcPortSpec
			hasConstraint = true
		}
		return entry, hasConstraint
	}

	var compiled []M
	if len(domains) > 0 {
		entry, _ := buildBase()
		entry["domain"] = domains
		compiled = append(compiled, entry)
	}
	if len(ips) > 0 {
		entry, _ := buildBase()
		entry["ip"] = ips
		compiled = append(compiled, entry)
	}
	if len(compiled) == 0 {
		if entry, ok := buildBase(); ok {
			compiled = append(compiled, entry)
		}
	}
	return compiled
}

func xrayOutboundForAction(action model.RouteAction) string {
	switch strings.ToLower(strings.TrimSpace(action.Type)) {
	case "direct":
		return "direct"
	case "route":
		if target := strings.TrimSpace(action.Target); target != "" {
			return target
		}
		return "block"
	default:
		return "block"
	}
}

func copyStrings(src []string) []string {
	if len(src) == 0 {
		return nil
	}
	out := make([]string, len(src))
	copy(out, src)
	return out
}

// sanitizeEmptyArrays returns a deep-copied map with empty slices removed.
// PHP encodes empty objects as [] instead of {}; xray-core rejects []
// for fields that expect struct types (e.g. sockopt, tlsSettings).
// It never mutates the caller's map in-place.
func sanitizeEmptyArrays(m map[string]interface{}) map[string]interface{} {
	if m == nil {
		return nil
	}
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		switch val := v.(type) {
		case []interface{}:
			if len(val) == 0 {
				continue
			}
			copied := make([]interface{}, len(val))
			for i, elem := range val {
				if elemMap, ok := elem.(map[string]interface{}); ok {
					copied[i] = sanitizeEmptyArrays(elemMap)
				} else {
					copied[i] = elem
				}
			}
			out[k] = copied
		case map[string]interface{}:
			out[k] = sanitizeEmptyArrays(val)
		default:
			out[k] = v
		}
	}
	return out
}

// extractECHServerKeys extracts the ECH private key from tls_settings.ech
// and converts it from PEM to base64 for xray-core's echServerKeys field.
func extractECHServerKeys(tlsSettings map[string]interface{}) string {
	echRaw, ok := tlsSettings["ech"]
	if !ok {
		return ""
	}
	echMap, ok := echRaw.(map[string]interface{})
	if !ok {
		return ""
	}
	enabled, _ := echMap["enabled"].(bool)
	if !enabled {
		return ""
	}

	// Try inline key first, then key_path
	var pemData []byte
	if key, _ := echMap["key"].(string); key != "" {
		pemData = []byte(key)
	} else if keyPath, _ := echMap["key_path"].(string); keyPath != "" {
		data, err := os.ReadFile(keyPath)
		if err != nil {
			nlog.Core().Warn("ECH enabled but key_path read failed", "error", err)
			return ""
		}
		pemData = data
	} else {
		nlog.Core().Warn("ECH enabled but no key or key_path provided")
		return ""
	}

	return echPEMToBase64(pemData)
}

// echPEMToBase64 parses an "ECH KEYS" PEM block and returns base64 of the raw bytes.
// If the input is not valid PEM or has the wrong type, it returns empty string.
func echPEMToBase64(data []byte) string {
	trimmed := strings.TrimSpace(string(data))
	if !strings.Contains(trimmed, "-----") {
		// Assume already raw base64
		return trimmed
	}
	block, _ := pem.Decode(data)
	if block == nil {
		nlog.Core().Warn("ECH key: invalid PEM data")
		return ""
	}
	if block.Type != "ECH KEYS" {
		nlog.Core().Warn("ECH key: unexpected PEM type", "expected", "ECH KEYS", "got", block.Type)
		return ""
	}
	return base64.StdEncoding.EncodeToString(block.Bytes)
}
