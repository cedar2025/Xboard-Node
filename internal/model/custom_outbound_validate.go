package model

import (
	"fmt"
	"strconv"
	"strings"
)

var supportedOutboundProtocols = map[string]struct{}{
	"vmess":       {},
	"vless":       {},
	"trojan":      {},
	"shadowsocks": {},
	"socks":       {},
	"http":        {},
	"wireguard":   {},
	"tuic":        {},
	"hysteria2":   {},
	"anytls":      {},
	"mieru":       {},
	"direct":      {},
}

func ValidateCustomOutbounds(outbounds []OutboundConfig) error {
	return ValidateCustomOutboundsWithAdditionalTags(outbounds, nil)
}

func ValidateCustomOutboundsWithAdditionalTags(outbounds []OutboundConfig, additionalTags []string) error {
	if len(outbounds) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(outbounds))
	availableTags := make(map[string]struct{}, len(outbounds)+len(additionalTags)+2)
	availableTags["direct"] = struct{}{}
	availableTags["block"] = struct{}{}
	for _, tag := range additionalTags {
		tag = strings.TrimSpace(tag)
		if tag != "" {
			availableTags[tag] = struct{}{}
		}
	}

	for i, outbound := range outbounds {
		tag := strings.TrimSpace(outbound.Tag)
		protocol := strings.ToLower(strings.TrimSpace(outbound.Protocol))
		if tag == "" {
			return fmt.Errorf("custom_outbounds[%d].tag is required", i)
		}
		if protocol == "" {
			return fmt.Errorf("custom_outbounds[%d].protocol is required", i)
		}
		if _, ok := supportedOutboundProtocols[protocol]; !ok {
			return fmt.Errorf("custom_outbounds[%d].protocol %q is not supported", i, outbound.Protocol)
		}
		if err := validateOutboundSettings(i, outbound.Settings); err != nil {
			return err
		}
		key := strings.ToLower(tag)
		if _, exists := seen[key]; exists {
			return fmt.Errorf("custom_outbounds[%d].tag duplicates %q", i, tag)
		}
		seen[key] = struct{}{}
		availableTags[tag] = struct{}{}
	}

	proxyNext := make(map[string]string, len(outbounds))
	for i, outbound := range outbounds {
		if outbound.ProxyTag == "" {
			continue
		}
		tag := strings.TrimSpace(outbound.Tag)
		proxyTag := strings.TrimSpace(outbound.ProxyTag)
		if proxyTag == "" {
			return fmt.Errorf("custom_outbounds[%d].proxy_tag must not be blank", i)
		}
		if proxyTag == tag {
			return fmt.Errorf("custom_outbounds[%d].proxy_tag must not reference itself", i)
		}
		if _, exists := availableTags[proxyTag]; !exists {
			return fmt.Errorf("custom_outbounds[%d].proxy_tag references unknown outbound %q", i, outbound.ProxyTag)
		}
		proxyNext[tag] = proxyTag
	}
	if err := detectProxyTagCycles(outbounds, proxyNext); err != nil {
		return err
	}

	return nil
}

func detectProxyTagCycles(outbounds []OutboundConfig, next map[string]string) error {
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(outbounds))
	for i, outbound := range outbounds {
		tag := strings.TrimSpace(outbound.Tag)
		if state[tag] != unvisited {
			continue
		}
		for cur := tag; cur != ""; cur = next[cur] {
			done := false
			switch state[cur] {
			case visiting:
				return fmt.Errorf("custom_outbounds[%d].proxy_tag introduces a cycle at %q", i, cur)
			case visited:
				done = true
			default:
				state[cur] = visiting
			}
			if done {
				break
			}
		}
		for cur := tag; cur != "" && state[cur] == visiting; cur = next[cur] {
			state[cur] = visited
		}
	}
	return nil
}

func validateOutboundSettings(index int, settings map[string]any) error {
	if len(settings) == 0 {
		return fmt.Errorf("custom_outbounds[%d].settings is required", index)
	}
	for _, reservedKey := range []string{"tag", "protocol", "proxy_tag", "proxyTag"} {
		if _, exists := settings[reservedKey]; exists {
			return fmt.Errorf("custom_outbounds[%d].settings.%s is reserved", index, reservedKey)
		}
	}
	for _, field := range []string{"server", "uuid", "password", "method", "cipher", "private_key", "secret_key", "privateKey", "secretKey"} {
		if value, ok := settings[field]; ok {
			if value == nil || strings.TrimSpace(fmt.Sprintf("%v", value)) == "" {
				return fmt.Errorf("custom_outbounds[%d].settings.%s must not be blank", index, field)
			}
		}
	}
	if value, ok := settings["server_port"]; ok {
		if _, err := asPort(value); err != nil {
			return fmt.Errorf("custom_outbounds[%d].settings.server_port %w", index, err)
		}
	}
	if value, ok := settings["serverPort"]; ok {
		if _, err := asPort(value); err != nil {
			return fmt.Errorf("custom_outbounds[%d].settings.serverPort %w", index, err)
		}
	}
	return nil
}

func asPort(value any) (int, error) {
	switch v := value.(type) {
	case int:
		if v < 1 || v > 65535 {
			return 0, fmt.Errorf("must be between 1 and 65535")
		}
		return v, nil
	case int32:
		return asPort(int(v))
	case int64:
		if v < 1 || v > 65535 {
			return 0, fmt.Errorf("must be between 1 and 65535")
		}
		return int(v), nil
	case float64:
		if v < 1 || v > 65535 || v != float64(int(v)) {
			if v != float64(int64(v)) {
				return 0, fmt.Errorf("must be an integer")
			}
			return 0, fmt.Errorf("must be between 1 and 65535")
		}
		return int(v), nil
	case string:
		parsed, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, fmt.Errorf("must be an integer")
		}
		return asPort(parsed)
	default:
		return 0, fmt.Errorf("must be an integer")
	}
}
