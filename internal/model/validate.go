package model

import (
	"fmt"
	"strings"

	"github.com/cedar2025/xboard-node/internal/config"
)

func ValidateNodeSpec(n *NodeSpec, kcfg config.KernelConfig) error {
	if n == nil {
		return nil
	}

	additionalOutboundSources, err := collectAdditionalOutboundTagSources(kcfg.CustomConfig, kcfg.CustomOutbound)
	if err != nil {
		return fmt.Errorf("collect additional outbound tags: %w", err)
	}
	if err := validateOutboundTagCollisions(n.CustomOutbounds, additionalOutboundSources); err != nil {
		return fmt.Errorf("validate outbound tags: %w", err)
	}
	additionalTags := additionalTagNames(additionalOutboundSources)
	availableTags := buildAvailableOutboundTags(n.CustomOutbounds, additionalTags)
	if err := ValidateCustomOutboundsWithAdditionalTags(n.CustomOutbounds, additionalTags); err != nil {
		return fmt.Errorf("validate custom outbounds: %w", err)
	}
	if err := ValidateCustomRouteRules(n.CustomRouteRules, availableTags); err != nil {
		return fmt.Errorf("validate custom route rules: %w", err)
	}
	if err := validateTransport(n.Network); err != nil {
		return err
	}
	if strings.EqualFold(strings.TrimSpace(n.Protocol), "shadowsocks") &&
		strings.EqualFold(strings.TrimSpace(n.Cipher), "2022-blake3-chacha20-poly1305") {
		return fmt.Errorf("shadowsocks cipher %q does not support multi-user mode; use 2022-blake3-aes-128-gcm or 2022-blake3-aes-256-gcm", n.Cipher)
	}
	return nil
}

// unsupportedTransports lists transport types that sing-box does not support.
var unsupportedTransports = map[string]bool{
	"xhttp":     true,
	"splithttp": true,
	"h3":        true,
}

func validateTransport(network string) error {
	net := strings.ToLower(strings.TrimSpace(network))
	if unsupportedTransports[net] {
		return fmt.Errorf("transport %q is not supported", net)
	}
	return nil
}

func buildAvailableOutboundTags(structured []OutboundConfig, rawTags []string) map[string]struct{} {
	available := map[string]struct{}{
		"direct": {},
		"block":  {},
	}
	for _, outbound := range structured {
		tag := strings.TrimSpace(outbound.Tag)
		if tag != "" {
			available[tag] = struct{}{}
		}
	}
	for _, tag := range rawTags {
		tag = strings.TrimSpace(tag)
		if tag != "" {
			available[tag] = struct{}{}
		}
	}
	return available
}
