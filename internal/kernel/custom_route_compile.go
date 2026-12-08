package kernel

import (
	"strconv"
	"strings"

	"github.com/cedar2025/xboard-node/internal/model"
)

func NeedsGeoIPRules(rules []model.CustomRouteRule) bool {
	for _, r := range rules {
		for _, v := range r.Match.IPCIDRs {
			if strings.HasPrefix(strings.TrimSpace(v), "geoip:") {
				return true
			}
		}
		for _, v := range r.Match.SourceCIDRs {
			if strings.HasPrefix(strings.TrimSpace(v), "geoip:") {
				return true
			}
		}
	}
	return false
}

func NeedsGeoSiteRules(rules []model.CustomRouteRule) bool {
	for _, r := range rules {
		for _, v := range r.Match.Domains {
			if strings.HasPrefix(strings.TrimSpace(v), "geosite:") {
				return true
			}
		}
		for _, v := range r.Match.DomainSuffixes {
			if strings.HasPrefix(strings.TrimSpace(v), "geosite:") {
				return true
			}
		}
	}
	return false
}

// NormalizePortSpecs parses single ports and port ranges (accepting either ":"
// or "-" with optional whitespace, skipping blank entries). Single ports are
// returned in ports, and normalized ranges are formatted for sing-box ("start:end").
func NormalizePortSpecs(values []string) (ports []int, ranges []string) {
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		if strings.ContainsAny(value, ":-") {
			sep := "-"
			if strings.Contains(value, ":") {
				sep = ":"
			}
			parts := strings.Split(value, sep)
			if len(parts) != 2 {
				continue
			}
			start := strings.TrimSpace(parts[0])
			end := strings.TrimSpace(parts[1])
			if start == "" || end == "" {
				continue
			}
			ranges = append(ranges, start+":"+end)
			continue
		}
		if port, err := strconv.Atoi(value); err == nil {
			ports = append(ports, port)
		}
	}
	return ports, ranges
}

// NormalizeNetworks trims, lowercases, and filters blank network names.
func NormalizeNetworks(values []string) []string {
	var out []string
	for _, v := range values {
		v = strings.ToLower(strings.TrimSpace(v))
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}
