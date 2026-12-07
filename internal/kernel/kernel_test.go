package kernel

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/model"
)

func TestUserDiff(t *testing.T) {
	old := model.UserSpec{ID: 1, UUID: "old"}
	updated := model.UserSpec{ID: 1, UUID: "new"}
	other := model.UserSpec{ID: 2, UUID: "other"}
	limited := old
	limited.SpeedLimit = 10
	cases := []struct {
		name                  string
		old, new, add, remove []model.UserSpec
	}{
		{"replace UUID", []model.UserSpec{old}, []model.UserSpec{updated}, []model.UserSpec{updated}, []model.UserSpec{old}},
		{"add", []model.UserSpec{old}, []model.UserSpec{old, other}, []model.UserSpec{other}, nil},
		{"remove", []model.UserSpec{old, other}, []model.UserSpec{old}, nil, []model.UserSpec{other}},
		{"limits only", []model.UserSpec{old}, []model.UserSpec{limited}, nil, nil},
		{"empty", nil, nil, nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			add, remove := UserDiff(tc.old, tc.new)
			if !reflect.DeepEqual(add, tc.add) || !reflect.DeepEqual(remove, tc.remove) {
				t.Fatalf("UserDiff() = (%v, %v), want (%v, %v)", add, remove, tc.add, tc.remove)
			}
		})
	}
}

func TestPanelGeoPredicatesBoundary(t *testing.T) {
	tests := []struct {
		name   string
		routes []model.RouteRule
		ip     bool
		site   bool
	}{
		{name: "empty"},
		{name: "literal prefixes only", routes: []model.RouteRule{{Match: []string{" geoip:cn", "Geoip:cn", " geosite:cn", "Geosite:cn"}}}},
		{name: "later matches", routes: []model.RouteRule{{Match: []string{"192.0.2.1", "example.com"}}, {Match: []string{"geoip:cn", "geosite:cn"}}}, ip: true, site: true},
		{name: "ip only", routes: []model.RouteRule{{Match: []string{"geoip:private"}}}, ip: true},
		{name: "site only", routes: []model.RouteRule{{Match: []string{"geosite:private"}}}, site: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NeedsGeoIP(tt.routes); got != tt.ip {
				t.Errorf("NeedsGeoIP() = %v, want %v", got, tt.ip)
			}
			if got := NeedsGeoSite(tt.routes); got != tt.site {
				t.Errorf("NeedsGeoSite() = %v, want %v", got, tt.site)
			}
		})
	}
}

func TestCustomConfigProfileBoundaries(t *testing.T) {
	dir := t.TempDir()
	for _, content := range []string{" \n  ", "- a\n- b\n"} {
		path := filepath.Join(dir, "config.yaml")
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := LoadCustomConfig(path)
		if err != nil || got == nil || len(got) != 0 {
			t.Errorf("LoadCustomConfig(%q) = %#v, %v; want empty map", content, got, err)
		}
	}
	if _, err := LoadCustomConfig(dir); err == nil || !strings.Contains(err.Error(), "read custom config") || !strings.Contains(err.Error(), dir) {
		t.Errorf("directory read error = %v, want contextual error", err)
	}
	got := CustomConfigOutboundTags(map[string]any{
		"outbounds": "invalid",
		"endpoints": []any{map[string]any{"tag": " endpoint "}},
	})
	if want := map[string]bool{"endpoint": true}; !reflect.DeepEqual(got, want) {
		t.Errorf("CustomConfigOutboundTags() = %#v, want %#v", got, want)
	}
}

func TestRouteCompilePortBoundaries(t *testing.T) {
	ports, ranges := NormalizePortSpecs([]string{"abc:xyz", "70000", "2-1", "1-2:3"}, "-")
	if want := []int{70000}; !reflect.DeepEqual(ports, want) {
		t.Errorf("ports = %v, want %v", ports, want)
	}
	if want := []string{"abc-xyz", "2-1", "1-2-3"}; !reflect.DeepEqual(ranges, want) {
		t.Errorf("ranges = %v, want %v", ranges, want)
	}
	if got := FormatXrayPortSpecs([]string{"100:200", "80"}); got != "80,100-200" {
		t.Errorf("FormatXrayPortSpecs() = %q", got)
	}
}

func TestCustomRouteGeoWhitespace(t *testing.T) {
	mixedCase := []model.CustomRouteRule{{Match: model.RouteMatch{IPCIDRs: []string{" GEOIP:cn "}, Domains: []string{" GEOSITE:cn "}}}}
	if NeedsGeoIPRules(mixedCase) || NeedsGeoSiteRules(mixedCase) {
		t.Fatal("uppercase prefixes should not match")
	}
	rules := []model.CustomRouteRule{{Match: model.RouteMatch{SourceCIDRs: []string{" geoip:cn "}, DomainSuffixes: []string{" geosite:cn "}}}}
	if !NeedsGeoIPRules(rules) || !NeedsGeoSiteRules(rules) {
		t.Fatal("trimmed lowercase prefixes should match")
	}
}
