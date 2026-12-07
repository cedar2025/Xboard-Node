package dnsproviders

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/libdns/googleclouddns"
)

func TestMain(m *testing.M) {
	code := m.Run()
	if gcpCredsDir != "" {
		_ = os.RemoveAll(gcpCredsDir)
	}
	os.Exit(code)
}

func TestGoogleCloudDNSInlineJSONMaterialized(t *testing.T) {
	p, ok := Get("gcp")
	if !ok {
		t.Fatal("gcp provider not registered")
	}
	rawJSON := `{"type":"service_account","project_id":"demo-proj"}`
	prov, err := p.Build(map[string]string{
		"GCE_PROJECT":              "demo-proj",
		"GCE_SERVICE_ACCOUNT_FILE": rawJSON,
	})
	if err != nil {
		t.Fatalf("Build gcp inline JSON: %v", err)
	}
	gcpProv, ok := prov.(*googleclouddns.Provider)
	if !ok {
		t.Fatalf("unexpected provider type %T", prov)
	}
	if gcpProv.ServiceAccountJSON == rawJSON {
		t.Fatal("expected inline JSON to be materialized to a file path")
	}
	got, err := os.ReadFile(gcpProv.ServiceAccountJSON)
	if err != nil {
		t.Fatalf("read materialized file %q: %v", gcpProv.ServiceAccountJSON, err)
	}
	if string(got) != rawJSON {
		t.Fatalf("materialized JSON = %q, want %q", string(got), rawJSON)
	}

	legacyDir := filepath.Join(os.TempDir(), "xboard-node-gcp-creds")
	if strings.HasPrefix(gcpProv.ServiceAccountJSON, legacyDir) {
		t.Fatalf("materialized file %q should not use legacy shared directory %q", gcpProv.ServiceAccountJSON, legacyDir)
	}
	dir := filepath.Dir(gcpProv.ServiceAccountJSON)
	if !strings.HasPrefix(filepath.Base(dir), "xboard-node-gcp-") {
		t.Fatalf("expected private per-process temp dir prefix, got %q", dir)
	}
	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat dir: %v", err)
		}
		if dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("dir perm = %o, want 0700", dirInfo.Mode().Perm())
		}
		fileInfo, err := os.Stat(gcpProv.ServiceAccountJSON)
		if err != nil {
			t.Fatalf("stat file: %v", err)
		}
		if fileInfo.Mode().Perm() != 0o600 {
			t.Fatalf("file perm = %o, want 0600", fileInfo.Mode().Perm())
		}
	}
}

func TestGoogleCloudDNSInlineJSONConcurrentAndFilePath(t *testing.T) {
	p, ok := Get("gcp")
	if !ok {
		t.Fatal("gcp provider not registered")
	}

	// Non-JSON path must be passed through without materialization.
	const existingPath = "/etc/gcp/service-account.json"
	prov, err := p.Build(map[string]string{
		"GCE_PROJECT":              "demo-proj",
		"GCE_SERVICE_ACCOUNT_FILE": existingPath,
	})
	if err != nil {
		t.Fatalf("Build gcp file path: %v", err)
	}
	if got := prov.(*googleclouddns.Provider).ServiceAccountJSON; got != existingPath {
		t.Fatalf("ServiceAccountJSON = %q, want %q", got, existingPath)
	}

	// Concurrent inline JSON builds must not race or truncate.
	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			raw := fmt.Sprintf(`{"type":"service_account","project_id":"demo-proj","worker":%d}`, idx%4)
			pr, err := p.Build(map[string]string{
				"GCE_PROJECT":              "demo-proj",
				"GCE_SERVICE_ACCOUNT_FILE": raw,
			})
			if err != nil {
				errs <- err
				return
			}
			path := pr.(*googleclouddns.Provider).ServiceAccountJSON
			data, err := os.ReadFile(path)
			if err != nil {
				errs <- err
				return
			}
			if string(data) != raw {
				errs <- fmt.Errorf("content mismatch: got %q want %q", string(data), raw)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}
