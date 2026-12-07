package geodata

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestEnsure_NoFilesNeeded(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "geodata")
	err := Ensure(dir, false, false, "singbox")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("directory was not created: %v", err)
	}
}

func TestAtomicDownload(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/test.db" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("mock-geodata-content"))
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "geoip.db")

	// 首次下载
	err := atomicDownload(dst, ts.URL+"/test.db")
	if err != nil {
		t.Fatalf("atomicDownload failed: %v", err)
	}
	content, err := os.ReadFile(dst)
	if err != nil || string(content) != "mock-geodata-content" {
		t.Fatalf("unexpected content: %s, err: %v", content, err)
	}

	// 覆盖已存在的目标文件 (测试 Windows 平台兼容性)
	err = atomicDownload(dst, ts.URL+"/test.db")
	if err != nil {
		t.Fatalf("atomicDownload overwrite failed: %v", err)
	}

	// HTTP 404 错误处理
	err = atomicDownload(filepath.Join(dir, "notfound.db"), ts.URL+"/notfound")
	if err == nil {
		t.Fatal("expected error on 404, got nil")
	}
}

func TestEnsureFile_AlreadyExists(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "geoip.db")
	if err := os.WriteFile(dst, []byte("existing"), 0644); err != nil {
		t.Fatal(err)
	}

	// 传入非法 URL，如果文件已存在则不应发起请求
	err := ensureFile(dir, "geoip.db", "http://invalid.invalid/never")
	if err != nil {
		t.Fatalf("expected nil when file exists, got: %v", err)
	}
}

func TestLockForFile(t *testing.T) {
	l1 := lockForFile("a/b/c")
	l2 := lockForFile("a/b/c")
	if l1 != l2 {
		t.Fatal("lockForFile did not return the same mutex for the same path")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errors.New("broken response") }
func (failingBody) Close() error             { return nil }

func TestEnsureDownloadsAndCaches(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if strings.HasSuffix(r.URL.Path, "geoip.dat") {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = io.WriteString(w, "site-data")
	}))
	defer server.Close()
	old := httpClient
	httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r.URL.Scheme = "http"
		r.URL.Host = strings.TrimPrefix(server.URL, "http://")
		return http.DefaultTransport.RoundTrip(r)
	})}
	t.Cleanup(func() { httpClient = old })

	dir := t.TempDir()
	if err := Ensure(dir, true, true, ""); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("expected geoip HTTP error, got %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "geosite.dat"))
	if err != nil || string(data) != "site-data" {
		t.Fatalf("geosite download = %q, %v", data, err)
	}
	if requests.Load() != 2 {
		t.Fatalf("expected both downloads, got %d requests", requests.Load())
	}
	if err := Ensure(dir, false, true, ""); err != nil || requests.Load() != 2 {
		t.Fatalf("cached file caused request or error: %v, requests=%d", err, requests.Load())
	}
}

func TestAtomicDownloadPreservesExistingOnFailures(t *testing.T) {
	old := httpClient
	t.Cleanup(func() { httpClient = old })

	t.Run("truncated response", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "10")
			_, _ = io.WriteString(w, "short")
		}))
		defer server.Close()

		dir := t.TempDir()
		dst := filepath.Join(dir, "geo.dat")
		if err := os.WriteFile(dst, []byte("original"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := atomicDownload(dst, server.URL); err == nil {
			t.Fatal("expected truncated response error")
		}
		data, err := os.ReadFile(dst)
		if err != nil || string(data) != "original" {
			t.Fatalf("original file changed: %q, %v", data, err)
		}
		if matches, err := filepath.Glob(filepath.Join(dir, ".geo.dat.tmp-*")); err != nil || len(matches) != 0 {
			t.Fatalf("temporary files remain: %v, %v", matches, err)
		}
	})

	t.Run("http and read errors", func(t *testing.T) {
		dir := t.TempDir()
		dst := filepath.Join(dir, "existing")
		if err := os.WriteFile(dst, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: failingBody{}, Header: make(http.Header)}, nil
		})}
		if err := atomicDownload(dst, "http://example.invalid"); err == nil {
			t.Fatal("expected response read error")
		}
		if data, err := os.ReadFile(dst); err != nil || string(data) != "old" {
			t.Fatalf("original file changed: %q, %v", data, err)
		}
		if matches, err := filepath.Glob(filepath.Join(dir, ".*.tmp-*")); err != nil || len(matches) != 0 {
			t.Fatalf("temporary files remain: %v, %v", matches, err)
		}
	})
}

func TestEnsureFileConcurrent(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = io.WriteString(w, "downloaded")
	}))
	defer server.Close()
	dir := t.TempDir()
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- ensureFile(dir, "geo.dat", server.URL)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "geo.dat"))
	if err != nil || string(data) != "downloaded" || requests.Load() != 1 {
		t.Fatalf("content=%q error=%v requests=%d", data, err, requests.Load())
	}
}
