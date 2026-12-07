package dnsproviders

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/googleclouddns"
)

func init() {
	Register(&Provider{
		Names:   []string{"googleclouddns", "gcp", "gcloud"},
		EnvVars: []string{"GCE_PROJECT", "GCE_SERVICE_ACCOUNT_FILE"},
		Build: func(env map[string]string) (certmagic.DNSProvider, error) {
			project := firstOf(env, "GCE_PROJECT", "GOOGLE_PROJECT_ID", "GCP_PROJECT")
			if project == "" {
				return nil, missingEnvErr("googleclouddns", "GCE_PROJECT")
			}
			// libdns/googleclouddns@v1.2.0 expects a file path in ServiceAccountJSON.
			// When operators push raw JSON via panel dns_env, materialize it to a
			// private 0600 file so both file paths and raw JSON blobs work.
			saPath, err := resolveGCPServiceAccountPath(firstOf(env, "GCE_SERVICE_ACCOUNT_FILE", "GOOGLE_APPLICATION_CREDENTIALS"))
			if err != nil {
				return nil, err
			}
			return &googleclouddns.Provider{
				Project:            project,
				ServiceAccountJSON: saPath,
			}, nil
		},
	})
}

var (
	gcpCredsDirOnce sync.Once
	gcpCredsDir     string
	gcpCredsDirErr  error
	gcpCredsWriteMu sync.Mutex
)

func getGCPCredsDir() (string, error) {
	gcpCredsDirOnce.Do(func() {
		dir, err := os.MkdirTemp("", "xboard-node-gcp-*")
		if err != nil {
			gcpCredsDirErr = fmt.Errorf("googleclouddns: create credentials dir: %w", err)
			return
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			_ = os.RemoveAll(dir)
			gcpCredsDirErr = fmt.Errorf("googleclouddns: chmod credentials dir: %w", err)
			return
		}
		gcpCredsDir = dir
	})
	return gcpCredsDir, gcpCredsDirErr
}

func resolveGCPServiceAccountPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return trimmed, nil
	}
	dir, err := getGCPCredsDir()
	if err != nil {
		return "", err
	}
	data := []byte(trimmed)
	sum := sha256.Sum256(data)
	target := filepath.Join(dir, hex.EncodeToString(sum[:16])+".json")

	gcpCredsWriteMu.Lock()
	defer gcpCredsWriteMu.Unlock()

	// Re-ensure dir exists in case an OS tmp cleaner purged it in a long-running daemon.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("googleclouddns: ensure credentials dir: %w", err)
	}

	if info, err := os.Stat(target); err == nil && info.Mode().IsRegular() {
		if runtime.GOOS == "windows" || info.Mode().Perm() == 0o600 {
			if existing, err := os.ReadFile(target); err == nil && bytes.Equal(existing, data) {
				return target, nil
			}
		}
	}

	f, err := os.CreateTemp(dir, ".gcp-*.tmp")
	if err != nil {
		return "", fmt.Errorf("googleclouddns: create temp service account file: %w", err)
	}
	tmpPath := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("googleclouddns: chmod service account file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("googleclouddns: write service account file: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("googleclouddns: close service account file: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return "", fmt.Errorf("googleclouddns: rename service account file: %w", err)
	}
	cleanup = false
	return target, nil
}
