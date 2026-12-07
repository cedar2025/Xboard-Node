package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
)

// TestSignalLifecycleDuringReload 验证重载取消旧周期后信号仍能启动退出保护。
func TestSignalLifecycleDuringReload(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lifecycle, stopLifecycle := context.WithCancel(context.Background())
	defer stopLifecycle()
	signals := make(chan os.Signal, 2)
	exits := make(chan int, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleShutdownSignals(lifecycle, cancel, signals, 100*time.Millisecond, func(code int) { exits <- code })
	}()
	// 模拟重载时已取消的服务周期，不能影响进程级信号处理。
	cycle, stopCycle := context.WithCancel(ctx)
	stopCycle()
	<-cycle.Done()
	signals <- syscall.SIGTERM
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("重载等待期间信号未取消进程上下文")
	}
	signals <- syscall.SIGTERM
	select {
	case code := <-exits:
		if code != 1 {
			t.Fatalf("二次信号退出码 = %d", code)
		}
	case <-time.After(time.Second):
		t.Fatal("二次信号未强制退出")
	}
	<-done
}

// TestSignalWatchdogRunsDuringBlockedCancel 验证取消阻塞时退出计时仍然生效。
func TestSignalWatchdogRunsDuringBlockedCancel(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	signals := make(chan os.Signal, 1)
	signals <- syscall.SIGTERM
	exits := make(chan int, 1)
	release := make(chan struct{})
	defer close(release)
	go handleShutdownSignals(ctx, func() { <-release }, signals, 20*time.Millisecond, func(code int) { exits <- code })
	select {
	case code := <-exits:
		if code != 2 {
			t.Fatalf("超时退出码 = %d", code)
		}
	case <-time.After(time.Second):
		t.Fatal("取消回调阻塞导致退出计时失效")
	}
}

// TestSignalShutdownTimeout 验证首次信号后关闭超时仍会强制退出。
func TestSignalShutdownTimeout(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	signals := make(chan os.Signal, 1)
	signals <- syscall.SIGTERM
	exits := make(chan int, 1)
	go handleShutdownSignals(ctx, func() {}, signals, 20*time.Millisecond, func(code int) { exits <- code })
	select {
	case code := <-exits:
		if code != 2 {
			t.Fatalf("关闭超时未强制退出，退出码 = %d", code)
		}
	case <-time.After(time.Second):
		t.Fatal("关闭超时未强制退出")
	}
}

func TestReloadLifecycle(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	path := filepath.Join(t.TempDir(), "config.yml")
	write := func(id int) {
		t.Helper()
		data := fmt.Sprintf("panel:\n  url: https://example.com\n  token: token\n  node_id: %d\nhealth_port: %d\n", id, port)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(1)
	root, err := config.LoadRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan int, 4)
	stopped := make(chan int, 4)
	exits := make(chan int, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runWithReloadContext(ctx, root, path, func(ctx context.Context, cfg *config.Config) error {
			started <- cfg.Panel.NodeID
			<-ctx.Done()
			stopped <- cfg.Panel.NodeID
			return nil
		}, func(code int) { exits <- code })
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("lifecycle did not exit")
		}
	})
	wait := func(ch <-chan int, want int) {
		t.Helper()
		select {
		case got := <-ch:
			if got != want {
				t.Fatalf("node = %d, want %d", got, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for node %d", want)
		}
	}
	wait(started, 1)
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/healthz", port))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != `{"status":"ok"}` {
		t.Fatalf("health response = %d %q %v", resp.StatusCode, body, err)
	}
	write(2)
	wait(stopped, 1)
	wait(started, 2)
	cancel()
	wait(stopped, 2)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("exit timeout")
	}
	select {
	case code := <-exits:
		t.Fatalf("unexpected exit code %d", code)
	default:
	}
	ln, err = net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		t.Fatalf("health port not released: %v", err)
	}
	ln.Close()
}

func TestReloadStartupError(t *testing.T) {
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	root := &config.RootConfig{Instances: []config.Config{{Panel: config.PanelConfig{URL: "https://example.com", Token: "token", NodeID: 1}, HealthPort: ln.Addr().(*net.TCPAddr).Port}}}
	code := 0
	runWithReloadContext(context.Background(), root, "missing.yml", func(context.Context, *config.Config) error { t.Error("should not start node"); return nil }, func(got int) { code = got })
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
}

func TestApplyRuntimeConfig(t *testing.T) {
	previousGC := debug.SetGCPercent(73)
	previousLimit := debug.SetMemoryLimit(128 << 20)
	t.Cleanup(func() {
		debug.SetGCPercent(previousGC)
		debug.SetMemoryLimit(previousLimit)
	})

	applyRuntimeConfig(config.RuntimeConfig{GoGCPercent: 42, GoMemLimit: "64MiB"})
	if got := debug.SetGCPercent(73); got != 42 {
		t.Fatalf("GOGC = %d, want 42", got)
	}
	if got := debug.SetMemoryLimit(-1); got != 64<<20 {
		t.Fatalf("memory limit = %d, want %d", got, 64<<20)
	}

	applyRuntimeConfig(config.RuntimeConfig{GoGCPercent: -1, GoMemLimit: "invalid"})
	if got := debug.SetGCPercent(73); got != 73 {
		t.Fatalf("invalid GOGC changed value to %d", got)
	}
	if got := debug.SetMemoryLimit(-1); got != 64<<20 {
		t.Fatalf("invalid memory limit changed value to %d", got)
	}
}
