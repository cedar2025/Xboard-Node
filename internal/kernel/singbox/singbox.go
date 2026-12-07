package singbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	singLog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/auth"
	singJSON "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"golang.org/x/time/rate"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

// drainTimeout is how long stop() waits for in-flight connections to finish
// naturally after closing all listen sockets, before hard-killing them.
const drainTimeout = 5 * time.Second

// ensureCacheFileDirectory 仅在启用缓存时创建缓存文件的父目录。
func ensureCacheFileDirectory(enabled bool, path string) error {
	if !enabled || path == "" {
		return nil
	}
	return os.MkdirAll(filepath.Dir(path), 0o755)
}

// SingBox implements kernel.Kernel by embedding sing-box as a Go library.
//
// User operations (AddUsers/RemoveUsers/UpdateUsers) use sing-box's native
// UpdatableInbound interface, which hot-swaps user credentials without
// restarting listeners — zero connection disruption.
type SingBox struct {
	cfg config.KernelConfig

	mu     sync.RWMutex
	box    *box.Box
	ctx    context.Context
	cancel context.CancelFunc

	users      []model.UserSpec
	nodeConfig *model.NodeSpec
	tls        kernel.TLSCert

	// connTracker is our lightweight in-process byte/IP tracker.
	// Created fresh on every Start (full restart).
	// Survives Reload (hot-swap) since live connections persist.
	connTracker *ConnTracker

	// speedLimitFunc resolves a user UUID to a *rate.Limiter.
	// Set once by SetSpeedLimitFunc and forwarded to every new ConnTracker.
	speedLimitFunc func(string) *rate.Limiter

	// deviceLimitFunc resolves a user UUID to (limit, hasLimit) for gate-keeping.
	// Set once by SetDeviceLimitFunc and forwarded to every new ConnTracker.
	deviceLimitFunc func(string) (int, bool)

	// trackerRegistered prevents duplicate AppendTracker calls on the same
	// Router instance during Reload. Reset to false on full restart.
	trackerRegistered bool

	// Cached global device state so Start() restarts retain multi-node limits.
	globalDevices   map[int][]string
	globalDevicesAt time.Time
}

func New(cfg config.KernelConfig) *SingBox {
	return &SingBox{cfg: cfg}
}

var _ kernel.Kernel = (*SingBox)(nil)

func (s *SingBox) Name() string { return "sing-box" }

func (s *SingBox) Capabilities() kernel.Capabilities {
	return kernel.Capabilities{
		PerUserSpeedLimit:    true,
		DeviceLimit:          true,
		BuiltInTrafficStats:  false,
		AliveIPTracking:      true,
		ForceCloseConnection: false,
		ForceCloseUser:       true,
	}
}

func (s *SingBox) Protocols() []string {
	return []string{
		"vmess", "vless", "trojan", "shadowsocks",
		"hysteria", "hysteria2", "tuic", "naive", "socks", "http", "anytls", "mieru",
	}
}

func (s *SingBox) Start(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	if len(users) == 0 {
		return fmt.Errorf("cannot start sing-box with empty user list")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	cfgMap := buildConfig(s.cfg, nodeConfig, users, tls)
	data, err := json.Marshal(cfgMap)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	nlog.Core().Debug("sing-box config generated", "len", len(data))

	ctx, cancel := context.WithCancel(context.Background())
	ctx = include.Context(ctx)

	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		cancel()
		return fmt.Errorf("parse sing-box options: %w", err)
	}

	if opts.Experimental != nil && opts.Experimental.CacheFile != nil {
		if err := ensureCacheFileDirectory(opts.Experimental.CacheFile.Enabled, opts.Experimental.CacheFile.Path); err != nil {
			cancel()
			return fmt.Errorf("create cache_file directory: %w", err)
		}
	}

	// Save old state before creating the new instance.
	oldBox := s.box
	oldCancel := s.cancel
	oldCtx := s.ctx
	oldTracker := s.connTracker

	// Close old inbound listeners first so the new instance can bind the same
	// port without "address already in use" errors. Once old listeners are
	// closed, detach oldBox immediately so a failed Start never leaves IsRunning
	// reporting true for an instance whose listeners are already dead.
	if oldBox != nil {
		if oldCtx != nil {
			if im := service.FromContext[adapter.InboundManager](oldCtx); im != nil {
				_ = im.Close()
			}
		}
		s.box = nil
		s.ctx = nil
		s.cancel = nil
		s.connTracker = nil
		s.trackerRegistered = false
		go recycleOldBox(oldBox, oldCancel, oldCtx, oldTracker)
	}

	instance, err := box.New(box.Options{
		Context: ctx,
		Options: opts,
	})
	if err != nil {
		cancel()
		return fmt.Errorf("create sing-box instance: %w", err)
	}

	// Prepare and attach ConnTracker BEFORE Start() so the very first accepted
	// connection is tracked and rate/device-limited.
	newTracker := NewConnTracker(0)
	newTracker.SetUserMap(buildUserMap(users))
	if s.speedLimitFunc != nil {
		newTracker.SetSpeedLimitFunc(s.speedLimitFunc)
	}
	if s.deviceLimitFunc != nil {
		newTracker.SetDeviceLimitFunc(s.deviceLimitFunc)
	}
	if s.globalDevices != nil && time.Since(s.globalDevicesAt) <= 60*time.Second {
		newTracker.UpdateGlobalDevices(s.globalDevices)
	}
	if router := service.FromContext[adapter.Router](ctx); router != nil {
		router.AppendTracker(newTracker)
	}

	if err := instance.Start(); err != nil {
		instance.Close()
		cancel()
		return fmt.Errorf("start sing-box: %w", err)
	}

	// New instance started successfully — swap state.
	s.box = instance
	s.ctx = ctx
	s.cancel = cancel
	s.users = users
	s.nodeConfig = nodeConfig
	s.tls = tls
	s.connTracker = newTracker
	s.trackerRegistered = true

	nlog.Core().Debug("sing-box started", "users", len(users))
	return nil
}

// recycleOldBox gracefully shuts down a previous sing-box instance in the
// background. It closes listen sockets first, waits for connections to drain,
// then hard-closes. This avoids blocking the new instance's startup.
func recycleOldBox(oldBox *box.Box, oldCancel context.CancelFunc, oldCtx context.Context, oldTracker *ConnTracker) {
	// Step 1: close listen sockets so no new connections arrive on old ports.
	if im := service.FromContext[adapter.InboundManager](oldCtx); im != nil {
		_ = im.Close()
	}

	// Step 2: drain in-flight connections (best-effort).
	if oldTracker != nil {
		deadline := time.Now().Add(drainTimeout)
		for time.Now().Before(deadline) {
			if oldTracker.ActiveCount() == 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// Step 3: hard-close everything.
	oldBox.Close()
	if oldCancel != nil {
		oldCancel()
	}
	nlog.Core().Debug("sing-box: old instance recycled")
}

// Reload hot-swaps the inbound users and routing rules without restarting the box.
// Routes, outbounds, and the connTracker stay alive so in-flight connections
// continue to be tracked correctly.
func (s *SingBox) Reload(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return fmt.Errorf("not running")
	}
	if len(users) == 0 {
		return fmt.Errorf("cannot reload sing-box with empty user list")
	}

	cfgMap := buildConfig(s.cfg, nodeConfig, users, tls)
	data, err := json.Marshal(cfgMap)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	opts, err := singJSON.UnmarshalExtendedContext[option.Options](s.ctx, data)
	if err != nil {
		return fmt.Errorf("parse options: %w", err)
	}

	im := service.FromContext[adapter.InboundManager](s.ctx)
	if im == nil {
		return fmt.Errorf("inbound manager not available")
	}

	router := service.FromContext[adapter.Router](s.ctx)
	if router == nil {
		return fmt.Errorf("router not available")
	}

	// 出站与端点管理器不会在 Reload 中更新，必须在修改路由或入站前拒绝变更。
	if s.nodeConfig != nil {
		oldConfig := buildConfig(s.cfg, s.nodeConfig, s.users, s.tls)
		if !reflect.DeepEqual(oldConfig["outbounds"], cfgMap["outbounds"]) ||
			!reflect.DeepEqual(oldConfig["endpoints"], cfgMap["endpoints"]) {
			return fmt.Errorf("outbound configuration changed: restart required")
		}
	}

	if err := router.UpdateRules(opts.Route.Rules, opts.Route.RuleSet); err != nil {
		return fmt.Errorf("reload routing rules: %w", err)
	}
	nlog.Core().Debug("sing-box routing reloaded")

	nopFactory := singLog.NewNOPFactory()

	// Configuration hash check for inbound reconstruction: exclude users and
	// route/outbound fields so user-only or route-only reloads use UpdatableInbound
	// hot-swap instead of tearing down active listeners.
	tlsChanged := !bytes.Equal(s.tls.CertPEM, tls.CertPEM) || !bytes.Equal(s.tls.KeyPEM, tls.KeyPEM)
	configChanged := tlsChanged || s.nodeConfig == nil || inboundConfigHash(nodeConfig) != inboundConfigHash(s.nodeConfig)

	for _, inb := range opts.Inbounds {
		tag := inb.Tag
		if !configChanged {
			if existing, ok := im.Get(tag); ok && existing.Type() == inb.Type {
				// 只有实际调用了匹配的更新接口才可视为成功。
				err := fmt.Errorf("inbound update interface or options mismatch: %T / %T", existing, inb.Options)
				switch v := existing.(type) {
				case adapter.UpdatableInbound[option.VMessUser]:
					if opts, ok := inb.Options.(*option.VMessInboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableInbound[option.VLESSUser]:
					if opts, ok := inb.Options.(*option.VLESSInboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableInbound[option.TrojanUser]:
					if opts, ok := inb.Options.(*option.TrojanInboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableInbound[option.Hysteria2User]:
					if opts, ok := inb.Options.(*option.Hysteria2InboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableShadowsocksInbound:
					if opts, ok := inb.Options.(*option.ShadowsocksInboundOptions); ok {
						err = v.UpdateUsersByOptions(opts.Users)
					}
				case adapter.UpdatableInbound[option.TUICUser]:
					if opts, ok := inb.Options.(*option.TUICInboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableInbound[option.AnyTLSUser]:
					if opts, ok := inb.Options.(*option.AnyTLSInboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableInbound[option.MieruUser]:
					if opts, ok := inb.Options.(*option.MieruInboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableInbound[auth.User]:
					switch opts := inb.Options.(type) {
					case *option.NaiveInboundOptions:
						err = v.UpdateUsers(opts.Users)
					case *option.SocksInboundOptions:
						err = v.UpdateUsers(opts.Users)
					case *option.HTTPMixedInboundOptions:
						err = v.UpdateUsers(opts.Users)
					}
				}
				if err == nil {
					continue
				}
				nlog.Core().Warn("incremental update failed, falling back to recreate", "tag", tag, "error", err)
			}
		}

		// Config mismatch or incremental update failure: Reconstruct Inbound.
		// Remove the existing inbound first so im.Create() can bind the same port.
		// If the protocol changed, remove the previous protocol's inbound tag too.
		if s.nodeConfig != nil {
			if oldTag := s.nodeConfig.Protocol + "-in"; oldTag != tag {
				_ = im.Remove(oldTag)
			}
		}
		_ = im.Remove(tag) // ignore error when tag doesn't exist yet
		logger := nopFactory.NewLogger(fmt.Sprintf("inbound/%s[%s]", inb.Type, tag))
		if err := im.Create(s.ctx, router, logger, tag, inb.Type, inb.Options); err != nil {
			// The old inbound was already removed above; tear down the deaf box
			// so IsRunning() never falsely reports healthy with zero listeners.
			s.stop()
			return fmt.Errorf("recreate inbound %s: %w", tag, err)
		}
	}

	// Trackers remain registered on the Router (which survives ReloadUsers).
	// Only update the user map — do NOT re-register or traffic is double-counted.
	if s.connTracker != nil {
		s.connTracker.SetUserMap(buildUserMap(users))
	}

	nlog.Core().Debug("sing-box reloaded", "users", len(users))
	s.users = users
	s.nodeConfig = nodeConfig
	s.tls = tls
	return nil
}

// registerTracker wires the ConnTracker to the current Router exactly once.
// The ConnTracker handles both byte counting and optional rate limiting
// in a single wrapper, so no additional trackers are needed.
func (s *SingBox) registerTracker(ctx context.Context) {
	if s.trackerRegistered {
		return
	}
	router := service.FromContext[adapter.Router](ctx)
	if router == nil {
		return
	}
	if s.connTracker != nil {
		router.AppendTracker(s.connTracker)
	}
	s.trackerRegistered = true
}

func (s *SingBox) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stop()
}

func (s *SingBox) stop() {
	if s.box == nil {
		return
	}

	if s.cancel != nil {
		// Step 1: close all listen sockets so no new connections are accepted.
		// im.Close() sets m.started=false so the subsequent box.Close() call is a no-op
		// for inbounds (avoids double-close), but box.Close() still tears down routers
		// and outbounds.
		if im := service.FromContext[adapter.InboundManager](s.ctx); im != nil {
			_ = im.Close()
		}

		// Step 2: wait for in-flight connections to drain naturally (best-effort).
		if s.connTracker != nil {
			deadline := time.Now().Add(drainTimeout)
			for time.Now().Before(deadline) {
				if s.connTracker.ActiveCount() == 0 {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
		}

		// Step 3: hard-close everything that is still open.
		s.box.Close()
		s.cancel()
		s.cancel = nil
		s.connTracker = nil
	}
	s.box = nil
	s.ctx = nil
	s.trackerRegistered = false
}

// inboundConfigHash hashes only inbound-affecting fields of NodeSpec (excluding
// users, routes, and outbounds) so Reload can distinguish inbound reconstruction
// from non-disruptive user/route hot-swaps.
func inboundConfigHash(nc *model.NodeSpec) string {
	if nc == nil {
		return ""
	}
	cp := *nc
	cp.Routes = nil
	cp.CustomRoutes = nil
	cp.CustomRouteRules = nil
	cp.CustomOutbounds = nil
	return kernel.ComputeHash(&cp, nil)
}

func (s *SingBox) IsRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.box != nil
}

// connTrackerSafe returns the connTracker when the kernel is running.
func (s *SingBox) connTrackerSafe() *ConnTracker {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.box == nil {
		return nil
	}
	return s.connTracker
}

// SetSpeedLimitFunc configures per-user bandwidth throttling.
func (s *SingBox) SetSpeedLimitFunc(fn func(uuid string) *rate.Limiter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.speedLimitFunc = fn
	if s.connTracker != nil {
		s.connTracker.SetSpeedLimitFunc(fn)
	}
}

// SetDeviceLimitFunc configures per-user device limit gate-keeping.
// Connections exceeding the limit are rejected at connect time.
func (s *SingBox) SetDeviceLimitFunc(fn func(uuid string) (int, bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deviceLimitFunc = fn
	if s.connTracker != nil {
		s.connTracker.SetDeviceLimitFunc(fn)
	}
}

// UpdateGlobalDevices updates the global device state from panel (for multi-node).
func (s *SingBox) UpdateGlobalDevices(users map[int][]string) {
	copied := make(map[int][]string, len(users))
	for uid, ips := range users {
		dup := make([]string, len(ips))
		copy(dup, ips)
		copied[uid] = dup
	}
	s.mu.Lock()
	s.globalDevices = copied
	s.globalDevicesAt = time.Now()
	ct := s.connTracker
	s.mu.Unlock()
	if ct != nil {
		ct.UpdateGlobalDevices(copied)
	}
}

// ClearGlobalDevices clears the global device state (on WS disconnect).
func (s *SingBox) ClearGlobalDevices() {
	s.mu.Lock()
	s.globalDevices = nil
	s.globalDevicesAt = time.Time{}
	ct := s.connTracker
	s.mu.Unlock()
	if ct != nil {
		ct.ClearGlobalDevices()
	}
}

// ─── User management (non-disruptive) ───────────────────────────────────────

// AddUsers hot-swaps users into running inbounds. Zero connection disruption.
func (s *SingBox) AddUsers(users []model.UserSpec) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return 0, fmt.Errorf("not running")
	}

	existing := make(map[int]int, len(s.users))
	merged := make([]model.UserSpec, len(s.users))
	copy(merged, s.users)
	for i, u := range merged {
		existing[u.ID] = i
	}
	var toAdd []model.UserSpec
	for _, u := range users {
		if idx, dup := existing[u.ID]; dup {
			if merged[idx].UUID != u.UUID {
				return 0, fmt.Errorf("user %d UUID changed; use UpdateUsers", u.ID)
			}
			merged[idx] = u // refresh properties (e.g. speed/device limits)
		} else {
			toAdd = append(toAdd, u)
			existing[u.ID] = len(merged)
			merged = append(merged, u)
		}
	}
	if len(toAdd) == 0 {
		s.users = merged
		if s.connTracker != nil {
			s.connTracker.RefreshSpeedLimiters()
		}
		return 0, nil
	}

	if err := s.reloadInboundsLocked(merged); err != nil {
		return 0, err
	}
	s.users = merged
	if s.connTracker != nil {
		s.connTracker.SetUserMap(buildUserMap(merged))
	}
	return len(toAdd), nil
}

// RemoveUsers hot-swaps users out of running inbounds and terminates active
// connections of removed users. Zero connection disruption for remaining users.
func (s *SingBox) RemoveUsers(users []model.UserSpec) (int, error) {
	s.mu.Lock()
	if s.box == nil {
		s.mu.Unlock()
		return 0, fmt.Errorf("not running")
	}

	removeSet := make(map[int]struct{}, len(users))
	for _, u := range users {
		removeSet[u.ID] = struct{}{}
	}
	var kept []model.UserSpec
	var removedUUIDs []string
	for _, u := range s.users {
		if _, rm := removeSet[u.ID]; rm {
			removedUUIDs = append(removedUUIDs, u.UUID)
		} else {
			kept = append(kept, u)
		}
	}
	if len(removedUUIDs) == 0 {
		s.mu.Unlock()
		return 0, nil
	}
	if len(kept) == 0 {
		ct := s.connTracker
		s.users = nil
		s.stop()
		s.mu.Unlock()
		if ct != nil {
			for _, uuid := range removedUUIDs {
				ct.CloseByUUID(uuid)
			}
		}
		return len(removedUUIDs), nil
	}

	if err := s.reloadInboundsLocked(kept); err != nil {
		s.mu.Unlock()
		return 0, err
	}
	s.users = kept
	ct := s.connTracker
	if ct != nil {
		ct.SetUserMap(buildUserMap(kept))
	}
	s.mu.Unlock()

	if ct != nil {
		for _, uuid := range removedUUIDs {
			ct.CloseByUUID(uuid)
		}
	}
	return len(removedUUIDs), nil
}

// UpdateUsers replaces the entire user set atomically via hot-swap and
// terminates active connections of removed or UUID-rotated users.
func (s *SingBox) UpdateUsers(users []model.UserSpec) (added, removed int, err error) {
	s.mu.Lock()
	if s.box == nil {
		s.mu.Unlock()
		return 0, 0, fmt.Errorf("not running")
	}

	toAdd, toRemove := kernel.UserDiff(s.users, users)
	added, removed = len(toAdd), len(toRemove)

	if len(users) == 0 {
		ct := s.connTracker
		s.users = nil
		s.stop()
		s.mu.Unlock()
		if ct != nil {
			for _, u := range toRemove {
				ct.CloseByUUID(u.UUID)
			}
		}
		return added, removed, nil
	}

	if added == 0 && removed == 0 {
		// Only limits may have changed — update tracker map.
		if s.connTracker != nil {
			s.connTracker.SetUserMap(buildUserMap(users))
		}
		s.users = users
		s.mu.Unlock()
		return 0, 0, nil
	}

	if err = s.reloadInboundsLocked(users); err != nil {
		s.mu.Unlock()
		return 0, 0, err
	}
	s.users = users
	ct := s.connTracker
	if ct != nil {
		ct.SetUserMap(buildUserMap(users))
	}
	s.mu.Unlock()

	if ct != nil {
		for _, u := range toRemove {
			ct.CloseByUUID(u.UUID)
		}
	}
	return
}

// SetLogLevel updates the kernel log level used on subsequent Start/Reload.
func (s *SingBox) SetLogLevel(level string) {
	s.mu.Lock()
	s.cfg.LogLevel = level
	s.mu.Unlock()
}

// reloadInboundsLocked hot-swaps inbound users using UpdatableInbound.
// Must be called with s.mu held.
func (s *SingBox) reloadInboundsLocked(users []model.UserSpec) error {
	cfgMap := buildConfig(s.cfg, s.nodeConfig, users, s.tls)
	data, err := json.Marshal(cfgMap)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	opts, err := singJSON.UnmarshalExtendedContext[option.Options](s.ctx, data)
	if err != nil {
		return fmt.Errorf("parse options: %w", err)
	}

	im := service.FromContext[adapter.InboundManager](s.ctx)
	if im == nil {
		return fmt.Errorf("inbound manager not available")
	}

	router := service.FromContext[adapter.Router](s.ctx)
	if router == nil {
		return fmt.Errorf("router not available")
	}

	nopFactory := singLog.NewNOPFactory()

	for _, inb := range opts.Inbounds {
		tag := inb.Tag
		if existing, ok := im.Get(tag); ok && existing.Type() == inb.Type {
			// 未匹配接口或选项时保留错误，回退到重建入站。
			err := fmt.Errorf("inbound update interface or options mismatch: %T / %T", existing, inb.Options)
			switch v := existing.(type) {
			case adapter.UpdatableInbound[option.VMessUser]:
				if opts, ok := inb.Options.(*option.VMessInboundOptions); ok {
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableInbound[option.VLESSUser]:
				if opts, ok := inb.Options.(*option.VLESSInboundOptions); ok {
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableInbound[option.TrojanUser]:
				if opts, ok := inb.Options.(*option.TrojanInboundOptions); ok {
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableInbound[option.Hysteria2User]:
				if opts, ok := inb.Options.(*option.Hysteria2InboundOptions); ok {
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableShadowsocksInbound:
				if opts, ok := inb.Options.(*option.ShadowsocksInboundOptions); ok {
					err = v.UpdateUsersByOptions(opts.Users)
				}
			case adapter.UpdatableInbound[option.TUICUser]:
				if opts, ok := inb.Options.(*option.TUICInboundOptions); ok {
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableInbound[option.AnyTLSUser]:
				if opts, ok := inb.Options.(*option.AnyTLSInboundOptions); ok {
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableInbound[option.MieruUser]:
				if opts, ok := inb.Options.(*option.MieruInboundOptions); ok {
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableInbound[auth.User]:
				switch opts := inb.Options.(type) {
				case *option.NaiveInboundOptions:
					err = v.UpdateUsers(opts.Users)
				case *option.SocksInboundOptions:
					err = v.UpdateUsers(opts.Users)
				case *option.HTTPMixedInboundOptions:
					err = v.UpdateUsers(opts.Users)
				}
			}
			if err == nil {
				continue
			}
			nlog.Core().Warn("incremental update failed, recreating inbound", "tag", tag, "error", err)
		}

		_ = im.Remove(tag)
		logger := nopFactory.NewLogger(fmt.Sprintf("inbound/%s[%s]", inb.Type, tag))
		if err := im.Create(s.ctx, router, logger, tag, inb.Type, inb.Options); err != nil {
			s.stop()
			return fmt.Errorf("recreate inbound %s: %w", tag, err)
		}
	}

	if s.connTracker != nil {
		s.connTracker.SetUserMap(buildUserMap(users))
	}

	nlog.Core().Debug("sing-box users hot-swapped", "users", len(users))
	return nil
}

// ─── Observability ──────────────────────────────────────────────────────────
func (s *SingBox) GetUserTraffic(_ context.Context) (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int, err error) {
	ct := s.connTrackerSafe()
	if ct == nil {
		return nil, nil, 0, nil
	}
	traffic, aliveIPs, connCount = ct.GetUserTraffic()
	return traffic, aliveIPs, connCount, nil
}

// CloseConnection force-closes a specific connection by its ID.
func (s *SingBox) CloseConnection(_ context.Context, connID string) error {
	ct := s.connTrackerSafe()
	if ct == nil {
		return fmt.Errorf("not running")
	}
	if !ct.CloseByID(connID) {
		nlog.Core().Debug("CloseConnection: connection not found (already closed?)", "id", connID)
	}
	return nil
}

// CloseUserConnections terminates all connections for a user UUID.
func (s *SingBox) CloseUserConnections(_ context.Context, uuid string) error {
	ct := s.connTrackerSafe()
	if ct == nil {
		return nil
	}
	ct.CloseByUUID(uuid)
	return nil
}

// buildUserMap creates a UUID→userID mapping used by ConnTracker to attribute
// connections to the correct user. All sing-box protocols use the user's UUID
// as the inbound name/username, so this covers every protocol.
func buildUserMap(users []model.UserSpec) map[string]int {
	m := make(map[string]int, len(users))
	for _, u := range users {
		m[u.UUID] = u.ID
	}
	return m
}
