package xray

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	xrayCore "github.com/xtls/xray-core/core"
	featurebandwidth "github.com/xtls/xray-core/features/bandwidth"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf/serial"
	xrayProxy "github.com/xtls/xray-core/proxy"
	hysteriaAccount "github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	ss2022 "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vmess"
	"golang.org/x/time/rate"

	_ "github.com/xtls/xray-core/main/distro/all"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/kernel/geodata"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

const (
	// drainTimeout is how long Stop waits for in-flight connections to finish
	// before hard-killing the instance. Skipped during hot-reload for speed.
	drainTimeout = 5 * time.Second
	// startTimeout caps how long instance.Start() may block.
	startTimeout = 30 * time.Second
)

// Xray implements kernel.Kernel by embedding xray-core as a Go library.
//
// Lifecycle:  Start  →  running  →  Stop / Reload
//
// Lock discipline:
//   - mu is held only for brief field swaps (microseconds).
//   - instance.Start() and instance.Close() run OUTSIDE the lock.
//   - running (atomic) gates fast-path checks in IsRunning / GetConnections.
type Xray struct {
	cfg config.KernelConfig

	// lifecycleMu serializes Start/Stop/Reload/user mutations so lifecycle
	// transitions never interleave.
	lifecycleMu sync.Mutex
	// bandwidthMu serializes updateBandwidthLimits read-apply-store sequences.
	bandwidthMu sync.Mutex

	// mu protects instance, limitDispatcher, users, protocol, inboundTag,
	// lastKernelHash, cumTraffic, bandwidthKeys, and speedFnGen. Never held during slow I/O.
	mu              sync.Mutex
	instance        *xrayCore.Instance
	limitDispatcher *LimitDispatcher
	users           []model.UserSpec
	nodeConfig      *model.NodeSpec
	tls             kernel.TLSCert
	protocol        string
	inboundTag      string
	lastKernelHash      string
	cumTraffic          map[int][2]int64
	pendingDrainTraffic bool
	bandwidthKeys       map[string]struct{}
	speedLimitFunc  func(string) *rate.Limiter
	speedFnGen      uint64
	globalDevices   map[int][]string
	globalDevicesAt time.Time

	// running is set after a successful Start and cleared before shutdown.
	// Atomic so IsRunning / GetConnections never block.
	running atomic.Bool
}

func New(cfg config.KernelConfig) *Xray {
	return &Xray{
		cfg:        cfg,
		cumTraffic: make(map[int][2]int64),
	}
}

func (x *Xray) Name() string { return "xray" }

func (x *Xray) Capabilities() kernel.Capabilities {
	return kernel.Capabilities{
		PerUserSpeedLimit:    true,
		DeviceLimit:          true,
		BuiltInTrafficStats:  true,
		AliveIPTracking:      true,
		ForceCloseConnection: false,
		ForceCloseUser:       false,
	}
}

func (x *Xray) Protocols() []string {
	return []string{
		"vmess", "vless", "trojan", "shadowsocks",
		"hysteria", "hysteria2", "socks", "http",
	}
}

// ─── Lifecycle ──────────────────────────────────────────────────────────────

// Start builds a new xray-core instance and atomically replaces the old
// one. The method is organised in five non-overlapping phases so that the
// kernel mutex is never held during slow operations (Start / Close).
// Crucially, the old instance stays alive until the new one is confirmed
// running — if StartNew fails, the old instance is untouched.
//
//	Phase 1 – Build:      generate protobuf config  (no lock, pure computation)
//	Phase 2 – Create:     xrayCore.New + capture LD (brief global lock)
//	Phase 3 – StartNew:   instance.Start            (no lock, potentially slow)
//	Phase 4 – Swap:       store new, extract old     (brief kernel lock)
//	Phase 5 – RecycleOld: close old in background    (non-blocking)
func (x *Xray) Start(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	x.lifecycleMu.Lock()
	defer x.lifecycleMu.Unlock()
	return x.startLocked(nodeConfig, users, tls, true)
}

func (x *Xray) startLocked(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert, resetTraffic bool) error {
	if len(users) == 0 {
		return fmt.Errorf("cannot start xray with empty user list")
	}

	// ── Phase 1: Build config (snapshot x.cfg under lock to avoid race with SetLogLevel) ──
	x.mu.Lock()
	cfg := x.cfg
	x.mu.Unlock()

	assetDir := x.ensureGeoData(cfg, nodeConfig)

	data, err := marshalConfig(cfg, nodeConfig, users, tls)
	if err != nil {
		return err
	}

	pbConfig, err := serial.LoadJSONConfig(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("parse xray config: %w", err)
	}

	// ── Phase 2: Create instance (global lock for LD capture) ───────────
	xrayCreationMu.Lock()
	if assetDir != "" {
		xrayAssetEnvMu.Lock()
		_ = os.Setenv("XRAY_LOCATION_ASSET", assetDir)
		xrayAssetEnvMu.Unlock()
	}
	inst, err := xrayCore.New(pbConfig)
	ld := globalLimitDispatcher.Load()
	xrayCreationMu.Unlock()
	if err != nil {
		return fmt.Errorf("create xray: %w", err)
	}

	x.mu.Lock()
	var freshGlobal map[int][]string
	if x.globalDevices != nil && time.Since(x.globalDevicesAt) <= 60*time.Second {
		freshGlobal = x.globalDevices
	}
	speedFn := x.speedLimitFunc
	speedGen := x.speedFnGen
	x.mu.Unlock()

	// Configure dispatcher limits and bandwidth manager BEFORE instance.Start()
	// so the very first accepted connection is already rate- and device-limited.
	if ld != nil {
		if freshGlobal != nil {
			ld.UpdateGlobalDevices(freshGlobal)
		}
		applyDispatcherLimits(ld, users)
	}
	activeBWKeys := applyBandwidthLimitsToInstance(inst, users, speedFn, nil)

	// Detach old instance under x.mu before closing its listeners so IsRunning()
	// never reports true for an instance whose listeners are already dead.
	// For internal restarts (resetTraffic == false), drain old stats into
	// cumTraffic before detaching so cumulative counters stay monotonic.
	x.mu.Lock()
	old := x.instance
	oldLD := x.limitDispatcher
	if !resetTraffic && old != nil {
		_, _ = x.aggregateStats()
		x.pendingDrainTraffic = true
	}
	if resetTraffic && !x.pendingDrainTraffic {
		x.cumTraffic = make(map[int][2]int64)
	}
	x.instance = nil
	x.limitDispatcher = nil
	x.bandwidthKeys = nil
	x.lastKernelHash = ""
	x.running.Store(false)
	x.mu.Unlock()

	if old != nil {
		closeInboundListeners(old)
	}

	// ── Phase 3: Start new (no lock, potentially slow) ──────────────────
	if err := startWithTimeout(inst, startTimeout); err != nil {
		closeOld(old, oldLD)
		return err
	}

	// ── Phase 4: Swap old → new (brief kernel lock) ─────────────────────
	x.mu.Lock()
	x.instance = inst
	x.limitDispatcher = ld
	x.users = users
	x.nodeConfig = nodeConfig
	x.tls = tls
	x.protocol = nodeConfig.Protocol
	x.inboundTag = nodeConfig.Protocol + "-in"
	x.bandwidthKeys = activeBWKeys
	x.lastKernelHash = kernel.ComputeHash(nodeConfig, users)
	x.pendingDrainTraffic = false
	speedChanged := x.speedFnGen != speedGen
	x.running.Store(true)
	x.mu.Unlock()

	if speedChanged {
		x.updateBandwidthLimits(users)
	}

	// ── Phase 5: Recycle old (background, non-blocking) ─────────────────
	closeOld(old, oldLD)

	nlog.Core().Info("xray started",
		"users", len(users),
		"protocol", nodeConfig.Protocol,
	)
	return nil
}

// Reload updates dispatcher limits and handles configuration changes.
// Since Xray does not support granular inbound reconstruction without an
// instance restart for most transport/TLS settings, it triggers a full restart
// if any kernel-affecting fields (hash mismatch) have changed.
func (x *Xray) Reload(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	if len(users) == 0 {
		return fmt.Errorf("cannot reload xray with empty user list")
	}

	x.lifecycleMu.Lock()
	defer x.lifecycleMu.Unlock()

	newHash := kernel.ComputeHash(nodeConfig, users)

	x.mu.Lock()
	same := x.instance != nil && x.lastKernelHash == newHash && tlsEqual(x.tls, tls)
	if same {
		x.users = users
		x.mu.Unlock()
		x.updateDispatcherLimits(users)
		x.updateBandwidthLimits(users)
		nlog.Core().Debug("xray: limits updated, kernel configuration unchanged")
		return nil
	}
	x.mu.Unlock()

	nlog.Core().Info("xray: configuration changed, performing full restart")
	return x.startLocked(nodeConfig, users, tls, false)
}

// Stop gracefully shuts down the kernel, closing listeners first, draining
// active connections briefly, and synchronously closing the xray instance so
// bound ports are released before Stop returns.
func (x *Xray) Stop() {
	x.lifecycleMu.Lock()
	defer x.lifecycleMu.Unlock()
	x.stopLocked()
}

func (x *Xray) stopLocked() {
	x.running.Store(false)

	x.mu.Lock()
	inst := x.instance
	ld := x.limitDispatcher
	x.instance = nil
	x.limitDispatcher = nil
	x.bandwidthKeys = nil
	x.lastKernelHash = ""
	x.pendingDrainTraffic = false
	x.mu.Unlock()

	if inst == nil {
		return
	}
	closeInboundListeners(inst)
	if ld != nil {
		drainConns(ld, drainTimeout)
	}
	_ = inst.Close()
	if ld != nil {
		ld.ResetConns()
	}
}

// SetLogLevel updates the kernel log level used on subsequent Start/Reload.
func (x *Xray) SetLogLevel(level string) {
	x.mu.Lock()
	x.cfg.LogLevel = level
	x.mu.Unlock()
}

func (x *Xray) IsRunning() bool { return x.running.Load() }

func tlsEqual(a, b kernel.TLSCert) bool {
	return bytes.Equal(a.CertPEM, b.CertPEM) && bytes.Equal(a.KeyPEM, b.KeyPEM)
}

// ─── Observability ──────────────────────────────────────────────────────────

// GetUserTraffic returns per-user cumulative traffic from xray's built-in
// stats pipeline and connection state from the admission dispatcher when
// available. The dispatcher intentionally no longer wraps transport links,
// so traffic accounting must come from xray-core itself.
func (x *Xray) GetUserTraffic(_ context.Context) (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int, err error) {
	if !x.running.Load() {
		return nil, nil, 0, nil
	}

	x.mu.Lock()
	ld := x.limitDispatcher
	traffic, err = x.aggregateStats()
	x.mu.Unlock()
	if err != nil {
		return nil, nil, 0, err
	}

	if ld != nil {
		aliveIPs, connCount = ld.GetConnectionState()
	}
	return traffic, aliveIPs, connCount, nil
}

func (x *Xray) CloseConnection(_ context.Context, _ string) error {
	// No-op: xray doesn't support force-closing individual connections.
	// User removal goes through RemoveUsers which removes the inbound user.
	return nil
}

func (x *Xray) CloseUserConnections(_ context.Context, _ string) error {
	// No-op: handled by RemoveUsers at the xray core level.
	return nil
}

// SetSpeedLimitFunc wires xray's patched bandwidth feature to the shared
// per-user limiter callback used by the service layer. Unlike the old no-op
// behavior, xray now consumes this callback to support dynamic speed updates.
func (x *Xray) SetSpeedLimitFunc(fn func(string) *rate.Limiter) {
	x.mu.Lock()
	x.speedLimitFunc = fn
	x.speedFnGen++
	x.mu.Unlock()
	x.updateBandwidthLimits(nil)
}

// SetDeviceLimitFunc is a no-op for xray — device limits are already
// gate-kept by LimitDispatcher.checkDeviceLimit at Dispatch time.
func (x *Xray) SetDeviceLimitFunc(_ func(string) (int, bool)) {}

// UpdateGlobalDevices updates the global device state from panel (for multi-node).
func (x *Xray) UpdateGlobalDevices(users map[int][]string) {
	copied := make(map[int][]string, len(users))
	for uid, ips := range users {
		dup := make([]string, len(ips))
		copy(dup, ips)
		copied[uid] = dup
	}
	x.mu.Lock()
	x.globalDevices = copied
	x.globalDevicesAt = time.Now()
	ld := x.limitDispatcher
	x.mu.Unlock()
	if ld != nil {
		ld.UpdateGlobalDevices(copied)
	}
}

// ClearGlobalDevices clears the global device state (on WS disconnect).
func (x *Xray) ClearGlobalDevices() {
	x.mu.Lock()
	x.globalDevices = nil
	x.globalDevicesAt = time.Time{}
	ld := x.limitDispatcher
	x.mu.Unlock()
	if ld != nil {
		ld.ClearGlobalDevices()
	}
}

// ─── User management (non-disruptive where possible) ────────────────────────

// AddUsers adds new users to the running kernel via xray's UserManager API.
// For protocols that support UserManager (vmess, vless, trojan, shadowsocks),
// this is truly hitless — no restart, no connection disruption.
// For unsupported protocols (socks, http), falls back to full restart.
//
// Delta "add" events also carry property updates (speed/device limits) for
// existing users, so this method always merges properties and refreshes the
// dispatcher limits — even when no brand-new users need to be added.
func (x *Xray) AddUsers(users []model.UserSpec) (int, error) {
	x.lifecycleMu.Lock()
	defer x.lifecycleMu.Unlock()

	x.mu.Lock()
	if x.instance == nil {
		x.mu.Unlock()
		return 0, fmt.Errorf("not running")
	}

	// Merge: overwrite existing users' properties, collect truly new ones.
	userMap := make(map[int]model.UserSpec, len(x.users))
	for _, u := range x.users {
		userMap[u.ID] = u
	}
	var toAdd []model.UserSpec
	for _, u := range users {
		if old, exists := userMap[u.ID]; !exists {
			toAdd = append(toAdd, u)
		} else if old.UUID != u.UUID {
			x.mu.Unlock()
			return 0, fmt.Errorf("user %d UUID changed; use UpdateUsers", u.ID)
		}
		userMap[u.ID] = u // always overwrite properties
	}
	merged := make([]model.UserSpec, 0, len(userMap))
	for _, u := range userMap {
		merged = append(merged, u)
	}

	if len(toAdd) == 0 {
		// No new kernel users, but properties (limits) may have changed.
		x.users = merged
		x.mu.Unlock()
		x.updateDispatcherLimits(merged)
		x.updateBandwidthLimits(merged)
		return 0, nil
	}

	um, err := x.getUserManager()
	if err != nil {
		// Protocol doesn't support UserManager → full internal restart (preserve traffic)
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		nlog.Core().Debug("xray: AddUsers fallback to restart", "reason", err)
		if err := x.startLocked(nc, merged, t, false); err != nil {
			return 0, err
		}
		return len(toAdd), nil
	}

	proto := x.protocol
	nc := x.nodeConfig
	x.mu.Unlock()

	accounts := make([]*protocol.MemoryUser, 0, len(toAdd))
	for _, u := range toAdd {
		account, err := toMemoryUser(proto, nc, u)
		if err != nil {
			return 0, fmt.Errorf("build user %d: %w", u.ID, err)
		}
		accounts = append(accounts, account)
	}
	added, _, err := applyUserDiff(um, nil, accounts)
	if err != nil {
		x.stopLocked()
		return added, err
	}

	// Update bookkeeping with full merged list (new users + updated properties).
	x.mu.Lock()
	x.users = merged
	x.lastKernelHash = kernel.ComputeHash(x.nodeConfig, merged)
	x.mu.Unlock()
	x.updateDispatcherLimits(merged)
	x.updateBandwidthLimits(merged)

	nlog.Core().Info("xray: users added via UserManager", "added", added, "total", len(merged))
	return added, nil
}

// RemoveUsers removes users from the running kernel via xray's UserManager API.
// Truly hitless for supported protocols — remaining connections unaffected.
func (x *Xray) RemoveUsers(users []model.UserSpec) (int, error) {
	x.lifecycleMu.Lock()
	defer x.lifecycleMu.Unlock()

	x.mu.Lock()
	if x.instance == nil {
		x.mu.Unlock()
		return 0, fmt.Errorf("not running")
	}
	removeSet := make(map[int]struct{}, len(users))
	for _, u := range users {
		removeSet[u.ID] = struct{}{}
	}
	var kept, toRemove []model.UserSpec
	removed := 0
	for _, u := range x.users {
		if _, rm := removeSet[u.ID]; rm {
			removed++
			toRemove = append(toRemove, u)
		} else {
			kept = append(kept, u)
		}
	}
	if removed == 0 {
		x.mu.Unlock()
		return 0, nil
	}

	// Drain final traffic for departing users into x.cumTraffic before removing them.
	_, _ = x.aggregateStats()

	if len(kept) == 0 {
		x.users = nil
		x.lastKernelHash = ""
		x.mu.Unlock()
		x.stopLocked()
		return removed, nil
	}

	um, err := x.getUserManager()
	if err != nil {
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		nlog.Core().Debug("xray: RemoveUsers fallback to restart", "reason", err)
		if err := x.startLocked(nc, kept, t, false); err != nil {
			return 0, err
		}
		return removed, nil
	}
	x.mu.Unlock()

	_, actualRemoved, err := applyUserDiff(um, toRemove, nil)
	if err != nil {
		x.stopLocked()
		return actualRemoved, err
	}

	x.mu.Lock()
	x.users = kept
	x.lastKernelHash = kernel.ComputeHash(x.nodeConfig, kept)
	x.mu.Unlock()
	x.updateDispatcherLimits(kept)
	x.updateBandwidthLimits(kept)

	nlog.Core().Info("xray: users removed via UserManager", "removed", actualRemoved, "total", len(kept))
	return actualRemoved, nil
}

// UpdateUsers replaces the entire user set. If only speed/device limits
// changed, updates the dispatcher without restarting. Otherwise uses
// UserManager for hitless add/remove where supported.
func (x *Xray) UpdateUsers(users []model.UserSpec) (added, removed int, err error) {
	x.lifecycleMu.Lock()
	defer x.lifecycleMu.Unlock()

	x.mu.Lock()
	if x.instance == nil {
		x.mu.Unlock()
		return 0, 0, fmt.Errorf("not running")
	}
	toAdd, toRemove := kernel.UserDiff(x.users, users)
	added, removed = len(toAdd), len(toRemove)

	if len(users) == 0 {
		_, _ = x.aggregateStats()
		x.users = nil
		x.lastKernelHash = ""
		x.mu.Unlock()
		x.stopLocked()
		return added, removed, nil
	}

	if added == 0 && removed == 0 {
		// Only limits changed — update dispatcher without restart.
		x.users = users
		x.lastKernelHash = kernel.ComputeHash(x.nodeConfig, users)
		x.mu.Unlock()
		x.updateDispatcherLimits(users)
		x.updateBandwidthLimits(users)
		nlog.Core().Info("xray: limits updated, kernel unchanged")
		return 0, 0, nil
	}

	if removed > 0 {
		_, _ = x.aggregateStats()
	}

	um, umErr := x.getUserManager()
	if umErr != nil {
		// Protocol doesn't support UserManager → full internal restart (preserve traffic)
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		nlog.Core().Debug("xray: UpdateUsers fallback to restart", "reason", umErr)
		if err = x.startLocked(nc, users, t, false); err != nil {
			return 0, 0, err
		}
		return
	}

	proto := x.protocol
	nc := x.nodeConfig
	x.mu.Unlock()

	accounts := make([]*protocol.MemoryUser, 0, len(toAdd))
	for _, u := range toAdd {
		account, buildErr := toMemoryUser(proto, nc, u)
		if buildErr != nil {
			return 0, 0, fmt.Errorf("build user %d: %w", u.ID, buildErr)
		}
		accounts = append(accounts, account)
	}

	added, removed, err = applyUserDiff(um, toRemove, accounts)
	if err != nil {
		// The manager may have partially applied the diff; stop rather than
		// expose an instance with an unknown user set if recovery fails.
		x.stopLocked()
		return added, removed, err
	}

	x.mu.Lock()
	x.users = users
	x.lastKernelHash = kernel.ComputeHash(x.nodeConfig, users)
	x.mu.Unlock()
	x.updateDispatcherLimits(users)
	x.updateBandwidthLimits(users)

	nlog.Core().Info("xray: users updated via UserManager", "added", added, "removed", removed, "total", len(users))
	return
}

func applyUserDiff(um xrayProxy.UserManager, toRemove []model.UserSpec, accounts []*protocol.MemoryUser) (added, removed int, err error) {
	ctx := context.Background()
	for _, user := range toRemove {
		if err := um.RemoveUser(ctx, userEmail(user.ID)); err != nil {
			return added, removed, fmt.Errorf("remove user %d: %w", user.ID, err)
		}
		removed++
	}
	for _, account := range accounts {
		if err := um.AddUser(ctx, account); err != nil {
			return added, removed, fmt.Errorf("add user %s: %w", account.Email, err)
		}
		added++
	}
	return added, removed, nil
}

var _ kernel.Kernel = (*Xray)(nil)

// ─── Internal helpers ───────────────────────────────────────────────────────

// getUserManager extracts the UserManager from the running xray instance's
// inbound handler. Must be called with x.mu held.
// Returns error for protocols that don't support UserManager (socks, http).
func (x *Xray) getUserManager() (xrayProxy.UserManager, error) {
	if x.instance == nil {
		return nil, fmt.Errorf("instance is nil")
	}

	im := x.instance.GetFeature(inbound.ManagerType())
	if im == nil {
		return nil, fmt.Errorf("inbound manager not available")
	}
	inboundMgr, ok := im.(inbound.Manager)
	if !ok {
		return nil, fmt.Errorf("inbound manager type assertion failed")
	}

	handler, err := inboundMgr.GetHandler(context.Background(), x.inboundTag)
	if err != nil {
		return nil, fmt.Errorf("get handler %q: %w", x.inboundTag, err)
	}

	gi, ok := handler.(xrayProxy.GetInbound)
	if !ok {
		return nil, fmt.Errorf("handler does not implement GetInbound")
	}

	um, ok := gi.GetInbound().(xrayProxy.UserManager)
	if !ok {
		return nil, fmt.Errorf("protocol %q does not support UserManager", x.protocol)
	}

	return um, nil
}

// toMemoryUser converts a model.UserSpec into an xray protocol.MemoryUser for the
// given protocol. Each protocol needs a different Account type.
func toMemoryUser(proto string, nc *model.NodeSpec, u model.UserSpec) (*protocol.MemoryUser, error) {
	email := userEmail(u.ID)
	mu := &protocol.MemoryUser{Email: email, Level: 0}

	switch proto {
	case "vmess":
		id, err := uuid.ParseString(u.UUID)
		if err != nil {
			return nil, fmt.Errorf("parse vmess UUID: %w", err)
		}
		mu.Account = &vmess.MemoryAccount{
			ID:       protocol.NewID(id),
			Security: protocol.SecurityType_AUTO,
		}

	case "vless":
		id, err := uuid.ParseString(u.UUID)
		if err != nil {
			return nil, fmt.Errorf("parse vless UUID: %w", err)
		}
		account := &vless.MemoryAccount{
			ID:         protocol.NewID(id),
			Encryption: "none",
		}
		if nc.Flow != "" {
			account.Flow = nc.Flow
		}
		mu.Account = account

	case "trojan":
		mu.Account = &trojan.MemoryAccount{
			Password: u.UUID,
			Key:      trojanHexSha224(u.UUID),
		}

	case "shadowsocks":
		if ssCfg, isSS2022 := ss2022Methods[nc.Cipher]; isSS2022 {
			// Match buildShadowsocks key derivation: fixed-length raw bytes Base64-encoded.
			rawBuf := make([]byte, ssCfg.size)
			copy(rawBuf, u.UUID)
			mu.Account = &ss2022.MemoryAccount{Key: base64.StdEncoding.EncodeToString(rawBuf)}
		} else if strings.HasPrefix(nc.Cipher, "2022-blake3-") {
			mu.Account = &ss2022.MemoryAccount{Key: u.UUID}
		} else {
			// Traditional SS — build via getCipher path
			ct := parseCipherType(nc.Cipher)
			cipherObj, err := (&shadowsocks.Account{CipherType: ct, Password: u.UUID}).AsAccount()
			if err != nil {
				return nil, fmt.Errorf("build ss account: %w", err)
			}
			mu.Account = cipherObj
		}

	case "hysteria", "hysteria2":
		mu.Account = &hysteriaAccount.MemoryAccount{Auth: u.UUID}

	default:
		return nil, fmt.Errorf("protocol %q does not support MemoryUser", proto)
	}

	return mu, nil
}

// parseCipherType maps a cipher name string to the xray CipherType enum.
func parseCipherType(cipher string) shadowsocks.CipherType {
	switch cipher {
	case "aes-128-gcm":
		return shadowsocks.CipherType_AES_128_GCM
	case "aes-256-gcm":
		return shadowsocks.CipherType_AES_256_GCM
	case "chacha20-ietf-poly1305", "chacha20-poly1305":
		return shadowsocks.CipherType_CHACHA20_POLY1305
	case "xchacha20-ietf-poly1305", "xchacha20-poly1305":
		return shadowsocks.CipherType_XCHACHA20_POLY1305
	case "none", "plain":
		return shadowsocks.CipherType_NONE
	default:
		return shadowsocks.CipherType_AES_256_GCM
	}
}

// trojanHexSha224 computes the SHA-224 hex key used by trojan protocol.
func trojanHexSha224(password string) []byte {
	// Replicates the exact logic from xray-core/proxy/trojan/config.go hexSha224
	h := sha256.New224()
	h.Write([]byte(password))
	buf := make([]byte, 56)
	hexEncode(buf, h.Sum(nil))
	return buf
}

// hexEncode is a minimal hex encoder (avoids importing encoding/hex).
func hexEncode(dst, src []byte) {
	const hextable = "0123456789abcdef"
	for i, v := range src {
		dst[i*2] = hextable[v>>4]
		dst[i*2+1] = hextable[v&0x0f]
	}
}

var xrayAssetEnvMu sync.Mutex

// ensureGeoData 按最终生成的路由规则检查并下载所需的 Geo 数据库。
func (x *Xray) ensureGeoData(cfg config.KernelConfig, nc *model.NodeSpec) string {
	routing := buildRouting(nc.Routes, nc.CustomRouteRules, mergeRouteList(nc.CustomRoutes, cfg.CustomRoute))
	mergeCustomXray(M{"routing": routing}, cfg)
	rules, _ := routing["rules"].([]M)
	needIP, needSite := kernel.NeedsXrayGeoData(rules)
	if !needIP && !needSite {
		return ""
	}
	dir := strings.TrimSpace(cfg.GeoDataDir)
	if dir == "" {
		return ""
	}
	if err := geodata.Ensure(dir, needIP, needSite, "xray"); err != nil {
		nlog.Core().Warn("geo database unavailable", "error", err)
	}
	xrayCreationMu.Lock()
	xrayAssetEnvMu.Lock()
	_ = os.Setenv("XRAY_LOCATION_ASSET", dir)
	xrayAssetEnvMu.Unlock()
	xrayCreationMu.Unlock()
	return dir
}

// marshalConfig builds the xray JSON config and returns the raw bytes.
func marshalConfig(cfg config.KernelConfig, nc *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) ([]byte, error) {
	cfgMap := buildConfig(cfg, nc, users, tls)
	data, err := json.MarshalIndent(cfgMap, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	nlog.Core().Debug("xray config generated", "len", len(data))
	return data, nil
}

// startWithTimeout runs instance.Start() with a bounded deadline.
func startWithTimeout(inst *xrayCore.Instance, timeout time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- inst.Start() }()

	select {
	case err := <-done:
		if err != nil {
			_ = inst.Close()
			return fmt.Errorf("start xray: %w", err)
		}
		return nil
	case <-time.After(timeout):
		go func() { _ = inst.Close() }()
		return fmt.Errorf("start xray: timeout after %v", timeout)
	}
}

// closeInboundListeners closes all inbound handlers immediately so an old
// SO_REUSEPORT listener stops accepting new connections right away.
func closeInboundListeners(inst *xrayCore.Instance) {
	if inst == nil {
		return
	}
	if im, ok := inst.GetFeature(inbound.ManagerType()).(inbound.Manager); ok {
		_ = im.Close()
	}
}

// closeOld shuts down a previously running instance and its dispatcher.
// Inbound listeners are closed immediately to prevent SO_REUSEPORT from
// routing new connections to the stale instance, then in-flight connections
// drain briefly before closing the instance.
func closeOld(inst *xrayCore.Instance, ld *LimitDispatcher) {
	if inst == nil {
		return
	}
	closeInboundListeners(inst)
	go func() {
		if ld != nil {
			drainConns(ld, drainTimeout)
		}
		_ = inst.Close()
		if ld != nil {
			ld.ResetConns()
		}
		nlog.Core().Debug("xray: old instance recycled")
	}()
}

// drainConns waits up to timeout for the dispatcher's active connections to
// reach zero. Used only during graceful Stop, not during hot-reload.
func drainConns(ld *LimitDispatcher, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ld.connCount.Load() == 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// aggregateStats reads xray's built-in stats counters and returns per-user
// cumulative traffic. Must be called with x.mu held.
func (x *Xray) aggregateStats() (map[int][2]int64, error) {
	if x.instance == nil {
		return nil, nil
	}
	sm := x.instance.GetFeature(stats.ManagerType())
	if sm == nil {
		return nil, nil
	}
	mgr, ok := sm.(stats.Manager)
	if !ok {
		return nil, nil
	}

	if x.cumTraffic == nil {
		x.cumTraffic = make(map[int][2]int64)
	}

	drainPair := func(ident string) (int64, int64) {
		var up, down int64
		if c := mgr.GetCounter(fmt.Sprintf("user>>>%s>>>traffic>>>uplink", ident)); c != nil {
			up = c.Set(0)
		}
		if c := mgr.GetCounter(fmt.Sprintf("user>>>%s>>>traffic>>>downlink", ident)); c != nil {
			down = c.Set(0)
		}
		return up, down
	}

	for _, u := range x.users {
		email := userEmail(u.ID)
		dUp, dDown := drainPair(email)
		// Xray socks/http inbounds set inbound.User.Email = username (u.UUID).
		if u.UUID != "" && u.UUID != email {
			uUp, uDown := drainPair(u.UUID)
			dUp += uUp
			dDown += uDown
		}

		if dUp > 0 || dDown > 0 {
			cum := x.cumTraffic[u.ID]
			cum[0] += dUp
			cum[1] += dDown
			x.cumTraffic[u.ID] = cum
		}
	}

	traffic := make(map[int][2]int64, len(x.cumTraffic))
	for uid, cum := range x.cumTraffic {
		if cum[0] > 0 || cum[1] > 0 {
			traffic[uid] = cum
		}
	}
	return traffic, nil
}

// updateBandwidthLimits configures the patched xray-core bandwidth feature
// with per-user speed limits in bytes per second without resetting active limiters.
func (x *Xray) updateBandwidthLimits(users []model.UserSpec) {
	x.bandwidthMu.Lock()
	defer x.bandwidthMu.Unlock()

	x.mu.Lock()
	inst := x.instance
	fn := x.speedLimitFunc
	if users == nil {
		users = x.users
	}
	prevKeys := x.bandwidthKeys
	x.mu.Unlock()
	if inst == nil {
		return
	}

	activeKeys := applyBandwidthLimitsToInstance(inst, users, fn, prevKeys)

	x.mu.Lock()
	if x.instance == inst {
		x.bandwidthKeys = activeKeys
	}
	x.mu.Unlock()
}

func applyBandwidthLimitsToInstance(inst *xrayCore.Instance, users []model.UserSpec, fn func(string) *rate.Limiter, prevKeys map[string]struct{}) map[string]struct{} {
	if inst == nil {
		return nil
	}
	feat := inst.GetFeature(featurebandwidth.ManagerType())
	if feat == nil {
		return nil
	}
	bm, ok := feat.(featurebandwidth.Manager)
	if !ok {
		return nil
	}

	activeKeys := make(map[string]struct{}, len(users)*2)
	for _, u := range users {
		email := userEmail(u.ID)
		activeKeys[email] = struct{}{}
		if u.UUID != "" && u.UUID != email {
			activeKeys[u.UUID] = struct{}{}
		}
		if fn != nil {
			lim := fn(u.UUID)
			bm.SetUserLimiter(email, lim)
			if u.UUID != "" && u.UUID != email {
				bm.SetUserLimiter(u.UUID, lim)
			}
			continue
		}
		bps := int64(u.SpeedLimit) * 1_000_000 / 8
		bm.SetUserLimit(email, bps)
		if u.UUID != "" && u.UUID != email {
			bm.SetUserLimit(u.UUID, bps)
		}
	}

	for key := range prevKeys {
		if _, keep := activeKeys[key]; !keep {
			bm.SetUserLimiter(key, nil)
		}
	}
	return activeKeys
}

// updateDispatcherLimits configures the LimitDispatcher with per-user
// device-limit admission metadata only. Speed limits are enforced by the
// patched xray-core bandwidth feature.
func (x *Xray) updateDispatcherLimits(users []model.UserSpec) {
	x.mu.Lock()
	ld := x.limitDispatcher
	x.mu.Unlock()
	applyDispatcherLimits(ld, users)
}

func applyDispatcherLimits(ld *LimitDispatcher, users []model.UserSpec) {
	if ld == nil {
		return
	}

	emailToUID := make(map[string]int, len(users)*2)
	deviceLimits := make(map[string]int)
	speedLimits := make(map[string]int)

	for _, u := range users {
		email := userEmail(u.ID)
		emailToUID[email] = u.ID
		emailToUID[u.UUID] = u.ID
		if u.DeviceLimit > 0 {
			deviceLimits[email] = u.DeviceLimit
			deviceLimits[u.UUID] = u.DeviceLimit
		}
		if u.SpeedLimit > 0 {
			speedLimits[email] = u.SpeedLimit
			speedLimits[u.UUID] = u.SpeedLimit
		}
	}

	ld.UpdateLimits(emailToUID, deviceLimits, speedLimits)
}

// xrayCreationMu serialises xrayCore.New() + globalLimitDispatcher capture
// so that concurrent Xray instances in multi-node mode each capture their
// own LimitDispatcher.
var xrayCreationMu sync.Mutex
