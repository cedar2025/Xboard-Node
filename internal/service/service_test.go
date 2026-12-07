package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/cert"
	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/model"
	"golang.org/x/time/rate"
)

type fakeKernel struct {
	running bool

	startErr  error
	reloadErr error
	updateErr error
	addErr    error

	startCalls  int
	reloadCalls int
	stopCalls   int
	updateCalls int
	addCalls    int
	removeCalls int

	onReload         func()
	onStop           func()
	onUpdateUsers    func([]model.UserSpec)
	onAddUsers       func([]model.UserSpec)
	onRemoveUsers    func([]model.UserSpec)
	onGetUserTraffic func(context.Context) (map[int][2]int64, map[int]map[string]bool, int, error)

	speedLimitFunc  func(string) *rate.Limiter
	deviceLimitFunc func(string) (int, bool)
}

func (f *fakeKernel) Name() string                      { return "fake" }
func (f *fakeKernel) Protocols() []string               { return []string{"vless"} }
func (f *fakeKernel) Capabilities() kernel.Capabilities { return kernel.Capabilities{} }
func (f *fakeKernel) Start(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	_, _, _ = nodeConfig, users, tls
	f.startCalls++
	if f.startErr != nil {
		return f.startErr
	}
	f.running = true
	return nil
}
func (f *fakeKernel) Stop() {
	f.stopCalls++
	if f.onStop != nil {
		f.onStop()
	}
	f.running = false
}
func (f *fakeKernel) IsRunning() bool { return f.running }
func (f *fakeKernel) Reload(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	_, _, _ = nodeConfig, users, tls
	f.reloadCalls++
	if f.onReload != nil {
		f.onReload()
	}
	return f.reloadErr
}
func (f *fakeKernel) AddUsers(users []model.UserSpec) (int, error) {
	f.addCalls++
	if f.onAddUsers != nil {
		f.onAddUsers(users)
	}
	if f.addErr != nil {
		return 0, f.addErr
	}
	return len(users), nil
}
func (f *fakeKernel) RemoveUsers(users []model.UserSpec) (int, error) {
	f.removeCalls++
	if f.onRemoveUsers != nil {
		f.onRemoveUsers(users)
	}
	return len(users), nil
}
func (f *fakeKernel) UpdateUsers(users []model.UserSpec) (int, int, error) {
	f.updateCalls++
	if f.onUpdateUsers != nil {
		f.onUpdateUsers(users)
	}
	if f.updateErr != nil {
		return 0, 0, f.updateErr
	}
	return len(users), 0, nil
}
func (f *fakeKernel) GetUserTraffic(ctx context.Context) (map[int][2]int64, map[int]map[string]bool, int, error) {
	if f.onGetUserTraffic != nil {
		return f.onGetUserTraffic(ctx)
	}
	return nil, nil, 0, nil
}
func (f *fakeKernel) CloseConnection(ctx context.Context, connID string) error {
	_, _ = ctx, connID
	return nil
}
func (f *fakeKernel) CloseUserConnections(ctx context.Context, uuid string) error {
	_, _ = ctx, uuid
	return nil
}
func (f *fakeKernel) SetSpeedLimitFunc(fn func(uuid string) *rate.Limiter) { f.speedLimitFunc = fn }
func (f *fakeKernel) SetDeviceLimitFunc(fn func(uuid string) (int, bool))  { f.deviceLimitFunc = fn }
func (f *fakeKernel) UpdateGlobalDevices(users map[int][]string)           { _ = users }
func (f *fakeKernel) ClearGlobalDevices()                                  {}

func newTestService(k *fakeKernel) *Service {
	sharedLimiter := limiter.New()
	s := &Service{
		cfg:          &config.Config{},
		kernel:       k,
		limiter:      sharedLimiter,
		speedTracker: limiter.NewSpeedTracker(sharedLimiter),
		cert:         cert.NewManager(config.CertConfig{}),
	}
	k.SetSpeedLimitFunc(s.speedTracker.GetLimiter)
	k.SetDeviceLimitFunc(s.limiter.GetDeviceLimitByUUID)
	return s
}

func TestApplyUserUpdatePreparesLimiterBeforeKernelUpdate(t *testing.T) {
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.lastConfig = &model.NodeSpec{Protocol: "vless"}
	oldUsers := []model.UserSpec{{ID: 1, UUID: "uuid-old", SpeedLimit: 4}}
	s.updateUserState(oldUsers)

	newUsers := []model.UserSpec{{ID: 2, UUID: "uuid-new", SpeedLimit: 8}}
	k.onUpdateUsers = func(users []model.UserSpec) {
		if len(users) != 1 || users[0].UUID != "uuid-new" {
			t.Fatalf("unexpected users passed to UpdateUsers: %#v", users)
		}
		if got := k.speedLimitFunc("uuid-new"); got == nil {
			t.Fatal("expected new user's limiter to be visible before kernel UpdateUsers")
		}
	}

	s.applyUserUpdate(context.Background(), newUsers, computeUserHash(newUsers))

	if got := k.updateCalls; got != 1 {
		t.Fatalf("UpdateUsers call count = %d, want 1", got)
	}
	if len(s.lastUsers) != 1 || s.lastUsers[0].UUID != "uuid-new" {
		t.Fatalf("lastUsers = %#v, want new users", s.lastUsers)
	}
	if s.speedTracker.GetLimiter("uuid-new") == nil {
		t.Fatal("expected limiter for new user after successful update")
	}
}

func TestApplyUserUpdateRestoresStateWhenKernelAndRestartFail(t *testing.T) {
	k := &fakeKernel{
		running:   true,
		updateErr: errors.New("update failed"),
		startErr:  errors.New("restart failed"),
	}
	s := newTestService(k)
	s.lastConfig = &model.NodeSpec{Protocol: "vless"}
	oldUsers := []model.UserSpec{{ID: 1, UUID: "uuid-old", SpeedLimit: 4}}
	s.updateUserState(oldUsers)
	oldHash := s.lastUserHash

	newUsers := []model.UserSpec{{ID: 2, UUID: "uuid-new", SpeedLimit: 8}}
	s.applyUserUpdate(context.Background(), newUsers, computeUserHash(newUsers))

	if got := k.startCalls; got != 1 {
		t.Fatalf("Start call count = %d, want 1", got)
	}
	if len(s.lastUsers) != 1 || s.lastUsers[0].UUID != "uuid-old" {
		t.Fatalf("lastUsers = %#v, want restored old users", s.lastUsers)
	}
	if s.lastUserHash != oldHash {
		t.Fatalf("lastUserHash = %q, want %q", s.lastUserHash, oldHash)
	}
	if s.speedTracker.GetLimiter("uuid-old") == nil {
		t.Fatal("expected old limiter to be restored after rollback")
	}
	if s.speedTracker.GetLimiter("uuid-new") != nil {
		t.Fatal("expected new limiter to be removed after rollback")
	}
}

func TestApplyUserDeltaAddPreparesLimiterBeforeKernelUpdate(t *testing.T) {
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.lastConfig = &model.NodeSpec{Protocol: "vless"}
	oldUsers := []model.UserSpec{{ID: 1, UUID: "uuid-old", SpeedLimit: 4}}
	s.updateUserState(oldUsers)

	delta := []model.UserSpec{{ID: 2, UUID: "uuid-new", SpeedLimit: 8}}
	k.onAddUsers = func(users []model.UserSpec) {
		if len(users) != 1 || users[0].UUID != "uuid-new" {
			t.Fatalf("unexpected users passed to AddUsers: %#v", users)
		}
		if got := k.speedLimitFunc("uuid-new"); got == nil {
			t.Fatal("expected delta user's limiter to be visible before kernel AddUsers")
		}
	}

	s.applyUserDelta(context.Background(), "add", delta)

	if got := k.addCalls; got != 1 {
		t.Fatalf("AddUsers call count = %d, want 1", got)
	}
	if s.speedTracker.GetLimiter("uuid-new") == nil {
		t.Fatal("expected limiter for delta-added user after successful update")
	}
}

func TestValidateNodeRuntimeRejectsUnsupportedDNSProvider(t *testing.T) {
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
	err := validateNodeRuntime(cfg, []string{"http"}, &model.NodeSpec{
		Protocol: "http",
		CertConfig: &config.CertConfig{
			CertMode:    "dns",
			DNSProvider: "3123123",
			Domain:      "example.com",
		},
	}, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if err.Error() == "" {
		t.Fatal("expected non-empty error")
	}
	if got := err.Error(); !strings.HasPrefix(got, `unsupported cert_config.dns_provider "3123123" (supported: `) {
		t.Fatalf("unexpected error: %v", got)
	}
}

func TestValidateNodeRuntimeAllowsSelfManagedTLSBeforeFilesExist(t *testing.T) {
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
	err := validateNodeRuntime(cfg, []string{"anytls", "hysteria"}, &model.NodeSpec{
		Protocol: "anytls",
		CertConfig: &config.CertConfig{
			CertMode: "self",
			Domain:   "example.com",
		},
	}, kernel.TLSCert{})
	if err != nil {
		t.Fatalf("expected self-managed TLS config to pass validation, got %v", err)
	}
}

func TestValidateNodeRuntimeAllowsSingboxRealityWithRequiredFields(t *testing.T) {
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
	err := validateNodeRuntime(cfg, []string{"vless"}, &model.NodeSpec{
		Protocol: "vless",
		TLS:      2,
		TLSSettings: map[string]any{
			"private_key": "test-key",
			"server_name": "example.com",
		},
	}, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	if err != nil {
		t.Fatalf("expected sing-box reality validation to pass, got %v", err)
	}
}

func TestValidateNodeRuntimeRejectsRealityWithoutTLSSettings(t *testing.T) {
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
	err := validateNodeRuntime(cfg, []string{"vless"}, &model.NodeSpec{
		Protocol: "vless",
		TLS:      2,
	}, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if got := err.Error(); got != "reality tls requires tls_settings" {
		t.Fatalf("unexpected error: %v", got)
	}
}

func TestValidateNodeRuntimeRejectsRealityWithoutPrivateKey(t *testing.T) {
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
	err := validateNodeRuntime(cfg, []string{"vless"}, &model.NodeSpec{
		Protocol: "vless",
		TLS:      2,
		TLSSettings: map[string]any{
			"server_name": "example.com",
		},
	}, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if got := err.Error(); got != "reality tls requires tls_settings.private_key" {
		t.Fatalf("unexpected error: %v", got)
	}
}

func TestValidateNodeRuntimeRejectsRealityWithoutServerNameOrDest(t *testing.T) {
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
	err := validateNodeRuntime(cfg, []string{"vless"}, &model.NodeSpec{
		Protocol: "vless",
		TLS:      2,
		TLSSettings: map[string]any{
			"private_key": "test-key",
		},
	}, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if got := err.Error(); got != "reality tls requires tls_settings.server_name or tls_settings.dest" {
		t.Fatalf("unexpected error: %v", got)
	}
}

func TestAPIBackoffExponentialProgression(t *testing.T) {
	var b apiBackoff
	for _, wantSkips := range []int{1, 2, 4, 8, 8} {
		b.onFailure()
		skips := 0
		for b.shouldSkip() {
			skips++
		}
		if skips != wantSkips {
			t.Fatalf("backoff skips = %d, want %d", skips, wantSkips)
		}
	}
	b.onSuccess()
	if b.shouldSkip() {
		t.Fatal("expected no skip after onSuccess")
	}
	b.onFailure()
	skips := 0
	for b.shouldSkip() {
		skips++
	}
	if skips != 1 {
		t.Fatalf("expected reset to 1 skip after success, got %d", skips)
	}
}

type discoveryTestSource struct {
	*controlplane.LocalControlPlane
	discovered controlplane.PushClient
}

func (d *discoveryTestSource) SupportsDiscovery() bool { return true }
func (d *discoveryTestSource) Discover(context.Context, func() map[string]interface{}, chan<- controlplane.Event, chan<- controlplane.StatusChange) (controlplane.PushClient, error) {
	return d.discovered, nil
}

type discoveryTestPushClient struct {
	started chan struct{}
}

func (p *discoveryTestPushClient) Run(ctx context.Context) {
	close(p.started)
	<-ctx.Done()
}
func (p *discoveryTestPushClient) IsConnected() bool                 { return false }
func (p *discoveryTestPushClient) SendDeviceReport(map[int][]string) {}

func TestWSDiscoveryReplacesStaleClientAfterProlongedDisconnect(t *testing.T) {
	oldCancelled := false
	newClient := &discoveryTestPushClient{started: make(chan struct{})}
	src := &discoveryTestSource{
		LocalControlPlane: controlplane.NewLocalControlPlane(&config.Config{}),
		discovered:        newClient,
	}

	s := newService(&config.Config{}, src)
	s.wsClient = &discoveryTestPushClient{started: make(chan struct{})}
	s.wsCancel = func() { oldCancelled = true }
	s.wsDisconnectAt = time.Now().Add(-15 * time.Minute)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s.wsDiscovery(ctx)

	if !oldCancelled {
		t.Fatal("expected stale WS client to be cancelled")
	}
	if s.wsClient != newClient {
		t.Fatal("expected stale WS client to be replaced by newly discovered client")
	}
	select {
	case <-newClient.started:
	case <-time.After(time.Second):
		t.Fatal("expected newly discovered WS client to be started")
	}
}

func TestRemovingLastUserStopsRunningKernel(t *testing.T) {
	k := &fakeKernel{running: true}
	s := newService(&config.Config{}, controlplane.NewLocalControlPlane(&config.Config{}))
	s.kernel = k
	s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 1080}
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})

	// Case 1: full sync with empty users
	s.applyUserUpdate(context.Background(), []model.UserSpec{}, computeUserHash([]model.UserSpec{}))
	if k.IsRunning() {
		t.Fatal("expected kernel to stop when applyUserUpdate receives empty users")
	}

	// Case 2: delta remove of last user
	k.running = true
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})
	s.applyUserDelta(context.Background(), "remove", []model.UserSpec{{ID: 1, UUID: "u1"}})
	if k.IsRunning() {
		t.Fatal("expected kernel to stop when applyUserDelta removes last user")
	}
}

func TestStalePullResultDoesNotOverwriteNewerWSState(t *testing.T) {
	k := &fakeKernel{running: true}
	s := newService(&config.Config{}, controlplane.NewLocalControlPlane(&config.Config{}))
	s.kernel = k
	s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	s.lastConfigHash = computeConfigHash(s.lastConfig)
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})

	// Snapshot version before WS mutates users.
	oldVersion := s.stateVersion
	s.handleWSEvent(context.Background(), controlplane.Event{
		Type:        controlplane.EventSyncUserDelta,
		DeltaAction: "add",
		DeltaUsers:  []model.UserSpec{{ID: 2, UUID: "u2"}},
	})
	if len(s.lastUsers) != 2 {
		t.Fatalf("expected 2 users after WS delta, got %d", len(s.lastUsers))
	}

	// Stale REST result arrives with oldVersion and [u1].
	staleUsers := []model.UserSpec{{ID: 1, UUID: "u1"}}
	s.applyPullResult(context.Background(), pullResult{
		users:        staleUsers,
		userHash:     computeUserHash(staleUsers),
		stateVersion: oldVersion,
	})
	if len(s.lastUsers) != 2 {
		t.Fatalf("stale REST pull overwrote newer WS users: got %+v", s.lastUsers)
	}
}

func TestStartWithUsersBuffersWhenConfigNil(t *testing.T) {
	k := &fakeKernel{running: false}
	s := newService(&config.Config{}, controlplane.NewLocalControlPlane(&config.Config{}))
	s.kernel = k
	s.lastConfig = nil

	// WS users arrive before config.
	s.handleWSEvent(context.Background(), controlplane.Event{
		Type:  controlplane.EventSyncUsers,
		Users: []model.UserSpec{{ID: 1, UUID: "u1"}},
	})
	if len(s.lastUsers) != 1 {
		t.Fatalf("expected users buffered when lastConfig is nil, got %d", len(s.lastUsers))
	}

	// Config arrives next and must start kernel with buffered users.
	s.handleWSEvent(context.Background(), controlplane.Event{
		Type:   controlplane.EventSyncConfig,
		Config: &model.NodeSpec{Protocol: "vless", ServerPort: 443},
	})
	if !k.IsRunning() {
		t.Fatal("expected kernel to start once config arrived after buffered users")
	}
}

type etagTrackingSource struct {
	*controlplane.LocalControlPlane
	bootstrap      controlplane.Bootstrap
	resetETagCalls int
}

func (e *etagTrackingSource) Initial(context.Context, func() map[string]interface{}, chan<- controlplane.Event, chan<- controlplane.StatusChange) (controlplane.Bootstrap, error) {
	return e.bootstrap, nil
}

func (e *etagTrackingSource) ResetETags() {
	e.resetETagCalls++
}

// Bug 2: Flush traffic before kernel.Reload and zero-user kernel.Stop.
func TestFlushTrafficBeforeReloadAndZeroUserStop(t *testing.T) {
	cases := []struct {
		name     string
		wantOp   string
		exercise func(t *testing.T, s *Service)
	}{
		{
			name:   "applyChanges reload",
			wantOp: "reload",
			exercise: func(t *testing.T, s *Service) {
				s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 443}
				s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})
				if !s.applyChanges(context.Background(), true, false) {
					t.Fatal("expected applyChanges to succeed")
				}
			},
		},
		{
			name:   "applyChanges zero users stop",
			wantOp: "stop",
			exercise: func(t *testing.T, s *Service) {
				s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 443}
				s.updateUserState([]model.UserSpec{})
				if !s.applyChanges(context.Background(), true, false) {
					t.Fatal("expected applyChanges zero-user stop to succeed")
				}
			},
		},
		{
			name:   "applyUserUpdate zero users stop",
			wantOp: "stop",
			exercise: func(t *testing.T, s *Service) {
				s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 443}
				s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})
				s.applyUserUpdate(context.Background(), []model.UserSpec{}, computeUserHash([]model.UserSpec{}))
			},
		},
		{
			name:   "applyUserDelta remove last user stop",
			wantOp: "stop",
			exercise: func(t *testing.T, s *Service) {
				s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 443}
				s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})
				s.applyUserDelta(context.Background(), "remove", []model.UserSpec{{ID: 1, UUID: "u1"}})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var order []string
			k := &fakeKernel{
				running: true,
				onGetUserTraffic: func(context.Context) (map[int][2]int64, map[int]map[string]bool, int, error) {
					order = append(order, "traffic")
					return map[int][2]int64{1: {123, 456}}, nil, 1, nil
				},
				onReload: func() { order = append(order, "reload") },
				onStop:   func() { order = append(order, "stop") },
			}
			s := newService(&config.Config{}, controlplane.NewLocalControlPlane(&config.Config{}))
			s.kernel = k

			tc.exercise(t, s)

			if len(order) != 2 || order[0] != "traffic" || order[1] != tc.wantOp {
				t.Fatalf("unexpected operation order: got %v, want [traffic %s]", order, tc.wantOp)
			}
			flushed := s.tracker.FlushTraffic()
			if got := flushed[1]; got != [2]int64{123, 456} {
				t.Fatalf("flushed traffic = %v, want [123 456]", got)
			}
		})
	}
}

// Bug 3: applyPullResult must not rollback user state when applyRemoteOverrides fails
// as long as the kernel update itself succeeded.
func TestApplyPullResultDoesNotRollbackUsersWhenOverridesFailButReloadSucceeds(t *testing.T) {
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	s.lastConfigHash = computeConfigHash(s.lastConfig)
	oldUsers := []model.UserSpec{{ID: 1, UUID: "uuid-old", SpeedLimit: 4}}
	s.updateUserState(oldUsers)

	newConfig := &model.NodeSpec{
		Protocol:   "vless",
		ServerPort: 444,
		CertConfig: &config.CertConfig{
			CertMode: "file",
			CertFile: "/nonexistent/cert.pem",
			KeyFile:  "/nonexistent/key.pem",
		},
	}
	newUsers := []model.UserSpec{{ID: 2, UUID: "uuid-new", SpeedLimit: 8}}
	newUserHash := computeUserHash(newUsers)

	s.applyPullResult(context.Background(), pullResult{
		config:       newConfig,
		users:        newUsers,
		configHash:   computeConfigHash(newConfig),
		userHash:     newUserHash,
		stateVersion: s.stateVersion,
	})

	if k.reloadCalls != 1 {
		t.Fatalf("expected 1 Reload call, got %d", k.reloadCalls)
	}
	if s.lastConfigHash != "" {
		t.Fatalf("expected lastConfigHash cleared after applyRemoteOverrides error, got %q", s.lastConfigHash)
	}
	if len(s.lastUsers) != 1 || s.lastUsers[0].UUID != "uuid-new" {
		t.Fatalf("lastUsers rolled back despite successful kernel reload: %+v", s.lastUsers)
	}
	if s.lastUserHash != newUserHash {
		t.Fatalf("lastUserHash = %q, want %q", s.lastUserHash, newUserHash)
	}
	if s.speedTracker.GetLimiter("uuid-new") == nil {
		t.Fatal("expected limiter for new user after successful kernel reload")
	}
	if s.speedTracker.GetLimiter("uuid-old") != nil {
		t.Fatal("expected old user limiter removed after successful kernel reload")
	}
}

// Bug 3 fallback failure case: if startKernel fails, user state MUST still roll back.
func TestApplyPullResultRollbacksUsersWhenKernelUpdateFails(t *testing.T) {
	k := &fakeKernel{
		running:   true,
		reloadErr: errors.New("reload failed"),
		startErr:  errors.New("start failed"),
	}
	s := newTestService(k)
	s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	s.lastConfigHash = computeConfigHash(s.lastConfig)
	oldUsers := []model.UserSpec{{ID: 1, UUID: "uuid-old", SpeedLimit: 4}}
	s.updateUserState(oldUsers)
	oldUserHash := s.lastUserHash

	newConfig := &model.NodeSpec{Protocol: "vless", ServerPort: 444}
	newUsers := []model.UserSpec{{ID: 2, UUID: "uuid-new", SpeedLimit: 8}}

	s.applyPullResult(context.Background(), pullResult{
		config:       newConfig,
		users:        newUsers,
		configHash:   computeConfigHash(newConfig),
		userHash:     computeUserHash(newUsers),
		stateVersion: s.stateVersion,
	})

	if len(s.lastUsers) != 1 || s.lastUsers[0].UUID != "uuid-old" {
		t.Fatalf("expected rollback to old users on kernel start failure, got %+v", s.lastUsers)
	}
	if s.lastUserHash != oldUserHash {
		t.Fatalf("lastUserHash = %q, want %q", s.lastUserHash, oldUserHash)
	}
}

// Bug 4: Discarding a stale REST poll must call invalidatePollCache (arm wsResyncPending + reset ETags).
func TestStalePullResultInvalidatesPollCache(t *testing.T) {
	src := &etagTrackingSource{LocalControlPlane: controlplane.NewLocalControlPlane(&config.Config{})}
	s := newService(&config.Config{}, src)
	s.kernel = &fakeKernel{running: true}
	s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	s.lastConfigHash = computeConfigHash(s.lastConfig)
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})

	oldVersion := s.stateVersion
	s.handleWSEvent(context.Background(), controlplane.Event{
		Type:        controlplane.EventSyncUserDelta,
		DeltaAction: "add",
		DeltaUsers:  []model.UserSpec{{ID: 2, UUID: "u2"}},
	})
	resetsBefore := src.resetETagCalls
	s.wsResyncPending.Store(false)

	staleUsers := []model.UserSpec{{ID: 1, UUID: "u1"}}
	s.applyPullResult(context.Background(), pullResult{
		users:        staleUsers,
		userHash:     computeUserHash(staleUsers),
		stateVersion: oldVersion,
	})

	if src.resetETagCalls <= resetsBefore {
		t.Fatalf("expected ResetETags on stale poll discard, calls went %d -> %d", resetsBefore, src.resetETagCalls)
	}
	if !s.wsResyncPending.Load() {
		t.Fatal("expected wsResyncPending to be armed on stale poll discard")
	}
}

// Bug 6a: initialSetup must call invalidatePollCache when applyRemoteOverrides fails.
func TestInitialSetupInvalidatesPollCacheOnRemoteOverridesError(t *testing.T) {
	src := &etagTrackingSource{
		LocalControlPlane: controlplane.NewLocalControlPlane(&config.Config{}),
		bootstrap: controlplane.Bootstrap{
			Config: &model.NodeSpec{
				Protocol:   "vless",
				ServerPort: 443,
				CertConfig: &config.CertConfig{
					CertMode: "file",
					CertFile: "/nonexistent/cert.pem",
					KeyFile:  "/nonexistent/key.pem",
				},
			},
			Users: []model.UserSpec{{ID: 1, UUID: "u1"}},
		},
	}
	s := newService(&config.Config{}, src)
	s.kernel = &fakeKernel{}

	if err := s.initialSetup(context.Background()); err != nil {
		t.Fatalf("initialSetup: %v", err)
	}
	if s.lastConfigHash != "" {
		t.Fatalf("expected empty lastConfigHash after remote overrides error, got %q", s.lastConfigHash)
	}
	if !s.wsResyncPending.Load() {
		t.Fatal("expected wsResyncPending armed after initialSetup remote overrides error")
	}
	if src.resetETagCalls == 0 {
		t.Fatal("expected ResetETags called after initialSetup remote overrides error")
	}
}

// Bug 6b: checkCertRenewal must clear certReloadPending based on !kernelStateUnknown,
// even when lastConfigHash is empty.
func TestCheckCertRenewalClearsPendingBasedOnKernelStateUnknown(t *testing.T) {
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	s.lastConfigHash = ""
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})
	s.certReloadPending = true

	s.checkCertRenewal(context.Background())
	if k.reloadCalls != 1 {
		t.Fatalf("expected 1 Reload call, got %d", k.reloadCalls)
	}
	if s.certReloadPending {
		t.Fatal("expected certReloadPending to be cleared after successful reload even with empty lastConfigHash")
	}

	// If kernel reload/start leaves kernelStateUnknown == true, certReloadPending stays true.
	k.running = false
	k.startErr = errors.New("start failed")
	s.certReloadPending = true
	s.checkCertRenewal(context.Background())
	if !s.kernelStateUnknown {
		t.Fatal("expected kernelStateUnknown after start failure")
	}
	if !s.certReloadPending {
		t.Fatal("expected certReloadPending to remain true when kernelStateUnknown is true")
	}
}

// Bug 7: handleWSStatus must return immediately on NeedsResync without falling into disconnect handling.
func TestHandleWSStatusNeedsResyncDoesNotTriggerDisconnect(t *testing.T) {
	mb := controlplane.NewNodeMailbox()
	mb.SeedBaseline([]model.UserSpec{{ID: 1, UUID: "u1"}}, nil)
	mb.MarkReady()

	s := newService(&config.Config{}, controlplane.NewLocalControlPlane(&config.Config{}))
	s.kernel = &fakeKernel{running: true}
	s.machineMailbox = mb

	s.handleWSStatus(context.Background(), controlplane.StatusChange{NeedsResync: true})

	if !s.wsDisconnectAt.IsZero() {
		t.Fatalf("NeedsResync falsely triggered disconnect timestamp: %v", s.wsDisconnectAt)
	}
	if !s.wsResyncPending.Load() {
		t.Fatal("expected wsResyncPending armed on NeedsResync")
	}
	// Baseline in mailbox must still be intact (not reset as if disconnected).
	mb.Apply(controlplane.Event{
		Type:        controlplane.EventSyncUserDelta,
		DeltaAction: "add",
		DeltaUsers:  []model.UserSpec{{ID: 2, UUID: "u2"}},
	})
	st := mb.DrainIfReady()
	if st.NeedsReconcile {
		t.Fatal("NeedsResync falsely reset mailbox user baseline")
	}
}

// Bug 9: newService must clamp TrackInterval < 10 to 10 when configuring tracker interval.
func TestNewServiceClampsTrackIntervalBelowTen(t *testing.T) {
	cfg := &config.Config{
		Node: config.NodeConfig{TrackInterval: 5},
	}
	s := newService(cfg, controlplane.NewLocalControlPlane(cfg))
	s.tracker.Process(map[int][2]int64{1: {1000, 2000}}, nil, 1)

	if got := s.tracker.OutboundSpeed(); got != 100 {
		t.Fatalf("OutboundSpeed() = %d, want 100 (1000/10 clamped)", got)
	}
	if got := s.tracker.InboundSpeed(); got != 200 {
		t.Fatalf("InboundSpeed() = %d, want 200 (2000/10 clamped)", got)
	}
}

func TestZeroUsersStopClearsOnlineUserAndConnectionCounts(t *testing.T) {
	cfg := &config.Config{}
	s := newService(cfg, controlplane.NewLocalControlPlane(cfg))
	fk := &fakeKernel{
		running: true,
		onGetUserTraffic: func(context.Context) (map[int][2]int64, map[int]map[string]bool, int, error) {
			return map[int][2]int64{1: {500, 1000}},
				map[int]map[string]bool{1: {"1.1.1.1": true, "2.2.2.2": true}},
				3,
				nil
		},
	}
	s.kernel = fk
	s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	s.lastUsers = []model.UserSpec{{ID: 1, UUID: "u1"}}

	s.trackAndEnforce(context.Background())
	if got := s.tracker.CurrentOnline(); got[1] != 2 {
		t.Fatalf("expected online[1]=2 before stop, got %v", got)
	}

	s.applyUserUpdate(context.Background(), []model.UserSpec{}, "empty")

	if fk.IsRunning() {
		t.Fatal("expected kernel stopped on 0 users")
	}
	if online := s.tracker.CurrentOnline(); len(online) != 0 {
		t.Fatalf("expected CurrentOnline() empty after 0-user stop, got %v", online)
	}
	if conns := s.tracker.ActiveConnections(); conns != 0 {
		t.Fatalf("expected ActiveConnections()=0 after 0-user stop, got %d", conns)
	}
	report := s.makeReport()
	if len(report.Online) != 0 {
		t.Fatalf("expected report.Online empty after 0-user stop, got %v", report.Online)
	}
	if got := report.Metrics["active_users"]; got != 0 {
		t.Fatalf("expected metrics[active_users]=0, got %v", got)
	}
	if got := report.Metrics["total_users"]; got != 0 {
		t.Fatalf("expected metrics[total_users]=0, got %v", got)
	}
	if report.Traffic[1] != [2]int64{500, 1000} {
		t.Fatalf("expected pre-stop traffic flushed into report, got %v", report.Traffic)
	}
}

type regressionSource struct {
	*controlplane.LocalControlPlane
	resets int
}

func (s *regressionSource) ResetETags()         { s.resets++ }
func (s *regressionSource) SupportsDiscovery() bool { return true }

type regressionKernel struct {
	fakeKernel
	clears int
}

func (k *regressionKernel) ClearGlobalDevices() { k.clears++ }

type regressionPush struct{ connected bool }

func (p *regressionPush) Run(ctx context.Context)           { <-ctx.Done() }
func (p *regressionPush) IsConnected() bool                 { return p.connected }
func (p *regressionPush) SendDeviceReport(map[int][]string) {}

func TestMailboxBootstrapDeltaRegression(t *testing.T) {
	cfg := &config.Config{}
	s := newService(cfg, controlplane.NewLocalControlPlane(cfg))
	s.kernel = &fakeKernel{running: true}
	s.machineMailbox = controlplane.NewNodeMailbox()
	s.lastUsers = []model.UserSpec{{ID: 1, UUID: "u1"}}
	s.markMailboxReadyAndDrain(context.Background())
	s.machineMailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{{ID: 2, UUID: "u2"}}})
	s.drainMachineMailbox(context.Background())
	ids := make(map[int]bool)
	for _, user := range s.lastUsers {
		ids[user.ID] = true
	}
	if len(s.lastUsers) != 2 || !ids[1] || !ids[2] || s.wsResyncPending.Load() {
		t.Fatalf("unexpected delta apply: users=%+v pending=%v", s.lastUsers, s.wsResyncPending.Load())
	}
}

func TestWSStatusTransitionsRegression(t *testing.T) {
	cfg := &config.Config{}
	src := &regressionSource{LocalControlPlane: controlplane.NewLocalControlPlane(cfg)}
	s := newService(cfg, src)
	k := &regressionKernel{}
	s.kernel = k
	s.machineMailbox = controlplane.NewNodeMailbox()
	s.machineMailbox.SeedBaseline([]model.UserSpec{{ID: 1, UUID: "u1"}}, nil)
	ctx := context.Background()
	s.handleWSStatus(ctx, controlplane.StatusChange{})
	first := s.wsDisconnectAt
	if first.IsZero() || k.clears != 1 || src.resets != 1 {
		t.Fatalf("disconnect handling incomplete: time=%v clears=%d resets=%d", first, k.clears, src.resets)
	}
	s.handleWSStatus(ctx, controlplane.StatusChange{})
	if !s.wsDisconnectAt.Equal(first) || k.clears != 2 || src.resets != 2 {
		t.Fatal("duplicate disconnect overwrote timestamp or skipped reset")
	}
	s.machineMailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{{ID: 2, UUID: "u2"}}})
	s.machineMailbox.MarkReady()
	if state := s.machineMailbox.DrainIfReady(); !state.NeedsReconcile || state.HasUsers {
		t.Fatalf("stale baseline should require reconcile: %+v", state)
	}
	s.handleWSStatus(ctx, controlplane.StatusChange{Connected: true})
	if !s.wsDisconnectAt.IsZero() || !s.wsResyncPending.Load() || s.wsResyncVersion != 1 || src.resets != 3 {
		t.Fatal("reconnect did not reset disconnect timestamp or schedule reconcile")
	}
}

func TestDiscoveryDecisionsRegression(t *testing.T) {
	cfg := &config.Config{}
	src := &regressionSource{LocalControlPlane: controlplane.NewLocalControlPlane(cfg)}
	s := newService(cfg, src)
	if !s.needsWSDiscovery() {
		t.Fatal("expected discovery when push client missing")
	}
	old := &regressionPush{}
	s.wsClient = old
	s.wsDisconnectAt = time.Now().Add(-11 * time.Minute)
	if !s.needsWSDiscovery() {
		t.Fatal("expected discovery after prolonged disconnect")
	}
	old.connected = true
	s.applyDiscoveryResult(context.Background(), discoveryResult{pushClient: &regressionPush{}})
	if s.wsClient != old || !s.wsDisconnectAt.IsZero() {
		t.Fatal("connected client should not be replaced by discovery")
	}
	s.applyDiscoveryResult(context.Background(), discoveryResult{err: errors.New("offline")})
	if s.wsClient != old {
		t.Fatal("discovery error should preserve existing client")
	}
	cancelled := false
	s.wsCancel = func() { cancelled = true }
	s.applyDiscoveryResult(context.Background(), discoveryResult{})
	if s.wsClient != nil || s.wsCancel != nil || !cancelled {
		t.Fatal("disabled push should cancel existing client")
	}
}
