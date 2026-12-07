package xray

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	appstats "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/protocol"
	xrayCore "github.com/xtls/xray-core/core"
	featurebandwidth "github.com/xtls/xray-core/features/bandwidth"
	xraystats "github.com/xtls/xray-core/features/stats"
	"golang.org/x/time/rate"
)

func newStatsManager(t *testing.T) xraystats.Manager {
	t.Helper()
	mgr, err := appstats.NewManager(context.Background(), &appstats.Config{})
	if err != nil {
		t.Fatalf("stats.NewManager() error = %v", err)
	}
	return mgr
}

func mustRegisterCounter(t *testing.T, mgr xraystats.Manager, name string) xraystats.Counter {
	t.Helper()
	counter, err := mgr.RegisterCounter(name)
	if err != nil {
		t.Fatalf("RegisterCounter(%q) error = %v", name, err)
	}
	return counter
}

func counterName(userID int, direction string) string {
	return fmt.Sprintf("user>>>%s>>>traffic>>>%s", userEmail(userID), direction)
}

func newStatsBackedXray(t *testing.T, users []model.UserSpec, ld *LimitDispatcher) (*Xray, xraystats.Manager) {
	t.Helper()
	mgr := newStatsManager(t)
	inst := new(xrayCore.Instance)
	if err := inst.AddFeature(mgr); err != nil {
		t.Fatalf("Instance.AddFeature(stats) error = %v", err)
	}
	x := New(config.KernelConfig{Type: "xray"})
	x.instance = inst
	x.limitDispatcher = ld
	x.users = users
	x.cumTraffic = make(map[int][2]int64)
	x.running.Store(true)
	return x, mgr
}

func TestXrayGetUserTrafficUsesBuiltInStatsAndDispatcherState(t *testing.T) {
	users := []model.UserSpec{
		{ID: 1, UUID: "uuid-1"},
		{ID: 2, UUID: "uuid-2"},
	}

	ld := newTestDispatcher()
	email1 := userEmail(1)
	email2 := userEmail(2)
	ld.UpdateLimits(map[string]int{email1: 1, email2: 2}, nil, nil)
	ld.mu.Lock()
	ld.limitedIPs[email1] = map[string]int{"1.1.1.1": 1}
	ld.mu.Unlock()
	ic := &ipCounter{}
	ic.add("2.2.2.2")
	ld.unlimitedIPs.Store(email2, ic)
	ld.connCount.Store(7)

	x, mgr := newStatsBackedXray(t, users, ld)
	up1 := mustRegisterCounter(t, mgr, counterName(1, "uplink"))
	down1 := mustRegisterCounter(t, mgr, counterName(1, "downlink"))
	up2 := mustRegisterCounter(t, mgr, counterName(2, "uplink"))
	down2 := mustRegisterCounter(t, mgr, counterName(2, "downlink"))
	up1.Add(100)
	down1.Add(200)
	up2.Add(50)
	down2.Add(80)

	traffic, aliveIPs, connCount, err := x.GetUserTraffic(context.Background())
	if err != nil {
		t.Fatalf("GetUserTraffic() error = %v", err)
	}
	if connCount != 7 {
		t.Fatalf("connCount = %d, want 7", connCount)
	}
	if got := traffic[1]; got != [2]int64{100, 200} {
		t.Fatalf("traffic[1] = %v, want [100 200]", got)
	}
	if got := traffic[2]; got != [2]int64{50, 80} {
		t.Fatalf("traffic[2] = %v, want [50 80]", got)
	}
	if !aliveIPs[1]["1.1.1.1"] {
		t.Fatal("expected limited-user IP to be reported")
	}
	if !aliveIPs[2]["2.2.2.2"] {
		t.Fatal("expected unlimited-user IP to be reported")
	}

	up1.Add(30)
	down1.Add(40)
	traffic, _, _, err = x.GetUserTraffic(context.Background())
	if err != nil {
		t.Fatalf("second GetUserTraffic() error = %v", err)
	}
	if got := traffic[1]; got != [2]int64{130, 240} {
		t.Fatalf("traffic[1] after second poll = %v, want [130 240]", got)
	}
	if got := traffic[2]; got != [2]int64{50, 80} {
		t.Fatalf("traffic[2] after second poll = %v, want [50 80]", got)
	}
}

func TestXrayUpdateDispatcherLimitsPropagatesDeviceMetadata(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	ld := newTestDispatcher()
	x.limitDispatcher = ld

	users := []model.UserSpec{
		{ID: 7, UUID: "uuid-7", DeviceLimit: 2, SpeedLimit: 12},
		{ID: 9, UUID: "uuid-9", DeviceLimit: 0, SpeedLimit: 0},
	}

	x.updateDispatcherLimits(users)

	if got := ld.deviceLimits[userEmail(7)]; got != 2 {
		t.Fatalf("deviceLimits[email] = %d, want 2", got)
	}
	if got := ld.deviceLimits["uuid-7"]; got != 2 {
		t.Fatalf("deviceLimits[uuid] = %d, want 2", got)
	}
	if _, ok := ld.deviceLimits[userEmail(9)]; ok {
		t.Fatal("unexpected device limit entry for unlimited user")
	}
}

func TestXraySetSpeedLimitFuncUsesPatchedCorePath(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	called := false

	x.SetSpeedLimitFunc(func(string) *rate.Limiter {
		called = true
		return rate.NewLimiter(rate.Limit(1), 1)
	})

	if called {
		t.Fatal("patched xray path should not consult external speed-limit callbacks")
	}

	mu, err := toMemoryUser("vless", &model.NodeSpec{Protocol: "vless"}, model.UserSpec{ID: 1, UUID: "11111111-1111-1111-1111-111111111111", SpeedLimit: 8})
	if err != nil {
		t.Fatalf("toMemoryUser() error = %v", err)
	}
	if mu.Level != 0 {
		t.Fatalf("MemoryUser.Level = %d, want 0", mu.Level)
	}
}

func TestXrayCapabilities(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	caps := x.Capabilities()
	if !caps.PerUserSpeedLimit || !caps.DeviceLimit || !caps.BuiltInTrafficStats || !caps.AliveIPTracking {
		t.Fatalf("unexpected positive xray capabilities: %+v", caps)
	}
	if caps.ForceCloseConnection || caps.ForceCloseUser {
		t.Fatalf("unexpected force-close xray capabilities: %+v", caps)
	}
}

func TestXrayUpdateBandwidthLimitsWritesPatchedCoreFeature(t *testing.T) {
	inst := new(xrayCore.Instance)
	bm := featurebandwidth.New()
	if err := inst.AddFeature(bm); err != nil {
		t.Fatalf("Instance.AddFeature(bandwidth) error = %v", err)
	}
	x := New(config.KernelConfig{Type: "xray"})
	x.instance = inst
	x.updateBandwidthLimits([]model.UserSpec{{ID: 1, UUID: "uuid-1", SpeedLimit: 8}})
	lim := bm.GetUserLimiter(userEmail(1))
	if lim == nil {
		t.Fatal("expected patched bandwidth feature to receive user limiter")
	}
}

func TestXrayUpdateBandwidthLimitsUsesSpeedLimitFunc(t *testing.T) {
	inst := new(xrayCore.Instance)
	bm := featurebandwidth.New()
	if err := inst.AddFeature(bm); err != nil {
		t.Fatalf("Instance.AddFeature(bandwidth) error = %v", err)
	}
	x := New(config.KernelConfig{Type: "xray"})
	x.instance = inst
	x.users = []model.UserSpec{{ID: 1, UUID: "uuid-1", SpeedLimit: 8}}
	shared := rate.NewLimiter(7, 7)
	x.SetSpeedLimitFunc(func(uuid string) *rate.Limiter {
		if uuid != "uuid-1" {
			t.Fatalf("unexpected uuid: %s", uuid)
		}
		return shared
	})
	lim := bm.GetUserLimiter(userEmail(1))
	if lim != shared {
		t.Fatal("expected patched bandwidth feature to consume shared limiter from callback")
	}
}

func TestXrayUpdateBandwidthLimitsFallsBackToUserSpeed(t *testing.T) {
	inst := new(xrayCore.Instance)
	bm := featurebandwidth.New()
	if err := inst.AddFeature(bm); err != nil {
		t.Fatalf("Instance.AddFeature(bandwidth) error = %v", err)
	}
	x := New(config.KernelConfig{Type: "xray"})
	x.instance = inst
	x.users = []model.UserSpec{{ID: 2, UUID: "uuid-2", SpeedLimit: 16}}
	x.updateBandwidthLimits(nil)
	if bm.GetUserLimiter(userEmail(2)) == nil {
		t.Fatal("expected fallback limiter derived from user speed")
	}
}

func TestXrayUpdateUsersLimitOnlyRefreshesDispatcherAndBandwidth(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	ld := newTestDispatcher()
	inst := new(xrayCore.Instance)
	bm := featurebandwidth.New()
	if err := inst.AddFeature(bm); err != nil {
		t.Fatalf("Instance.AddFeature(bandwidth) error = %v", err)
	}
	x.instance = inst
	x.limitDispatcher = ld
	x.users = []model.UserSpec{{ID: 1, UUID: "uuid-1", DeviceLimit: 1, SpeedLimit: 8}}

	added, removed, err := x.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "uuid-1", DeviceLimit: 3, SpeedLimit: 16}})
	if err != nil {
		t.Fatalf("UpdateUsers() error = %v", err)
	}
	if added != 0 || removed != 0 {
		t.Fatalf("UpdateUsers() counts = (%d, %d), want (0, 0)", added, removed)
	}
	if got := ld.deviceLimits[userEmail(1)]; got != 3 {
		t.Fatalf("device limit after refresh = %d, want 3", got)
	}
	if bm.GetUserLimiter(userEmail(1)) == nil {
		t.Fatal("expected bandwidth limiter to be refreshed for unchanged user set")
	}
}

type fakeUserManager struct {
	calls []string
	fail  string
}

func (m *fakeUserManager) AddUser(_ context.Context, user *protocol.MemoryUser) error {
	m.calls = append(m.calls, "add:"+user.Email)
	if m.fail == "add:"+user.Email {
		return errors.New("add failed")
	}
	return nil
}

func (m *fakeUserManager) RemoveUser(_ context.Context, email string) error {
	m.calls = append(m.calls, "remove:"+email)
	if m.fail == "remove:"+email {
		return errors.New("remove failed")
	}
	return nil
}

func (*fakeUserManager) GetUser(context.Context, string) *protocol.MemoryUser { return nil }
func (*fakeUserManager) GetUsers(context.Context) []*protocol.MemoryUser      { return nil }
func (*fakeUserManager) GetUsersCount(context.Context) int64                  { return 0 }

func TestApplyUserDiff(t *testing.T) {
	email := userEmail(1)
	cases := []struct {
		name, fail     string
		wantCalls      []string
		added, removed int
		wantErr        bool
	}{
		{"replacement", "", []string{"remove:" + email, "add:" + email}, 1, 1, false},
		{"remove fails", "remove:" + email, []string{"remove:" + email}, 0, 0, true},
		{"add fails after remove", "add:" + email, []string{"remove:" + email, "add:" + email}, 0, 1, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manager := &fakeUserManager{fail: tc.fail}
			added, removed, err := applyUserDiff(manager, []model.UserSpec{{ID: 1}}, []*protocol.MemoryUser{{Email: email}})
			if (err != nil) != tc.wantErr || added != tc.added || removed != tc.removed || !reflect.DeepEqual(manager.calls, tc.wantCalls) {
				t.Fatalf("got (%d, %d, %v), calls %v", added, removed, err, manager.calls)
			}
		})
	}
}

func TestXrayAddUsersRejectsChangedUUID(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	x.instance = new(xrayCore.Instance)
	x.users = []model.UserSpec{{ID: 1, UUID: "old"}}
	added, err := x.AddUsers([]model.UserSpec{{ID: 1, UUID: "new"}})
	if err == nil || added != 0 || x.users[0].UUID != "old" {
		t.Fatalf("AddUsers() = (%d, %v), users = %v", added, err, x.users)
	}
}

func TestApplyUserDiffPartialFailures(t *testing.T) {
	first, second := userEmail(1), userEmail(2)
	cases := []struct {
		name, fail     string
		remove         []model.UserSpec
		accounts       []*protocol.MemoryUser
		added, removed int
	}{
		{"add partial", "add:" + second, nil, []*protocol.MemoryUser{{Email: first}, {Email: second}}, 1, 0},
		{"remove partial", "remove:" + second, []model.UserSpec{{ID: 1}, {ID: 2}}, nil, 0, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manager := &fakeUserManager{fail: tc.fail}
			added, removed, err := applyUserDiff(manager, tc.remove, tc.accounts)
			if err == nil || added != tc.added || removed != tc.removed {
				t.Fatalf("got (%d, %d, %v), calls %v", added, removed, err, manager.calls)
			}
		})
	}
}

func TestXrayRemoveUsersStopsKernelWhenLastUserRemoved(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	x.instance = new(xrayCore.Instance)
	ld := newTestDispatcher()
	x.limitDispatcher = ld
	x.users = []model.UserSpec{{ID: 1, UUID: "uuid-1"}}
	x.running.Store(true)

	removed, err := x.RemoveUsers([]model.UserSpec{{ID: 1, UUID: "uuid-1"}})
	if err != nil {
		t.Fatalf("RemoveUsers() error = %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if x.IsRunning() {
		t.Fatal("expected xray to stop when last user is removed")
	}
}

func TestXrayUpdateAndClearGlobalDevices(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	ld := newTestDispatcher()
	x.limitDispatcher = ld

	email := userEmail(3)
	ld.UpdateLimits(map[string]int{email: 3}, map[string]int{email: 1}, nil)

	input := map[int][]string{3: {"1.1.1.1"}}
	x.UpdateGlobalDevices(input)
	input[3][0] = "mutated"

	if !ld.checkDeviceLimit(email, "2.2.2.2", true) {
		t.Fatal("expected global device 1.1.1.1 to block 2.2.2.2 when limit=1")
	}

	x.ClearGlobalDevices()
	if ld.checkDeviceLimit(email, "2.2.2.2", true) {
		t.Fatal("expected ClearGlobalDevices to lift global block")
	}
}

func freeXrayTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestXray_RejectsEmptyUsersAndStopsOnUpdateEmpty(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	nc := &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: freeXrayTCPPort(t)}
	if err := x.Start(nc, nil, kernel.TLSCert{}); err == nil {
		t.Fatal("expected Start with empty users to fail")
	}

	users := []model.UserSpec{{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}}
	if err := x.Start(nc, users, kernel.TLSCert{}); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	defer x.Stop()

	if err := x.Reload(nc, nil, kernel.TLSCert{}); err == nil {
		t.Fatal("expected Reload with empty users to fail")
	}
	if !x.IsRunning() {
		t.Fatal("expected xray to remain running after rejected Reload")
	}

	_, removed, err := x.UpdateUsers(nil)
	if err != nil || removed != 1 {
		t.Fatalf("UpdateUsers(nil) = (_, %d, %v), want removed=1, err=nil", removed, err)
	}
	if x.IsRunning() {
		t.Fatal("expected xray to stop when UpdateUsers results in 0 users")
	}
}

func TestXray_UpdateBandwidthLimitsPreservesLimitersAndClearsRemoved(t *testing.T) {
	inst := new(xrayCore.Instance)
	bm := featurebandwidth.New()
	if err := inst.AddFeature(bm); err != nil {
		t.Fatalf("Instance.AddFeature(bandwidth) error = %v", err)
	}
	x := New(config.KernelConfig{Type: "xray"})
	x.instance = inst

	u1 := model.UserSpec{ID: 1, UUID: "uuid-1", SpeedLimit: 8}
	u2 := model.UserSpec{ID: 2, UUID: "uuid-2", SpeedLimit: 16}
	x.updateBandwidthLimits([]model.UserSpec{u1, u2})

	lim1 := bm.GetUserLimiter(userEmail(1))
	if lim1 == nil || bm.GetUserLimiter(userEmail(2)) == nil {
		t.Fatal("expected limiters for both users")
	}

	// Updating u1's limit and removing u2 must preserve lim1 instance and clear u2.
	u1.SpeedLimit = 24
	x.updateBandwidthLimits([]model.UserSpec{u1})
	if bm.GetUserLimiter(userEmail(1)) != lim1 {
		t.Fatal("expected existing rate.Limiter to be updated in-place without Reset()")
	}
	if bm.GetUserLimiter(userEmail(2)) != nil || bm.GetUserLimiter("uuid-2") != nil {
		t.Fatal("expected removed user's bandwidth keys to be cleared")
	}
}

func TestXray_InternalRestartPreservesCumulativeTraffic(t *testing.T) {
	ld := newTestDispatcher()
	x, mgr := newStatsBackedXray(t, []model.UserSpec{{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}}, ld)
	x.nodeConfig = &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: freeXrayTCPPort(t)}
	x.protocol = "socks"
	x.inboundTag = "socks-in"
	x.lastKernelHash = kernel.ComputeHash(x.nodeConfig, x.users)

	up := mustRegisterCounter(t, mgr, counterName(1, "uplink"))
	down := mustRegisterCounter(t, mgr, counterName(1, "downlink"))
	up.Add(1234)
	down.Add(5678)

	// Trigger an internal restart via socks UpdateUsers (adding user 2).
	added, removed, err := x.UpdateUsers([]model.UserSpec{
		{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"},
		{ID: 2, UUID: "22222222-2222-2222-2222-222222222222"},
	})
	if err != nil {
		t.Fatalf("UpdateUsers() error = %v", err)
	}
	defer x.Stop()
	if added != 1 || removed != 0 {
		t.Fatalf("UpdateUsers() = (%d, %d), want (1, 0)", added, removed)
	}

	traffic, _, _, err := x.GetUserTraffic(context.Background())
	if err != nil {
		t.Fatalf("GetUserTraffic() error = %v", err)
	}
	if got := traffic[1]; got != [2]int64{1234, 5678} {
		t.Fatalf("traffic[1] after internal restart = %v, want [1234 5678]", got)
	}

	// Fresh external Start() must reset cumTraffic.
	x.nodeConfig.ServerPort = freeXrayTCPPort(t)
	if err := x.Start(x.nodeConfig, x.users, kernel.TLSCert{}); err != nil {
		t.Fatalf("external Start() error = %v", err)
	}
	traffic, _, _, err = x.GetUserTraffic(context.Background())
	if err != nil {
		t.Fatalf("GetUserTraffic() after external Start error = %v", err)
	}
	if len(traffic) != 0 {
		t.Fatalf("expected external Start() to reset cumTraffic, got %v", traffic)
	}
}

func TestXray_StartDetachesOldOnFailureAndStartWithTimeoutCloses(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	nc := &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: freeXrayTCPPort(t)}
	users := []model.UserSpec{{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}}
	if err := x.Start(nc, users, kernel.TLSCert{}); err != nil {
		t.Fatalf("initial Start() error = %v", err)
	}
	defer x.Stop()

	// Occupy another port so the next Start fails during inst.Start() after detaching old.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	badNC := &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: occupied.Addr().(*net.TCPAddr).Port}
	if err := x.Start(badNC, users, kernel.TLSCert{}); err == nil {
		t.Fatal("expected Start on occupied port to fail")
	}
	if x.IsRunning() {
		t.Fatal("expected IsRunning() == false after Start failure detached old instance")
	}

	// Also verify startWithTimeout closes instance on timeout without deadlocking.
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	inst := new(xrayCore.Instance)
	_ = inst.AddFeature(&blockingStartFeature{})
	if err := startWithTimeout(inst, 20*time.Millisecond); err == nil {
		t.Fatal("expected startWithTimeout to time out")
	}
}

type blockingStartFeature struct{}

func (*blockingStartFeature) Type() interface{} { return (*blockingStartFeature)(nil) }
func (*blockingStartFeature) Start() error {
	time.Sleep(100 * time.Millisecond)
	return nil
}
func (*blockingStartFeature) Close() error { return nil }

func TestXray_EnsureGeoDataEmptyDirAndConcurrentSetenv(t *testing.T) {
	t.Setenv("XRAY_LOCATION_ASSET", "/keep/existing")
	x := New(config.KernelConfig{Type: "xray"})
	nc := &model.NodeSpec{
		CustomRouteRules: []model.CustomRouteRule{{
			Match:  model.RouteMatch{IPCIDRs: []string{"geoip:cn"}},
			Action: model.RouteAction{Type: "direct"},
		}},
	}
	if dir := x.ensureGeoData(config.KernelConfig{GeoDataDir: "  "}, nc); dir != "" {
		t.Fatalf("expected empty dir return, got %q", dir)
	}
	if got := os.Getenv("XRAY_LOCATION_ASSET"); got != "/keep/existing" {
		t.Fatalf("empty GeoDataDir overwrote XRAY_LOCATION_ASSET to %q", got)
	}

	// Pre-create geoip.dat in temp dir so Ensure doesn't hit network.
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/geoip.dat", []byte("stub"), 0o644); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			x.ensureGeoData(config.KernelConfig{GeoDataDir: dir}, nc)
		}()
	}
	wg.Wait()
	if got := os.Getenv("XRAY_LOCATION_ASSET"); got != dir {
		t.Fatalf("XRAY_LOCATION_ASSET = %q, want %q", got, dir)
	}
}

func TestXray_FailedInternalRestartPreservesCumTrafficAcrossRecoveryStart(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	nc := &model.NodeSpec{
		Protocol:   "socks",
		ListenIP:   "127.0.0.1",
		ServerPort: freeXrayTCPPort(t),
	}
	u1 := []model.UserSpec{{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}}
	if err := x.Start(nc, u1, kernel.TLSCert{}); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	defer x.Stop()

	// Seed stats counter on live instance before simulating a failing internal restart.
	statsMgr := x.instance.GetFeature(xraystats.ManagerType()).(xraystats.Manager)
	up, err := statsMgr.RegisterCounter("user>>>user@1>>>traffic>>>uplink")
	if err != nil {
		t.Fatalf("RegisterCounter: %v", err)
	}
	up.Add(1234)

	// Occupy a TCP port so Phase 1/2 succeed, Phase 2 drains stats into cumTraffic,
	// and Phase 3 (inst.Start) fails on bind.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen occupied: %v", err)
	}
	defer occupied.Close()
	occupiedPort := occupied.Addr().(*net.TCPAddr).Port

	x.mu.Lock()
	x.nodeConfig = &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: occupiedPort}
	x.mu.Unlock()

	u2 := append(u1, model.UserSpec{ID: 2, UUID: "22222222-2222-2222-2222-222222222222"})
	if _, _, err := x.UpdateUsers(u2); err == nil {
		t.Fatal("expected UpdateUsers internal restart on occupied port to fail")
	}

	// Recovery Start() must preserve drained cumulative traffic across the failed internal restart.
	nc.ServerPort = freeXrayTCPPort(t)
	if err := x.Start(nc, u2, kernel.TLSCert{}); err != nil {
		t.Fatalf("recovery Start() error = %v", err)
	}
	traffic, _, _, err := x.GetUserTraffic(context.Background())
	if err != nil {
		t.Fatalf("GetUserTraffic: %v", err)
	}
	if traffic[1][0] != 1234 {
		t.Fatalf("expected preserved uplink=1234 after recovery Start, got %v", traffic[1])
	}

	// Explicit Stop() followed by Start() clears cumTraffic for the new session.
	x.Stop()
	nc.ServerPort = freeXrayTCPPort(t)
	if err := x.Start(nc, u2, kernel.TLSCert{}); err != nil {
		t.Fatalf("fresh Start() after Stop() error = %v", err)
	}
	traffic, _, _, err = x.GetUserTraffic(context.Background())
	if err != nil {
		t.Fatalf("GetUserTraffic after Stop: %v", err)
	}
	if traffic[1][0] != 0 {
		t.Fatalf("expected fresh uplink=0 after explicit Stop+Start, got %v", traffic[1])
	}
}
