package xray

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/model"
	xrayDispatcher "github.com/xtls/xray-core/app/dispatcher"
	appstats "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
)

func newTestDispatcher() *LimitDispatcher {
	return &LimitDispatcher{
		limitedIPs: make(map[string]map[string]int),
	}
}

type nopReader struct{}

func (nopReader) ReadMultiBuffer() (buf.MultiBuffer, error) { return nil, nil }

func TestLimitDispatcher_DeviceLimitCheck(t *testing.T) {
	ld := newTestDispatcher()

	users := []model.UserSpec{
		{ID: 1, UUID: "uuid-1", DeviceLimit: 2, SpeedLimit: 0},
		{ID: 2, UUID: "uuid-2", DeviceLimit: 0, SpeedLimit: 10},
	}

	emailToUID := make(map[string]int)
	deviceLimits := make(map[string]int)
	speedLimits := make(map[string]int)
	for _, u := range users {
		email := userEmail(u.ID)
		emailToUID[email] = u.ID
		if u.DeviceLimit > 0 {
			deviceLimits[email] = u.DeviceLimit
		}
		if u.SpeedLimit > 0 {
			speedLimits[email] = u.SpeedLimit
		}
	}
	ld.UpdateLimits(emailToUID, deviceLimits, speedLimits)

	email1 := userEmail(1)

	// First IP should be allowed
	if ld.checkDeviceLimit(email1, "1.1.1.1", true) {
		t.Error("first IP should be allowed")
	}

	// Second IP should be allowed (limit=2)
	if ld.checkDeviceLimit(email1, "2.2.2.2", true) {
		t.Error("second IP should be allowed")
	}

	// Third unique IP should be rejected
	if !ld.checkDeviceLimit(email1, "3.3.3.3", true) {
		t.Error("third IP should be rejected (limit=2)")
	}

	// Same IP as first should be allowed (already connected)
	if ld.checkDeviceLimit(email1, "1.1.1.1", true) {
		t.Error("same IP should always be allowed")
	}

	// User 2 has no device limit — should always be allowed
	email2 := userEmail(2)
	for i := 0; i < 10; i++ {
		ip := "10.0.0." + string(rune('0'+i))
		if ld.checkDeviceLimit(email2, ip, true) {
			t.Errorf("user with no device limit should always be allowed (ip=%s)", ip)
		}
	}
}

func TestLimitDispatcher_DelConn(t *testing.T) {
	ld := newTestDispatcher()

	email := userEmail(1)
	deviceLimits := map[string]int{email: 2}
	ld.UpdateLimits(map[string]int{email: 1}, deviceLimits, nil)

	// Add 2 IPs
	ld.checkDeviceLimit(email, "1.1.1.1", true)
	ld.checkDeviceLimit(email, "2.2.2.2", true)

	// Third should be rejected
	if !ld.checkDeviceLimit(email, "3.3.3.3", true) {
		t.Error("third IP should be rejected")
	}

	// Remove first IP
	ld.delConn(email, "1.1.1.1")

	// Now third IP should be allowed
	if ld.checkDeviceLimit(email, "3.3.3.3", true) {
		t.Error("after deleting one IP, new IP should be allowed")
	}
}

func TestLimitDispatcher_GetConnectionState(t *testing.T) {
	ld := newTestDispatcher()

	email1 := userEmail(1)
	email2 := userEmail(2)
	ld.UpdateLimits(map[string]int{email1: 1, email2: 2}, nil, nil)

	ic1 := &ipCounter{}
	ic1.add("1.1.1.1")
	ic1.add("2.2.2.2")
	ld.unlimitedIPs.Store(email1, ic1)

	ic2 := &ipCounter{}
	ic2.add("3.3.3.3")
	ld.unlimitedIPs.Store(email2, ic2)

	ld.connCount.Store(5)

	aliveIPs, connCount := ld.GetConnectionState()

	if connCount != 5 {
		t.Errorf("expected connCount=5, got %d", connCount)
	}
	if len(aliveIPs[1]) != 2 {
		t.Errorf("user 1 IPs: got %d, want 2", len(aliveIPs[1]))
	}
	if len(aliveIPs[2]) != 1 {
		t.Errorf("user 2 IPs: got %d, want 1", len(aliveIPs[2]))
	}
}

func TestLimitDispatcher_ResetConns(t *testing.T) {
	ld := newTestDispatcher()

	ld.mu.Lock()
	ld.limitedIPs["user@1"] = map[string]int{"1.1.1.1": 1}
	ld.mu.Unlock()
	ld.connCount.Store(3)

	ld.ResetConns()

	ld.mu.RLock()
	ipCount := len(ld.limitedIPs)
	ld.mu.RUnlock()
	if ipCount != 0 {
		t.Error("limitedIPs should be empty after reset")
	}

	if ld.connCount.Load() != 0 {
		t.Error("connCount should be 0 after reset")
	}
}

func TestLimitDispatcher_UnlimitedUserFastPath(t *testing.T) {
	ld := newTestDispatcher()

	email := userEmail(1)
	// No device limit set for this user
	ld.UpdateLimits(map[string]int{email: 1}, nil, nil)

	// Should use fast path (sync.Map), no lock needed
	for i := 0; i < 100; i++ {
		ip := "10.0.0." + string(rune('0'+i%10))
		if ld.checkDeviceLimit(email, ip, true) {
			t.Errorf("unlimited user should always be allowed (ip=%s)", ip)
		}
	}

	// Verify IPs are tracked in unlimitedIPs
	v, ok := ld.unlimitedIPs.Load(email)
	if !ok {
		t.Error("unlimited user should have entry in unlimitedIPs")
	}
	ic := v.(*ipCounter)
	ips := ic.aliveIPs()
	if len(ips) == 0 {
		t.Error("should have tracked some IPs")
	}
}

func TestLimitDispatcher_TrackLinkPreservesReader(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 1}, nil)

	origReader := nopReader{}
	origWriter := &closeTrackingWriter{Writer: buf.Discard, onClose: func() {}}
	link := &transport.Link{Reader: origReader, Writer: origWriter}

	ld.trackLink(link, email, "1.1.1.1", true)

	if link.Reader != origReader {
		t.Fatal("trackLink must not replace link.Reader")
	}
	if link.Writer == origWriter {
		t.Fatal("trackLink should wrap link.Writer for lifecycle callbacks")
	}
}

// TestLimitDispatcher_TrackLinkPreservesSizeStatWriter 验证统计类型、写入和关闭回调均被保留。
func TestLimitDispatcher_TrackLinkPreservesSizeStatWriter(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(21)
	ld.UpdateLimits(map[string]int{email: 21}, map[string]int{email: 1}, nil)
	if ld.checkDeviceLimit(email, "1.1.1.1", true) {
		t.Fatal("首次连接应被允许")
	}
	counter := &appstats.Counter{}
	writer := &xrayDispatcher.SizeStatWriter{Counter: counter, Writer: buf.Discard}
	reader := nopReader{}
	link := &transport.Link{Reader: reader, Writer: writer}
	ld.trackLink(link, email, "1.1.1.1", true)

	outer, ok := link.Writer.(*xrayDispatcher.SizeStatWriter)
	if !ok || outer != writer || outer.Counter != counter {
		t.Fatalf("统计写入器或计数器未保留在最外层: %T", link.Writer)
	}
	if link.Reader != reader {
		t.Fatal("Reader 不应被替换")
	}
	b := buf.New()
	_, _ = b.WriteString("hello")
	if err := outer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatalf("写入失败: %v", err)
	}
	if got := counter.Value(); got != 5 {
		t.Fatalf("统计字节数 = %d，期望 5", got)
	}
	if err := outer.Close(); err != nil {
		t.Fatalf("关闭失败: %v", err)
	}
	if err := outer.Close(); err != nil {
		t.Fatalf("重复关闭失败: %v", err)
	}
	if got := ld.connCount.Load(); got != 0 {
		t.Fatalf("关闭后的连接数 = %d，期望 0", got)
	}
	if ld.checkDeviceLimit(email, "2.2.2.2", true) {
		t.Fatal("关闭后设备名额应被释放")
	}
}

func TestLimitDispatcher_CloseTrackingWriterReleasesConn(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 1}, nil)
	if ld.checkDeviceLimit(email, "1.1.1.1", true) {
		t.Fatal("first connection should be allowed")
	}

	link := &transport.Link{Reader: nopReader{}, Writer: buf.Discard}
	ld.trackLink(link, email, "1.1.1.1", true)

	if got := ld.connCount.Load(); got != 1 {
		t.Fatalf("expected connCount=1 after tracking, got %d", got)
	}
	cw, ok := link.Writer.(*closeTrackingWriter)
	if !ok {
		t.Fatal("expected closeTrackingWriter wrapper")
	}
	if err := cw.Close(); err != nil {
		t.Fatalf("closeTrackingWriter.Close() error = %v", err)
	}
	if got := ld.connCount.Load(); got != 0 {
		t.Fatalf("expected connCount=0 after close, got %d", got)
	}
	if ld.checkDeviceLimit(email, "2.2.2.2", true) {
		t.Fatal("device slot should be released after writer close")
	}
}

func TestLimitDispatcher_UnlimitedToLimitedTransitionNoLeak(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(10)
	ld.UpdateLimits(map[string]int{email: 10}, nil, nil)

	// Connect while unlimited
	if ld.checkDeviceLimit(email, "1.1.1.1", true) {
		t.Fatal("unlimited user should be allowed")
	}

	// Transition user to device_limit=1
	ld.UpdateLimits(map[string]int{email: 10}, map[string]int{email: 1}, nil)

	// Unlimited-phase IP 1.1.1.1 is still active, so a second IP must be rejected.
	if !ld.checkDeviceLimit(email, "2.2.2.2", true) {
		t.Fatal("second IP must be rejected while unlimited-phase IP is still active")
	}
	// Closing 1.1.1.1 frees the slot.
	ld.delConn(email, "1.1.1.1")

	// Now 2.2.2.2 is allowed, and closing it must not leak the slot.
	if ld.checkDeviceLimit(email, "2.2.2.2", true) {
		t.Fatal("first limited IP should be allowed after unlimited-phase conn closed")
	}
	ld.delConn(email, "2.2.2.2")

	// Slot must be released (not leaked by stale unlimitedIPs entry)
	if ld.checkDeviceLimit(email, "3.3.3.3", true) {
		t.Fatal("device slot leaked after unlimited->limited transition")
	}
	ld.delConn(email, "3.3.3.3")

	alive, _ := ld.GetConnectionState()
	if len(alive[10]) != 0 {
		t.Fatalf("expected no remaining alive IPs, got %v", alive[10])
	}
}

func TestLimitDispatcher_RejectsUnseenLocalIPWhenAtLimit(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(33)
	ld.UpdateLimits(map[string]int{email: 33}, map[string]int{email: 2}, nil)

	if ld.checkDeviceLimit(email, "5.5.5.5", true) {
		t.Fatal("first IP should be allowed")
	}
	if ld.checkDeviceLimit(email, "6.6.6.6", true) {
		t.Fatal("second IP should be allowed")
	}
	// Even a lexicographically lower IP must be rejected once local count == limit.
	if !ld.checkDeviceLimit(email, "1.1.1.1", true) {
		t.Fatal("unseen lower IP must be rejected when local count is already at limit")
	}

	// Global tie-breaking still works when localCount < limit.
	ld.delConn(email, "6.6.6.6")
	ld.UpdateGlobalDevices(map[int][]string{33: {"9.9.9.9"}})
	if ld.checkDeviceLimit(email, "2.2.2.2", true) {
		t.Fatal("expected lower IP 2.2.2.2 to be allowed via global tie-breaking when localCount < limit")
	}
}

func TestLimitDispatcher_ConcurrentGetConnectionState(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(42)
	ld.UpdateLimits(map[string]int{email: 42}, map[string]int{email: 5}, nil)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := "10.0.0." + string(rune('1'+id%5))
			for i := 0; i < 200; i++ {
				if !ld.checkDeviceLimit(email, ip, true) {
					ld.delConn(email, ip)
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_, _ = ld.GetConnectionState()
		}
	}()
	wg.Wait()
}

func TestLimitDispatcher_ConcurrentDeviceLimitStrictEnforcement(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(99)
	ld.UpdateLimits(map[string]int{email: 99}, map[string]int{email: 2}, nil)

	// Occupy both slots with lowest IPs, then hammer with higher IPs concurrently.
	if ld.checkDeviceLimit(email, "10.0.0.1", true) {
		t.Fatal("slot 1 should be allowed")
	}
	if ld.checkDeviceLimit(email, "10.0.0.2", true) {
		t.Fatal("slot 2 should be allowed")
	}

	var wg sync.WaitGroup
	var bypassed atomic.Int32
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := "10.0.0." + string(rune('3'+id%7))
			for i := 0; i < 100; i++ {
				if !ld.checkDeviceLimit(email, ip, true) {
					bypassed.Add(1)
					ld.delConn(email, ip)
				}
			}
		}(g)
	}
	wg.Wait()
	if bypassed.Load() != 0 {
		t.Fatalf("device limit bypassed %d times under concurrency", bypassed.Load())
	}
}

func TestLimitDispatcher_UDPTrackedAndEnforced(t *testing.T) {
	ld := newTestDispatcher()
	email1 := userEmail(1)
	email2 := userEmail(2)
	ld.UpdateLimits(map[string]int{email1: 1, email2: 2}, map[string]int{email1: 1}, nil)

	// Limited user over UDP (isTCP=false) must be tracked and enforced.
	if ld.checkDeviceLimit(email1, "1.1.1.1", false) {
		t.Fatal("first UDP IP should be allowed")
	}
	if !ld.checkDeviceLimit(email1, "2.2.2.2", false) {
		t.Fatal("second UDP IP should be rejected when device_limit=1")
	}

	// Unlimited user over UDP must also appear in aliveIPs.
	if ld.checkDeviceLimit(email2, "3.3.3.3", false) {
		t.Fatal("unlimited UDP user should be allowed")
	}

	aliveIPs, _ := ld.GetConnectionState()
	if !aliveIPs[1]["1.1.1.1"] {
		t.Fatalf("expected UDP IP for limited user in aliveIPs, got %v", aliveIPs[1])
	}
	if !aliveIPs[2]["3.3.3.3"] {
		t.Fatalf("expected UDP IP for unlimited user in aliveIPs, got %v", aliveIPs[2])
	}

	ld.delConn(email1, "1.1.1.1")
	if ld.checkDeviceLimit(email1, "2.2.2.2", false) {
		t.Fatal("after UDP delConn, new IP should be allowed")
	}
}

func TestLimitDispatcher_GlobalDevicesMergeAndClear(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(5)
	ld.UpdateLimits(map[string]int{email: 5}, map[string]int{email: 2}, nil)

	// One local IP + one global IP from another node fills limit=2.
	if ld.checkDeviceLimit(email, "5.5.5.5", true) {
		t.Fatal("local IP 5.5.5.5 should be allowed")
	}
	ld.UpdateGlobalDevices(map[int][]string{5: {"6.6.6.6"}})

	// A third higher IP must be rejected because 5.5.5.5 + 6.6.6.6 already use 2 slots.
	if !ld.checkDeviceLimit(email, "9.9.9.9", true) {
		t.Fatal("third IP should be rejected when local+global reaches device_limit=2")
	}
	// An IP already present globally must be allowed.
	if ld.checkDeviceLimit(email, "6.6.6.6", true) {
		t.Fatal("globally known IP should be allowed")
	}
	ld.delConn(email, "6.6.6.6")

	// Clearing global state falls back to local-only (only 5.5.5.5 locally).
	ld.ClearGlobalDevices()
	if ld.checkDeviceLimit(email, "9.9.9.9", true) {
		t.Fatal("after ClearGlobalDevices, local slot should be available")
	}
	ld.delConn(email, "9.9.9.9")

	// Stale global state (>60s) must also be ignored.
	ld.UpdateGlobalDevices(map[int][]string{5: {"1.1.1.1"}})
	ld.globalMu.Lock()
	ld.globalLastUpdate = time.Now().Add(-61 * time.Second)
	ld.globalMu.Unlock()
	if ld.checkDeviceLimit(email, "8.8.8.8", true) {
		t.Fatal("stale global device snapshot should be ignored")
	}
}

type stubInnerDispatcher struct {
	linkToReturn *transport.Link
}

func (s *stubInnerDispatcher) Type() interface{} { return nil }
func (s *stubInnerDispatcher) Start() error      { return nil }
func (s *stubInnerDispatcher) Close() error      { return nil }
func (s *stubInnerDispatcher) Dispatch(context.Context, xnet.Destination) (*transport.Link, error) {
	return s.linkToReturn, nil
}
func (s *stubInnerDispatcher) DispatchLink(context.Context, xnet.Destination, *transport.Link) error {
	return nil
}

func TestLimitDispatcher_DispatchLinkAndContextRelease(t *testing.T) {
	link := &transport.Link{Reader: nopReader{}, Writer: buf.Discard}
	ld := &LimitDispatcher{
		innerDisp:  &stubInnerDispatcher{linkToReturn: link},
		limitedIPs: make(map[string]map[string]int),
	}
	email := userEmail(8)
	ld.UpdateLimits(map[string]int{email: 8}, map[string]int{email: 1}, nil)

	ctx, cancel := context.WithCancel(session.ContextWithInbound(context.Background(), &session.Inbound{
		User:   &protocol.MemoryUser{Email: email},
		Source: xnet.Destination{Address: xnet.IPAddress([]byte{1, 1, 1, 1}), Network: xnet.Network_UDP},
	}))
	dest := xnet.UDPDestination(xnet.DomainAddress("example.com"), 443)

	// Dispatch tracks UDP connection and releases automatically when ctx cancels.
	if _, err := ld.Dispatch(ctx, dest); err != nil {
		t.Fatalf("Dispatch() error = %v", err)
	}
	if !ld.checkDeviceLimit(email, "2.2.2.2", false) {
		t.Fatal("second IP should be rejected while first UDP session is active")
	}
	cancel()

	deadline := time.Now().Add(2 * time.Second)
	for ld.connCount.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if ld.connCount.Load() != 0 {
		t.Fatalf("connCount = %d after ctx cancel, want 0", ld.connCount.Load())
	}

	// DispatchLink releases automatically on return even if writer wasn't explicitly closed.
	ctx2 := session.ContextWithInbound(context.Background(), &session.Inbound{
		User:   &protocol.MemoryUser{Email: email},
		Source: xnet.Destination{Address: xnet.IPAddress([]byte{2, 2, 2, 2}), Network: xnet.Network_UDP},
	})
	if err := ld.DispatchLink(ctx2, dest, &transport.Link{Reader: nopReader{}, Writer: buf.Discard}); err != nil {
		t.Fatalf("DispatchLink() error = %v", err)
	}
	if ld.connCount.Load() != 0 {
		t.Fatalf("connCount = %d after DispatchLink return, want 0", ld.connCount.Load())
	}
	if ld.checkDeviceLimit(email, "3.3.3.3", false) {
		t.Fatal("device slot should be available after DispatchLink completes")
	}
}

func TestLimitDispatcher_EmptySourceIPNotTracked(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(12)
	ld.UpdateLimits(map[string]int{email: 12}, map[string]int{email: 1}, nil)

	if ld.checkDeviceLimit(email, "", false) {
		t.Fatal("empty sourceIP must not be rejected")
	}
	alive, _ := ld.GetConnectionState()
	if len(alive[12]) != 0 {
		t.Fatalf("empty sourceIP must not appear in aliveIPs, got %v", alive[12])
	}
}

func TestLimitDispatcher_SpeedLimitDisablesSpliceCopy(t *testing.T) {
	ld := newTestDispatcher()
	limited := userEmail(20)
	unlimited := userEmail(21)
	ld.UpdateLimits(
		map[string]int{limited: 20, unlimited: 21},
		nil,
		map[string]int{limited: 10},
	)

	siLimited := &session.Inbound{
		User:          &protocol.MemoryUser{Email: limited},
		Source:        xnet.Destination{Address: xnet.IPAddress([]byte{1, 1, 1, 1}), Network: xnet.Network_TCP},
		CanSpliceCopy: 2,
	}
	ctxLimited := session.ContextWithInbound(context.Background(), siLimited)
	dest := xnet.TCPDestination(xnet.DomainAddress("example.com"), 443)
	if _, _, _, err := ld.identifyAndCheck(ctxLimited, dest); err != nil {
		t.Fatalf("identifyAndCheck(limited) error = %v", err)
	}
	if siLimited.CanSpliceCopy != 3 {
		t.Fatalf("limited user CanSpliceCopy = %d, want 3 (splice disabled)", siLimited.CanSpliceCopy)
	}

	siUnlimited := &session.Inbound{
		User:          &protocol.MemoryUser{Email: unlimited},
		Source:        xnet.Destination{Address: xnet.IPAddress([]byte{2, 2, 2, 2}), Network: xnet.Network_TCP},
		CanSpliceCopy: 2,
	}
	ctxUnlimited := session.ContextWithInbound(context.Background(), siUnlimited)
	if _, _, _, err := ld.identifyAndCheck(ctxUnlimited, dest); err != nil {
		t.Fatalf("identifyAndCheck(unlimited) error = %v", err)
	}
	if siUnlimited.CanSpliceCopy != 2 {
		t.Fatalf("unlimited user CanSpliceCopy = %d, want 2 (splice preserved)", siUnlimited.CanSpliceCopy)
	}
}
