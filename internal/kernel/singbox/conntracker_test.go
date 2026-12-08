package singbox

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	N "github.com/sagernet/sing/common/network"
	"golang.org/x/time/rate"
)

// TestPacketUnwrapTrafficDirection 验证快速路径的计数方向与普通读写一致。
func TestPacketUnwrapTrafficDirection(t *testing.T) {
	stats := &userStats{}
	conn := &trackedPacketConn{us: stats}
	_, readers := conn.UnwrapPacketReader()
	_, writers := conn.UnwrapPacketWriter()
	if len(readers) != 1 || len(writers) != 1 {
		t.Fatalf("unexpected callback counts: readers=%d writers=%d", len(readers), len(writers))
	}
	readers[0](13)
	writers[0](29)
	if got := stats.upload.Load(); got != 13 {
		t.Errorf("upload = %d, want 13", got)
	}
	if got := stats.download.Load(); got != 29 {
		t.Errorf("download = %d, want 29", got)
	}
}

// TestPacketFastPathLimit 验证快速路径保留双向计数与令牌桶限制。
func TestPacketFastPathLimit(t *testing.T) {
	for _, direction := range []string{"read", "write"} {
		t.Run(direction, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			lim := rate.NewLimiter(1, 1)
			stats := &userStats{}
			base := &testPacketCloser{}
			conn := &trackedPacketConn{PacketConn: base, us: stats, limiter: lim, ctx: ctx}
			var counts []N.CountFunc
			if direction == "read" {
				_, counts = N.UnwrapCountPacketReader(conn, nil)
			} else {
				_, counts = N.UnwrapCountPacketWriter(conn, nil)
			}
			if len(counts) != 1 {
				t.Fatalf("回调数量 = %d，期望 1", len(counts))
			}
			counts[0](1)
			cancel()
			counts[0](1)
			if lim.Tokens() >= 0.5 {
				t.Fatal("限速令牌未消耗")
			}
			if direction == "read" && stats.upload.Load() != 2 || direction == "write" && stats.download.Load() != 2 {
				t.Fatalf("计数方向错误：上传=%d 下载=%d", stats.upload.Load(), stats.download.Load())
			}
		})
	}
}

// testPacketCloser 用于观察主动关闭是否到达底层连接。
type testPacketCloser struct {
	N.PacketConn
	closed bool
}

// Close 记录底层连接的关闭状态。
func (c *testPacketCloser) Close() error { c.closed = true; return nil }

// TestCloseByUUID 验证仅关闭目标用户的 TCP 和 UDP 并清理在线计数。
func TestCloseByUUID(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"target": 1, "other": 2})
	tcp := &testConn{}
	udp := &testPacketCloser{}
	other := &testPacketCloser{}
	tracker.RoutedConnection(context.Background(), tcp, testInboundContext("target", "1.1.1.1"), nil, nil)
	tracker.RoutedPacketConnection(context.Background(), udp, testInboundContext("target", "1.1.1.2"), nil, nil)
	otherConn := tracker.RoutedPacketConnection(context.Background(), other, testInboundContext("other", "1.1.1.3"), nil, nil)
	if n := tracker.CloseByUUID("target"); n != 2 || !tcp.closed || !udp.closed || other.closed {
		t.Fatalf("关闭结果异常：数量=%d TCP=%v UDP=%v 其他=%v", n, tcp.closed, udp.closed, other.closed)
	}
	if n := tracker.ActiveCount(); n != 1 {
		t.Fatalf("在线连接数 = %d，期望 1", n)
	}
	if n := tracker.CloseByUUID("target"); n != 0 {
		t.Fatalf("重复关闭数量 = %d，期望 0", n)
	}
	_ = otherConn.Close()
}

// TestMakeCountFuncExceedingBurstDoesNotHang 验证 n > limiter.Burst() 分片消费而不会触发 InfDuration 永久卡死。
func TestMakeCountFuncExceedingBurstDoesNotHang(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// 10000 bytes/sec with tiny burst=100; transferring 350 bytes (> burst) must finish in ~25-40ms.
	lim := rate.NewLimiter(10000, 100)
	stats := &userStats{}
	conn := &trackedConn{us: stats, limiter: lim, ctx: ctx}
	fn := conn.makeCountFunc(&stats.download)

	done := make(chan struct{})
	go func() {
		fn(350)
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("makeCountFunc hung when n > limiter.Burst()")
	}
	if got := stats.download.Load(); got != 350 {
		t.Fatalf("download = %d, want 350", got)
	}
}

// TestNaiveNumericUserIdentityTracking 验证 naive 协议使用数字用户 ID 作为 username 时，
// 流量统计、设备限制与按 UUID 强制断连均正常工作。
func TestNaiveNumericUserIdentityTracking(t *testing.T) {
	tracker := NewConnTracker(0)
	uuid := "aaaaaaaa-1111-2222-3333-444444444444"
	tracker.SetUserMap(map[string]int{uuid: 42})
	tracker.SetDeviceLimitFunc(func(u string) (int, bool) {
		if u == uuid {
			return 1, true
		}
		return 0, false
	})

	conn1 := &testConn{}
	wrapped1 := tracker.RoutedConnection(context.Background(), conn1, testInboundContext("42", "1.1.1.1"), nil, nil)
	if conn1.closed {
		t.Fatal("first connection for naive user should be allowed")
	}

	// Second IP must be rejected by device limit=1 (resolved via numeric ID -> UUID)
	conn2 := &testConn{}
	tracker.RoutedConnection(context.Background(), conn2, testInboundContext("42", "2.2.2.2"), nil, nil)
	if !conn2.closed {
		t.Fatal("second IP for naive user should be rejected by device limit")
	}

	_, aliveIPs, connCount := tracker.GetUserTraffic()
	if connCount != 1 || !aliveIPs[42]["1.1.1.1"] {
		t.Fatalf("unexpected naive tracking state: connCount=%d alive=%v", connCount, aliveIPs)
	}

	// CloseByUUID must close the naive connection registered under numeric username "42"
	if n := tracker.CloseByUUID(uuid); n != 1 || !conn1.closed {
		t.Fatalf("CloseByUUID(%s) = %d, closed=%v; want 1, true", uuid, n, conn1.closed)
	}
	_ = wrapped1
}

func TestConnTracker_ConcurrentAdmitAndTrackConnAtomic(t *testing.T) {
	tracker := NewConnTracker(0)
	uuid := "bbbbbbbb-1111-2222-3333-444444444444"
	tracker.SetUserMap(map[string]int{uuid: 77})
	tracker.SetDeviceLimitFunc(func(u string) (int, bool) {
		if u == uuid {
			return 1, true
		}
		return 0, false
	})

	// Occupy the single slot with the lowest IP.
	conn0 := &testConn{}
	tracker.RoutedConnection(context.Background(), conn0, testInboundContext(uuid, "10.0.0.1"), nil, nil)
	if conn0.closed {
		t.Fatal("first connection should be allowed")
	}

	var wg sync.WaitGroup
	var admitted atomic.Int32
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := "10.0.0." + string(rune('2'+id%8))
			for i := 0; i < 50; i++ {
				c := &testConn{}
				tracker.RoutedConnection(context.Background(), c, testInboundContext(uuid, ip), nil, nil)
				if !c.closed {
					admitted.Add(1)
				}
			}
		}(g)
	}
	wg.Wait()

	if admitted.Load() != 0 {
		t.Fatalf("device limit bypassed %d times under concurrency", admitted.Load())
	}
}

func TestConnTracker_DynamicSpeedLimitOnActiveConnection(t *testing.T) {
	tracker := NewConnTracker(0)
	uuid := "cccccccc-1111-2222-3333-444444444444"
	tracker.SetUserMap(map[string]int{uuid: 88})

	var currentLim atomic.Pointer[rate.Limiter]
	tracker.SetSpeedLimitFunc(func(u string) *rate.Limiter {
		if u == uuid {
			return currentLim.Load()
		}
		return nil
	})

	// Open connection while user is unlimited (0 Mbps).
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	raw := &testConn{}
	wrapped := tracker.RoutedConnection(ctx, raw, testInboundContext(uuid, "10.0.0.1"), nil, nil)
	defer wrapped.Close()

	// UnwrapCountWriter extracts zero-copy CountFunc once at connection setup.
	_, writeCounts := N.UnwrapCountWriter(wrapped, nil)
	if len(writeCounts) != 1 {
		t.Fatalf("expected 1 write CountFunc, got %d", len(writeCounts))
	}

	// Initially unlimited: CountFunc counts bytes without blocking.
	writeCounts[0](100)

	// Dynamically enable speed limit (0 -> >0) on the already-open connection.
	lim1 := rate.NewLimiter(1, 1)
	currentLim.Store(lim1)
	tracker.RefreshSpeedLimiters()

	writeCounts[0](1)
	if lim1.Tokens() >= 0.5 {
		t.Fatal("expected dynamically enabled limiter to consume tokens on active connection")
	}

	// Lift limit (>0 -> 0) and re-enable (0 -> >0) with a brand-new limiter instance.
	currentLim.Store(nil)
	tracker.RefreshSpeedLimiters()
	writeCounts[0](100) // must not block

	lim2 := rate.NewLimiter(1, 1)
	currentLim.Store(lim2)
	tracker.RefreshSpeedLimiters()

	writeCounts[0](1)
	if lim2.Tokens() >= 0.5 {
		t.Fatal("expected re-enabled limiter to consume tokens on active connection")
	}
}

func TestConnTracker_UnwrapReaderWriterDoesNotStripTrackedConn(t *testing.T) {
	stats := &userStats{}
	tcp := &trackedConn{Conn: &testConn{}, us: stats}
	if N.UnwrapReader(tcp) != tcp {
		t.Fatal("N.UnwrapReader must not strip trackedConn")
	}
	if N.UnwrapWriter(tcp) != tcp {
		t.Fatal("N.UnwrapWriter must not strip trackedConn")
	}
	if _, rCounts := N.UnwrapCountReader(tcp, nil); len(rCounts) != 1 {
		t.Fatalf("N.UnwrapCountReader counts = %d, want 1", len(rCounts))
	}
	if _, wCounts := N.UnwrapCountWriter(tcp, nil); len(wCounts) != 1 {
		t.Fatalf("N.UnwrapCountWriter counts = %d, want 1", len(wCounts))
	}

	pkt := &trackedPacketConn{PacketConn: &testPacketCloser{}, us: stats}
	if N.UnwrapPacketReader(pkt) != pkt {
		t.Fatal("N.UnwrapPacketReader must not strip trackedPacketConn")
	}
	if N.UnwrapPacketWriter(pkt) != pkt {
		t.Fatal("N.UnwrapPacketWriter must not strip trackedPacketConn")
	}
}

func TestConnTracker_SetDeviceLimitFuncNilDoesNotPanic(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	tracker.SetDeviceLimitFunc(func(string) (int, bool) { return 1, true })
	tracker.SetDeviceLimitFunc(nil)

	c := &testConn{}
	wrapped := tracker.RoutedConnection(context.Background(), c, testInboundContext("uuid-1", "1.1.1.1"), nil, nil)
	if c.closed || wrapped == c {
		t.Fatal("expected connection to be admitted when device limit func is cleared to nil")
	}
	_ = wrapped.Close()
}

func TestConnTracker_EvictsDisplacedLocalHigherIP(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	tracker.SetDeviceLimitFunc(func(string) (int, bool) { return 2, true })

	c1 := &testConn{}
	w1 := tracker.RoutedConnection(context.Background(), c1, testInboundContext("uuid-1", "3.3.3.3"), nil, nil)
	c2 := &testConn{}
	w2 := tracker.RoutedConnection(context.Background(), c2, testInboundContext("uuid-1", "2.2.2.2"), nil, nil)

	// Lexicographically smaller IP displaces 3.3.3.3 and must close c1.
	c3 := &testConn{}
	w3 := tracker.RoutedConnection(context.Background(), c3, testInboundContext("uuid-1", "1.1.1.1"), nil, nil)
	if !c1.closed {
		t.Fatal("expected displaced higher IP 3.3.3.3 connection to be closed")
	}
	if c2.closed || c3.closed {
		t.Fatal("expected lower IPs 1.1.1.1 and 2.2.2.2 to remain open")
	}

	_, aliveIPs, connCount := tracker.GetUserTraffic()
	if connCount != 2 || len(aliveIPs[1]) != 2 || !aliveIPs[1]["1.1.1.1"] || !aliveIPs[1]["2.2.2.2"] || aliveIPs[1]["3.3.3.3"] {
		t.Fatalf("unexpected alive state after eviction: connCount=%d alive=%v", connCount, aliveIPs[1])
	}
	_ = w1
	_ = w2.Close()
	_ = w3.Close()
}

func TestConnTracker_RejectCallbackAndPrunesRemovedUsers(t *testing.T) {
	tracker := NewConnTracker(0)
	var rejected int
	tracker.SetDeviceLimitRejectFunc(func() { rejected++ })
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	tracker.SetDeviceLimitFunc(func(string) (int, bool) { return 1, true })

	c1 := &testConn{}
	w1 := tracker.RoutedConnection(context.Background(), c1, testInboundContext("uuid-1", "1.1.1.1"), nil, nil)
	c2 := &testConn{}
	w2 := tracker.RoutedConnection(context.Background(), c2, testInboundContext("uuid-1", "2.2.2.2"), nil, nil)
	if rejected != 1 || !c2.closed {
		t.Fatalf("expected reject callback=1 and second conn closed, got rejected=%d closed=%v", rejected, c2.closed)
	}
	_ = w2

	// Close first conn, remove user from map, and verify one GetUserTraffic collects final data then prunes user.
	_ = w1.Close()
	tracker.SetUserMap(map[string]int{})
	tracker.GetUserTraffic()
	tracker.usersMu.RLock()
	remaining := len(tracker.users)
	tracker.usersMu.RUnlock()
	if remaining != 0 {
		t.Fatalf("expected removed drained user to be pruned from tracker.users, got %d entries", remaining)
	}
}
