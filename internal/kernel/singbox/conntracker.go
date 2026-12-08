package singbox

import (
	"context"
	"io"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/time/rate"

	"github.com/cedar2025/xboard-node/internal/nlog"
)

// ─── Per-user statistics ────────────────────────────────────────────────────

// userStats holds per-user traffic counters and alive IP tracking.
// Traffic counters are lock-free atomics (read on every packet).
// IP tracking uses a lightweight mutex (only touched at connect/disconnect).
type userStats struct {
	upload   atomic.Int64
	download atomic.Int64
	limiter  atomic.Pointer[rate.Limiter]
	removed  atomic.Bool

	mu        sync.RWMutex   // RWMutex for concurrent reads
	ips       map[string]int // sourceIP → refcount (number of active conns from that IP)
	connCount int            // total active connections
}

// addConn registers a new connection from sourceIP.
func (u *userStats) addConn(sourceIP string) {
	u.mu.Lock()
	u.connCount++
	u.ips[sourceIP]++
	u.mu.Unlock()
}

// removeConn unregisters a connection from sourceIP.
func (u *userStats) removeConn(sourceIP string) {
	u.mu.Lock()
	u.connCount--
	u.ips[sourceIP]--
	if u.ips[sourceIP] <= 0 {
		delete(u.ips, sourceIP)
	}
	u.mu.Unlock()
}

// aliveIPList returns the set of alive IPs as a boolean map (for reporting).
func (u *userStats) aliveIPList() map[string]bool {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if len(u.ips) == 0 {
		return nil
	}
	result := make(map[string]bool, len(u.ips))
	for ip := range u.ips {
		result[ip] = true
	}
	return result
}

func (u *userStats) snapshotAliveAndCount() (map[string]bool, int) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	count := u.connCount
	if len(u.ips) == 0 {
		return nil, count
	}
	result := make(map[string]bool, len(u.ips))
	for ip := range u.ips {
		result[ip] = true
	}
	return result, count
}

// ─── ConnTracker ────────────────────────────────────────────────────────────

// ConnTracker provides per-user traffic counting, alive IP tracking, device
// limit gate-keeping, and per-user speed limiting for the sing-box kernel.
//
// Architecture: instead of maintaining a per-connection map (O(connections)),
// it maintains per-user atomic counters and IP refcount sets (O(users)).
// This means:
//   - GetUserTraffic is O(users), not O(connections)
//   - No Snapshot/pending buffer needed
//   - No per-connection map lock contention
//   - Bytes are counted directly into per-user atomics via CountFunc callbacks
//
// The per-connection wrapper (trackedConn) is still needed for:
//   - Hooking into sing's ReadCounter/WriteCounter for zero-copy byte counting
//   - Close callback to decrement IP refcounts
//   - Per-connection rate limit token accumulation (amortized WaitN)
type ConnTracker struct {
	usersMu  sync.RWMutex
	users    map[int]*userStats // userID → stats
	uuidMap  map[string]int     // UUID → userID (for lookup in RoutedConnection)
	idToUUID map[string]string  // strconv.Itoa(userID) → UUID (for protocols using numeric username like naive)
	connMap  map[string]io.Closer
	connUUID map[string]string
	connIP   map[string]string

	idCounter atomic.Int64

	// speedLimitFunc resolves a user UUID to a *rate.Limiter.
	speedLimitFunc atomic.Pointer[func(uuid string) *rate.Limiter]

	// deviceLimitFunc resolves a user UUID to their device limit.
	deviceLimitFunc       atomic.Pointer[func(uuid string) (int, bool)]
	deviceLimitRejectFunc atomic.Pointer[func()]

	// Multi-node device state from panel
	globalDevices    map[int]map[string]bool // userID → IP → exists
	globalMu         sync.RWMutex
	globalLastUpdate time.Time
}

// NewConnTracker creates a tracker.
func NewConnTracker(_ int) *ConnTracker {
	return &ConnTracker{
		users:         make(map[int]*userStats),
		uuidMap:       make(map[string]int),
		connMap:       make(map[string]io.Closer),
		connUUID:      make(map[string]string),
		connIP:        make(map[string]string),
		globalDevices: make(map[int]map[string]bool),
	}
}

// SetSpeedLimitFunc configures the per-user speed limit lookup.
func (t *ConnTracker) SetSpeedLimitFunc(fn func(uuid string) *rate.Limiter) {
	if fn == nil {
		t.speedLimitFunc.Store(nil)
	} else {
		t.speedLimitFunc.Store(&fn)
	}
	t.RefreshSpeedLimiters()
}

// RefreshSpeedLimiters updates each user's atomic limiter pointer from
// speedLimitFunc so active long-lived connections immediately pick up dynamic
// 0 → >0 and >0 → 0 → >0 speed limit changes without reconnecting.
func (t *ConnTracker) RefreshSpeedLimiters() {
	slf := t.speedLimitFunc.Load()
	t.usersMu.RLock()
	type entry struct {
		uuid string
		us   *userStats
	}
	entries := make([]entry, 0, len(t.uuidMap))
	for uuid, uid := range t.uuidMap {
		if us, ok := t.users[uid]; ok && us != nil {
			entries = append(entries, entry{uuid: uuid, us: us})
		}
	}
	t.usersMu.RUnlock()

	for _, e := range entries {
		if slf == nil {
			e.us.limiter.Store(nil)
		} else {
			e.us.limiter.Store((*slf)(e.uuid))
		}
	}
}

// SetDeviceLimitFunc configures the per-user device limit lookup for gate-keeping.
func (t *ConnTracker) SetDeviceLimitFunc(fn func(uuid string) (int, bool)) {
	if fn == nil {
		t.deviceLimitFunc.Store(nil)
		return
	}
	t.deviceLimitFunc.Store(&fn)
}

// SetDeviceLimitRejectFunc registers an optional callback invoked on connection rejection.
func (t *ConnTracker) SetDeviceLimitRejectFunc(fn func()) {
	if fn == nil {
		t.deviceLimitRejectFunc.Store(nil)
		return
	}
	t.deviceLimitRejectFunc.Store(&fn)
}

func (t *ConnTracker) recordDeviceReject() {
	if fn := t.deviceLimitRejectFunc.Load(); fn != nil {
		(*fn)()
	}
}

// SetUserMap replaces the UUID→userID mapping and ensures per-user stats
// structs exist for all users. Old users that are no longer present keep
// their stats until their connections drain and final traffic is collected.
func (t *ConnTracker) SetUserMap(m map[string]int) {
	t.usersMu.Lock()
	t.uuidMap = m
	idToUUID := make(map[string]string, len(m))
	activeIDs := make(map[int]struct{}, len(m))
	for uuid, uid := range m {
		idToUUID[strconv.Itoa(uid)] = uuid
		activeIDs[uid] = struct{}{}
		us, ok := t.users[uid]
		if !ok {
			us = &userStats{ips: make(map[string]int)}
			t.users[uid] = us
		}
		us.removed.Store(false)
	}
	for uid, us := range t.users {
		if _, ok := activeIDs[uid]; !ok {
			us.removed.Store(true)
		}
	}
	t.idToUUID = idToUUID
	t.usersMu.Unlock()
	t.RefreshSpeedLimiters()
}

// resolveUser resolves either a UUID or a numeric user ID string (used by naive
// inbound usernames) to the canonical (uuid, uid, *userStats).
func (t *ConnTracker) resolveUser(identity string) (string, int, *userStats) {
	t.usersMu.RLock()
	defer t.usersMu.RUnlock()
	if uid, ok := t.uuidMap[identity]; ok {
		return identity, uid, t.users[uid]
	}
	if mappedUUID, ok := t.idToUUID[identity]; ok {
		uid := t.uuidMap[mappedUUID]
		return mappedUUID, uid, t.users[uid]
	}
	return identity, 0, nil
}

// UpdateGlobalDevices syncs global device state from panel.
func (t *ConnTracker) UpdateGlobalDevices(users map[int][]string) {
	t.globalMu.Lock()
	t.globalDevices = make(map[int]map[string]bool, len(users))
	for uid, ips := range users {
		m := make(map[string]bool, len(ips))
		for _, ip := range ips {
			m[ip] = true
		}
		t.globalDevices[uid] = m
	}
	t.globalLastUpdate = time.Now()
	t.globalMu.Unlock()
	nlog.Core().Debug("global device state updated", "users", len(users))
}

// ClearGlobalDevices resets global device state (on WS disconnect).
func (t *ConnTracker) ClearGlobalDevices() {
	t.globalMu.Lock()
	t.globalDevices = make(map[int]map[string]bool)
	t.globalLastUpdate = time.Time{}
	t.globalMu.Unlock()
	nlog.Core().Debug("global device state cleared")
}

// ─── adapter.ConnectionTracker ──────────────────────────────────────────────

// RoutedConnection wraps a TCP conn to count bytes per-user, track IPs,
// and optionally rate-limit. Gate-keeps device limits at connection time.
func (t *ConnTracker) RoutedConnection(
	ctx context.Context, conn net.Conn,
	metadata adapter.InboundContext,
	_ adapter.Rule, _ adapter.Outbound,
) net.Conn {
	uuid, uid, us := t.resolveUser(metadata.User)
	sourceIP := metadata.Source.Addr.String()
	connID := t.nextID()
	lim := t.resolveConnLimiter(uuid, us)

	wrapped := &trackedConn{
		Conn:     conn,
		tracker:  t,
		us:       us,
		userID:   uid,
		connID:   connID,
		sourceIP: sourceIP,
		limiter:  lim,
		ctx:      ctx,
		closeCh:  make(chan struct{}),
	}

	// Device limit gate-keeping + atomic registration + displaced IP eviction.
	if !t.admitAndTrackConn(us, uuid, uid, sourceIP, connID, wrapped) {
		t.recordDeviceReject()
		nlog.Core().Info("singbox: device limit gate-keep, rejecting connection",
			"user", uuid, "ip", sourceIP)
		conn.Close()
		return conn
	}
	return wrapped
}

// RoutedPacketConnection 将 UDP 连接纳入用户计数、限速及主动关闭管理。
func (t *ConnTracker) RoutedPacketConnection(
	ctx context.Context, conn N.PacketConn,
	metadata adapter.InboundContext,
	_ adapter.Rule, _ adapter.Outbound,
) N.PacketConn {
	uuid, uid, us := t.resolveUser(metadata.User)
	sourceIP := metadata.Source.Addr.String()
	connID := t.nextID()
	lim := t.resolveConnLimiter(uuid, us)

	wrapped := &trackedPacketConn{
		PacketConn: conn,
		tracker:    t,
		us:         us,
		userID:     uid,
		connID:     connID,
		sourceIP:   sourceIP,
		limiter:    lim,
		ctx:        ctx,
		closeCh:    make(chan struct{}),
	}

	// Device limit gate-keeping + atomic registration + displaced IP eviction.
	if !t.admitAndTrackConn(us, uuid, uid, sourceIP, connID, wrapped) {
		t.recordDeviceReject()
		nlog.Core().Info("singbox: device limit gate-keep, rejecting UDP connection",
			"user", uuid, "ip", sourceIP)
		conn.Close()
		return conn
	}
	return wrapped
}

func (t *ConnTracker) resolveConnLimiter(uuid string, us *userStats) *rate.Limiter {
	if slf := t.speedLimitFunc.Load(); slf != nil {
		resolved := (*slf)(uuid)
		if us != nil {
			us.limiter.Store(resolved)
			return nil
		}
		return resolved
	}
	return nil
}

// admitAndTrackConn atomically checks the user's device limit, registers the
// connection in connMap/us.ips, and evicts any displaced local higher-IP
// connections so local active IPs never exceed limit. Returns false if rejected.
func (t *ConnTracker) admitAndTrackConn(us *userStats, uuid string, userID int, sourceIP, connID string, closer io.Closer) bool {
	if us == nil {
		t.usersMu.Lock()
		t.connMap[connID] = closer
		t.connUUID[connID] = uuid
		t.connIP[connID] = sourceIP
		t.usersMu.Unlock()
		return true
	}

	var limit int
	var hasLimit bool
	if dlf := t.deviceLimitFunc.Load(); dlf != nil {
		limit, hasLimit = (*dlf)(uuid)
	}

	t.usersMu.Lock()
	us.mu.Lock()

	if hasLimit && limit > 0 && t.shouldRejectDeviceLocked(us, userID, sourceIP, limit) {
		us.mu.Unlock()
		t.usersMu.Unlock()
		return false
	}

	us.connCount++
	us.ips[sourceIP]++
	t.connMap[connID] = closer
	t.connUUID[connID] = uuid
	t.connIP[connID] = sourceIP

	var toClose []io.Closer
	var selfEvicted bool
	if hasLimit && limit > 0 && len(us.ips) > limit {
		localIPs := make([]string, 0, len(us.ips))
		for ip := range us.ips {
			localIPs = append(localIPs, ip)
		}
		sort.Strings(localIPs)
		evictSet := make(map[string]bool, len(localIPs)-limit)
		for _, ip := range localIPs[limit:] {
			evictSet[ip] = true
		}
		selfEvicted = evictSet[sourceIP]
		for id, u := range t.connUUID {
			if id == connID && selfEvicted {
				continue
			}
			if u == uuid && evictSet[t.connIP[id]] {
				if c := t.connMap[id]; c != nil {
					toClose = append(toClose, c)
				}
			}
		}
		if selfEvicted {
			// Roll back before unlock so caller closes conn exactly once.
			delete(t.connMap, connID)
			delete(t.connUUID, connID)
			delete(t.connIP, connID)
			if us.ips[sourceIP] <= 1 {
				delete(us.ips, sourceIP)
			} else {
				us.ips[sourceIP]--
			}
			us.connCount--
		}
	}

	us.mu.Unlock()
	t.usersMu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
	return !selfEvicted
}

// checkDeviceGate rejects connections exceeding device limit.
// Strategy: merge local + global state when fresh; local-only when stale.
func (t *ConnTracker) checkDeviceGate(us *userStats, userID int, sourceIP string, limit int) bool {
	if us == nil || limit <= 0 {
		return false
	}
	us.mu.RLock()
	defer us.mu.RUnlock()
	return t.shouldRejectDeviceLocked(us, userID, sourceIP, limit)
}

// shouldRejectDeviceLocked evaluates device-limit admission while caller holds
// us.mu (read or write lock).
func (t *ConnTracker) shouldRejectDeviceLocked(us *userStats, userID int, sourceIP string, limit int) bool {
	// Already known locally
	if us.ips[sourceIP] > 0 {
		return false
	}
	localCount := len(us.ips)

	// Check global state freshness
	t.globalMu.RLock()
	globalStale := time.Since(t.globalLastUpdate) > 60*time.Second
	globalIPs := t.globalDevices[userID]
	t.globalMu.RUnlock()

	// Stale or missing global state → local-only check
	if globalStale || globalIPs == nil {
		if localCount < limit {
			return false
		}
		ipList := make([]string, 0, localCount+1)
		for ip := range us.ips {
			ipList = append(ipList, ip)
		}
		ipList = append(ipList, sourceIP)
		sort.Strings(ipList)
		for i := 0; i < limit && i < len(ipList); i++ {
			if ipList[i] == sourceIP {
				return false
			}
		}
		nlog.Core().Debug("device limit: local over limit, rejecting",
			"userID", userID, "ip", sourceIP, "localIPs", localCount, "limit", limit)
		return true
	}

	// Known globally (from other node)
	if globalIPs[sourceIP] {
		return false
	}

	// Merge local + global
	allIPs := make(map[string]bool, localCount+len(globalIPs))
	for ip := range us.ips {
		allIPs[ip] = true
	}
	for ip := range globalIPs {
		allIPs[ip] = true
	}

	if len(allIPs) < limit {
		return false
	}

	// Over limit → lexicographic selection
	ipList := make([]string, 0, len(allIPs)+1)
	for ip := range allIPs {
		ipList = append(ipList, ip)
	}
	ipList = append(ipList, sourceIP)
	sort.Strings(ipList)

	for i := 0; i < limit && i < len(ipList); i++ {
		if ipList[i] == sourceIP {
			return false
		}
	}
	nlog.Core().Debug("device limit: total over limit, rejecting",
		"userID", userID, "ip", sourceIP, "totalIPs", len(allIPs), "limit", limit)
	return true
}

func (t *ConnTracker) nextID() string {
	return "sb-" + formatInt36(t.idCounter.Add(1))
}

func formatInt36(n int64) string {
	const digits = "0123456789abcdefghijklmnopqrstuvwxyz"
	if n == 0 {
		return "0"
	}
	var buf [13]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = digits[n%36]
		n /= 36
	}
	return string(buf[i:])
}

// ─── Public API ─────────────────────────────────────────────────────────────

// GetUserTraffic returns per-user cumulative traffic and alive IPs.
// This is O(users), not O(connections).
func (t *ConnTracker) GetUserTraffic() (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int) {
	t.usersMu.RLock()
	traffic = make(map[int][2]int64, len(t.users))
	aliveIPs = make(map[int]map[string]bool, len(t.users))
	var pruneIDs []int
	for uid, us := range t.users {
		up := us.upload.Load()
		down := us.download.Load()
		if up > 0 || down > 0 {
			traffic[uid] = [2]int64{up, down}
		}

		ips, uc := us.snapshotAliveAndCount()
		if ips != nil {
			aliveIPs[uid] = ips
		}
		connCount += uc
		if uc == 0 && us.removed.Load() {
			pruneIDs = append(pruneIDs, uid)
		}
	}
	t.usersMu.RUnlock()

	if len(pruneIDs) > 0 {
		t.usersMu.Lock()
		for _, uid := range pruneIDs {
			if us, ok := t.users[uid]; ok && us.removed.Load() {
				us.mu.RLock()
				drained := us.connCount == 0
				us.mu.RUnlock()
				if drained {
					delete(t.users, uid)
				}
			}
		}
		t.usersMu.Unlock()
	}
	return
}

// CloseByID force-closes a connection by its ID.
func (t *ConnTracker) CloseByID(id string) bool {
	t.usersMu.RLock()
	conn, ok := t.connMap[id]
	t.usersMu.RUnlock()
	if !ok {
		return false
	}
	if conn != nil {
		conn.Close()
	}
	return true
}

// CloseByUUID force-closes ALL connections for a given user UUID.
func (t *ConnTracker) CloseByUUID(uuid string) int {
	// 在锁外关闭，避免包装连接清理引用时重入同一把锁。
	t.usersMu.RLock()
	var conns []io.Closer
	for id, user := range t.connUUID {
		if user == uuid {
			conns = append(conns, t.connMap[id])
		}
	}
	t.usersMu.RUnlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
	return len(conns)
}

// ActiveCount returns the total number of active connections.
func (t *ConnTracker) ActiveCount() int {
	t.usersMu.RLock()
	total := 0
	for _, us := range t.users {
		us.mu.RLock()
		total += us.connCount
		us.mu.RUnlock()
	}
	t.usersMu.RUnlock()
	return total
}

// removeConnRef removes the connection reference from connMap on close.
func (t *ConnTracker) removeConnRef(connID string) {
	t.usersMu.Lock()
	delete(t.connMap, connID)
	delete(t.connUUID, connID)
	delete(t.connIP, connID)
	t.usersMu.Unlock()
}

// waitRateLimit consumes n tokens from lim, chunking by lim.Burst() so that
// transfers larger than the burst size never trigger rate.InfDuration from
// ReserveN (which would stall the connection indefinitely).
func waitRateLimit(ctx context.Context, closeCh <-chan struct{}, lim *rate.Limiter, n int) error {
	if lim == nil || n <= 0 {
		return nil
	}
	burst := lim.Burst()
	if burst <= 0 {
		return nil
	}
	for remaining := n; remaining > 0; {
		chunk := remaining
		if chunk > burst {
			chunk = burst
		}
		now := time.Now()
		if !lim.AllowN(now, chunk) {
			resv := lim.ReserveN(now, chunk)
			if !resv.OK() {
				burst = lim.Burst()
				if burst <= 0 {
					return nil
				}
				continue
			}
			if delay := resv.DelayFrom(now); delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
				case <-closeCh:
					timer.Stop()
					resv.Cancel()
					return net.ErrClosed
				case <-ctx.Done():
					timer.Stop()
					resv.Cancel()
					return ctx.Err()
				}
				timer.Stop()
			}
		}
		remaining -= chunk
	}
	return nil
}

// ─── trackedConn (TCP) ──────────────────────────────────────────────────────

// RateLimitedWriter wraps a Writer with non-blocking rate limiting.
// Uses AllowN for instant checks and context-aware waiting when needed.
type RateLimitedWriter struct {
	writer  io.Writer
	limiter *rate.Limiter
	ctx     context.Context
}

// Write implements io.Writer with rate limiting.
// waitRateLimit already chunks token reservations by limiter.Burst(), so Write
// must NOT truncate b (which would violate io.Writer by returning n < len(b), nil).
func (w *RateLimitedWriter) Write(b []byte) (int, error) {
	if w.limiter != nil {
		if err := waitRateLimit(w.ctx, nil, w.limiter, len(b)); err != nil {
			return 0, err
		}
	}
	return w.writer.Write(b)
}

type trackedConn struct {
	net.Conn
	tracker  *ConnTracker
	us       *userStats // per-user stats (upload/download atomics + IP tracking)
	userID   int        // user ID for device tracking
	connID   string
	sourceIP string
	limiter  *rate.Limiter
	ctx      context.Context
	closeCh  chan struct{}
	closed   atomic.Bool
}

func (c *trackedConn) currentLimiter() *rate.Limiter {
	if c.us != nil {
		if lim := c.us.limiter.Load(); lim != nil {
			return lim
		}
	}
	return c.limiter
}

func (c *trackedConn) Read(b []byte) (int, error) {
	if lim := c.currentLimiter(); lim != nil {
		if burst := lim.Burst(); burst > 0 && len(b) > burst {
			b = b[:burst]
		}
	}
	n, err := c.Conn.Read(b)
	if n > 0 {
		if c.us != nil {
			c.us.upload.Add(int64(n)) // 从入站读取 = 用户上传
		}
		if lim := c.currentLimiter(); lim != nil {
			if waitErr := waitRateLimit(c.ctx, c.closeCh, lim, n); waitErr != nil {
				return n, waitErr
			}
		}
	}
	return n, err
}

func (c *trackedConn) Write(b []byte) (int, error) {
	// Apply rate limiting before write (waitRateLimit chunks by Burst without truncating b).
	if lim := c.currentLimiter(); lim != nil {
		if err := waitRateLimit(c.ctx, c.closeCh, lim, len(b)); err != nil {
			return 0, err
		}
	}

	n, err := c.Conn.Write(b)
	if n > 0 && c.us != nil {
		c.us.download.Add(int64(n)) // 向入站写入 = 用户下载
	}
	return n, err
}

func (c *trackedConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		if c.closeCh != nil {
			close(c.closeCh)
		}
		if c.us != nil {
			c.us.removeConn(c.sourceIP)
		}
		c.tracker.removeConnRef(c.connID)
	}
	return c.Conn.Close()
}

// makeCountFunc builds a CountFunc for zero-copy byte counting via sing's
// ReadCounter/WriteCounter unwrap interfaces, checking the user's current
// atomic limiter so dynamic speed-limit updates apply to active connections.
func (c *trackedConn) makeCountFunc(counter *atomic.Int64) N.CountFunc {
	return func(n int64) {
		counter.Add(n)
		if lim := c.currentLimiter(); lim != nil {
			_ = waitRateLimit(c.ctx, c.closeCh, lim, int(n))
		}
	}
}

func (c *trackedConn) UnwrapReader() (io.Reader, []N.CountFunc) {
	if c.us == nil {
		return c.Conn, nil
	}
	return c.Conn, []N.CountFunc{c.makeCountFunc(&c.us.upload)} // 从入站读取 = 用户上传
}

func (c *trackedConn) UnwrapWriter() (io.Writer, []N.CountFunc) {
	if c.us == nil {
		return c.Conn, nil
	}
	return c.Conn, []N.CountFunc{c.makeCountFunc(&c.us.download)} // 向入站写入 = 用户下载
}

func (c *trackedConn) Upstream() any { return c.Conn }

// ReaderReplaceable / WriterReplaceable 必须返回 false，防止 N.UnwrapReader /
// N.UnwrapWriter 直接剥离包装导致流量统计与限速被绕过；零拷贝路径仍通过
// ReadCounter / WriteCounter (UnwrapReader / UnwrapWriter) 正常工作。
func (c *trackedConn) ReaderReplaceable() bool { return false }
func (c *trackedConn) WriterReplaceable() bool { return false }

// ─── trackedPacketConn (UDP / QUIC) ─────────────────────────────────────────

type trackedPacketConn struct {
	N.PacketConn
	tracker  *ConnTracker
	us       *userStats
	userID   int
	connID   string
	sourceIP string
	limiter  *rate.Limiter
	ctx      context.Context
	closeCh  chan struct{}
	closed   atomic.Bool
}

func (c *trackedPacketConn) currentLimiter() *rate.Limiter {
	if c.us != nil {
		if lim := c.us.limiter.Load(); lim != nil {
			return lim
		}
	}
	return c.limiter
}

func (c *trackedPacketConn) ReadPacket(buffer *buf.Buffer) (singM.Socksaddr, error) {
	dest, err := c.PacketConn.ReadPacket(buffer)
	if err == nil {
		n := int64(buffer.Len())
		if c.us != nil {
			c.us.upload.Add(n) // 从入站读取 = 用户上传
		}
		if lim := c.currentLimiter(); lim != nil {
			if waitErr := waitRateLimit(c.ctx, c.closeCh, lim, int(n)); waitErr != nil {
				return dest, waitErr
			}
		}
	}
	return dest, err
}

func (c *trackedPacketConn) WritePacket(buffer *buf.Buffer, dest singM.Socksaddr) error {
	n := int64(buffer.Len())

	// Apply rate limiting before write
	if lim := c.currentLimiter(); lim != nil {
		if err := waitRateLimit(c.ctx, c.closeCh, lim, int(n)); err != nil {
			return err
		}
	}

	err := c.PacketConn.WritePacket(buffer, dest)
	if err == nil && c.us != nil {
		c.us.download.Add(n) // 向入站写入 = 用户下载
	}
	return err
}

func (c *trackedPacketConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		if c.closeCh != nil {
			close(c.closeCh)
		}
		if c.us != nil {
			c.us.removeConn(c.sourceIP)
		}
		c.tracker.removeConnRef(c.connID)
	}
	return c.PacketConn.Close()
}

func (c *trackedPacketConn) makeCountFunc(counter *atomic.Int64) N.CountFunc {
	return func(n int64) {
		counter.Add(n)
		if lim := c.currentLimiter(); lim != nil {
			_ = waitRateLimit(c.ctx, c.closeCh, lim, int(n))
		}
	}
}

func (c *trackedPacketConn) UnwrapPacketReader() (N.PacketReader, []N.CountFunc) {
	if c.us == nil {
		return c.PacketConn, nil
	}
	return c.PacketConn, []N.CountFunc{c.makeCountFunc(&c.us.upload)}
}

func (c *trackedPacketConn) UnwrapPacketWriter() (N.PacketWriter, []N.CountFunc) {
	if c.us == nil {
		return c.PacketConn, nil
	}
	return c.PacketConn, []N.CountFunc{c.makeCountFunc(&c.us.download)}
}

func (c *trackedPacketConn) Upstream() any { return c.PacketConn }

// ReaderReplaceable / WriterReplaceable 禁止提前剥离包装，以便快速路径保留计数及限速回调。
func (c *trackedPacketConn) ReaderReplaceable() bool { return false }
func (c *trackedPacketConn) WriterReplaceable() bool { return false }
