package xray

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"sync"
	"sync/atomic"
	"time"
	_ "unsafe"

	xrayDispatcher "github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"

	"github.com/cedar2025/xboard-node/internal/nlog"
)

// Access xray's internal config creator registry so we can replace the
// default dispatcher factory with ours. This runs AFTER xray's init()
// functions because our package imports xray (dependency order guarantee).
//
//go:linkname typeCreatorRegistry github.com/xtls/xray-core/common.typeCreatorRegistry
var typeCreatorRegistry map[reflect.Type]common.ConfigCreator

var origDispatcherFactory common.ConfigCreator

// globalLimitDispatcher is set when the factory creates a LimitDispatcher.
// The Xray kernel reads it to configure limits and get connections.
var globalLimitDispatcher atomic.Pointer[LimitDispatcher]

func init() {
	configType := reflect.TypeOf((*xrayDispatcher.Config)(nil))
	origDispatcherFactory = typeCreatorRegistry[configType]
	typeCreatorRegistry[configType] = limitDispatcherFactory
}

func limitDispatcherFactory(ctx context.Context, config interface{}) (interface{}, error) {
	orig, err := origDispatcherFactory(ctx, config)
	if err != nil {
		return nil, err
	}
	inner, ok := orig.(routing.Dispatcher)
	if !ok {
		return orig, nil
	}
	ld := &LimitDispatcher{
		inner:      orig,
		innerDisp:  inner,
		limitedIPs: make(map[string]map[string]int),
	}
	globalLimitDispatcher.Store(ld)
	nlog.Core().Debug("xray: limit dispatcher installed")
	return ld, nil
}

// LimitDispatcher wraps xray's DefaultDispatcher to enforce per-user
// admission checks before a request is dispatched into xray-core.
//
// It intentionally does NOT mutate transport.Link.Reader/Writer. Xray's
// mux/XUDP close path requires the original concrete *pipe.Reader to remain
// intact, so the dispatcher is limited to gate-keeping and safe connection
// lifecycle bookkeeping.
type LimitDispatcher struct {
	inner     interface{}        // original DefaultDispatcher (Feature + Dispatcher)
	innerDisp routing.Dispatcher // same object, typed as Dispatcher

	// limitedUsers: users with device limit > 0, protected by mu.
	// Needs deterministic IP ordering for kick decisions.
	mu           sync.RWMutex
	limitedIPs   map[string]map[string]int // email → sourceIP → refcount
	deviceLimits map[string]int            // email → max devices
	speedLimits  map[string]int            // email → speed limit Mbps (used to disable kernel splice bypass)
	emailToUID   map[string]int            // email → panel user ID

	// unlimitedIPs: users without device limit — sync.Map for lock-free access.
	// Each entry is *ipCounter{ips sync.Map}.
	unlimitedIPs sync.Map // email → *ipCounter

	// globalDevices: cross-node device IP snapshot from panel (sync.devices).
	globalMu         sync.RWMutex
	globalDevices    map[int]map[string]struct{}
	globalLastUpdate time.Time

	connCount atomic.Int64 // total active connections tracked by dispatcher
}

// ipCounter tracks IPs for unlimited users with a per-user mutex to avoid
// global contention while preventing LoadOrStore/Delete races.
type ipCounter struct {
	mu  sync.Mutex
	ips map[string]int
}

func (ic *ipCounter) add(ip string) {
	ic.mu.Lock()
	if ic.ips == nil {
		ic.ips = make(map[string]int)
	}
	ic.ips[ip]++
	ic.mu.Unlock()
}

func (ic *ipCounter) remove(ip string) bool {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	if ic.ips == nil {
		return false
	}
	n, ok := ic.ips[ip]
	if !ok || n <= 0 {
		return false
	}
	if n == 1 {
		delete(ic.ips, ip)
	} else {
		ic.ips[ip] = n - 1
	}
	return true
}

// aliveIPs returns a snapshot of distinct IPs.
func (ic *ipCounter) aliveIPs() map[string]bool {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	result := make(map[string]bool, len(ic.ips))
	for ip, n := range ic.ips {
		if n > 0 {
			result[ip] = true
		}
	}
	return result
}

// ─── routing.Dispatcher ──────────────────────────────────────────────────────

func (d *LimitDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	email, sourceIP, isTCP, err := d.identifyAndCheck(ctx, dest)
	if err != nil {
		return nil, err
	}

	link, err := d.innerDisp.Dispatch(ctx, dest)
	if err != nil {
		if email != "" && sourceIP != "" {
			d.delConn(email, sourceIP)
		}
		return nil, err
	}

	if email != "" {
		release := d.trackLink(link, email, sourceIP, isTCP)
		if ctx != nil && ctx.Done() != nil {
			stopAfter := context.AfterFunc(ctx, release)
			if cw := findCloseTrackingWriter(link.Writer); cw != nil {
				cw.setStopAfter(stopAfter)
			}
		}
	}
	return link, nil
}

func (d *LimitDispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	email, sourceIP, isTCP, err := d.identifyAndCheck(ctx, dest)
	if err != nil {
		return err
	}

	if email != "" {
		release := d.trackLink(link, email, sourceIP, isTCP)
		defer release()
	}
	return d.innerDisp.DispatchLink(ctx, dest, link)
}

// identifyAndCheck extracts user identity from the session context, enforces
// device limits, and returns the user's email, source IP, and TCP flag.
// Returns a non-nil error only when the connection should be rejected.
func (d *LimitDispatcher) identifyAndCheck(ctx context.Context, dest net.Destination) (email, sourceIP string, isTCP bool, err error) {
	si := session.InboundFromContext(ctx)
	if si == nil || si.User == nil || len(si.User.Email) == 0 {
		return "", "", false, nil
	}
	email = si.User.Email
	if si.Source.Address != nil {
		if si.Source.Address.Family().IsIP() {
			sourceIP = si.Source.Address.IP().String()
		} else {
			sourceIP = si.Source.Address.String()
		}
	}
	isTCP = dest.Network == net.Network_TCP

	if d.checkDeviceLimit(email, sourceIP, isTCP) {
		nlog.Core().Debug("xray: device limit exceeded", "email", email, "ip", sourceIP)
		return "", "", false, errors.New("device limit exceeded for " + email)
	}

	// Disable Linux kernel splice(2) for speed-limited users. Otherwise VLESS
	// Vision, SOCKS5, and HTTP can enter CopyRawConnIfExist's tc.ReadFrom path,
	// bypassing RateLimitWriter (0% bandwidth limit) and SizeStatWriter stats.
	if d.hasSpeedLimit(email) {
		si.CanSpliceCopy = 3
	}
	return email, sourceIP, isTCP, nil
}

// trackLink 跟踪连接生命周期，并保持 Reader 不变以兼容 mux/XUDP。
// Vision 的直拷路径需要识别最外层 SizeStatWriter，因此将关闭跟踪器放在其内部。
// 返回幂等的释放函数，供 DispatchLink 退出或 ctx 取消时归还计数。
func (d *LimitDispatcher) trackLink(link *transport.Link, email, sourceIP string, _ bool) func() {
	d.connCount.Add(1)

	tracker := &closeTrackingWriter{}
	onClose := func() {
		if sourceIP != "" {
			d.delConn(email, sourceIP)
		}
		d.connCount.Add(-1)
	}
	tracker.onClose = onClose
	release := func() {
		tracker.release()
	}
	if sw, ok := link.Writer.(*xrayDispatcher.SizeStatWriter); ok {
		tracker.Writer = sw.Writer
		sw.Writer = tracker
		return release
	}
	tracker.Writer = link.Writer
	link.Writer = tracker
	return release
}

// ─── features.Feature (delegated) ───────────────────────────────────────────

func (d *LimitDispatcher) Type() interface{} { return routing.DispatcherType() }

func (d *LimitDispatcher) Start() error {
	if s, ok := d.inner.(interface{ Start() error }); ok {
		return s.Start()
	}
	return nil
}

func (d *LimitDispatcher) Close() error {
	if c, ok := d.inner.(interface{ Close() error }); ok {
		return c.Close()
	}
	return nil
}

// ─── Limit management (called by Xray kernel) ──────────────────────────────

func (d *LimitDispatcher) UpdateLimits(emailToUID map[string]int, deviceLimits, speedLimits map[string]int) {
	d.mu.Lock()
	d.emailToUID = emailToUID
	d.deviceLimits = deviceLimits
	d.speedLimits = speedLimits
	d.mu.Unlock()
}

func (d *LimitDispatcher) hasSpeedLimit(email string) bool {
	d.mu.RLock()
	limit := d.speedLimits[email]
	d.mu.RUnlock()
	return limit > 0
}

// UpdateGlobalDevices syncs cross-node active device IPs from the panel.
func (d *LimitDispatcher) UpdateGlobalDevices(users map[int][]string) {
	copied := make(map[int]map[string]struct{}, len(users))
	for uid, ips := range users {
		set := make(map[string]struct{}, len(ips))
		for _, ip := range ips {
			if ip != "" {
				set[ip] = struct{}{}
			}
		}
		copied[uid] = set
	}
	d.globalMu.Lock()
	d.globalDevices = copied
	d.globalLastUpdate = time.Now()
	d.globalMu.Unlock()
}

// ClearGlobalDevices clears cached cross-node device IPs (e.g. on WS disconnect).
func (d *LimitDispatcher) ClearGlobalDevices() {
	d.globalMu.Lock()
	d.globalDevices = nil
	d.globalLastUpdate = time.Time{}
	d.globalMu.Unlock()
}

func (d *LimitDispatcher) ResetConns() {
	d.mu.Lock()
	d.limitedIPs = make(map[string]map[string]int)
	d.mu.Unlock()

	// Clear unlimited IPs
	d.unlimitedIPs.Range(func(key, _ interface{}) bool {
		d.unlimitedIPs.Delete(key)
		return true
	})

	d.connCount.Store(0)
}

// GetConnectionState returns dispatcher-tracked alive IPs and connection count.
// Traffic bytes are intentionally left to xray's built-in stats pipeline.
func (d *LimitDispatcher) GetConnectionState() (aliveIPs map[int]map[string]bool, connCount int) {
	aliveIPs = make(map[int]map[string]bool)

	// Hold RLock while reading limitedIPs and its inner maps to prevent
	// concurrent map iteration and map write crashes.
	d.mu.RLock()
	emailToUID := d.emailToUID
	for email, ipsMap := range d.limitedIPs {
		uid := emailToUID[email]
		if uid == 0 {
			continue
		}
		ipSet := make(map[string]bool, len(ipsMap))
		for ip, count := range ipsMap {
			if count > 0 {
				ipSet[ip] = true
			}
		}
		if len(ipSet) > 0 {
			aliveIPs[uid] = ipSet
		}
	}
	d.mu.RUnlock()

	// Collect IPs from unlimited users.
	d.unlimitedIPs.Range(func(key, value interface{}) bool {
		email := key.(string)
		uid := emailToUID[email]
		if uid == 0 {
			return true
		}
		ic := value.(*ipCounter)
		if ips := ic.aliveIPs(); len(ips) > 0 {
			// Merge with limited IPs if any
			if existing, ok := aliveIPs[uid]; ok {
				for ip := range ips {
					existing[ip] = true
				}
			} else {
				aliveIPs[uid] = ips
			}
		}
		return true
	})

	connCount = int(d.connCount.Load())
	return
}

// ─── Internal helpers ───────────────────────────────────────────────────────

// checkDeviceLimit enforces per-user device limits for both TCP and UDP traffic.
// Fast path: unlimited users use per-user ipCounter via sync.Map.
// Slow path: limited users use RWMutex with local + global IP merging and deterministic ordering.
func (d *LimitDispatcher) checkDeviceLimit(email, sourceIP string, _ bool) bool {
	if sourceIP == "" {
		return false
	}

	d.mu.RLock()
	limit, hasLimit := d.deviceLimits[email]
	d.mu.RUnlock()

	// Fast path: no device limit — use per-user ipCounter.
	if !hasLimit || limit <= 0 {
		v, _ := d.unlimitedIPs.LoadOrStore(email, &ipCounter{})
		v.(*ipCounter).add(sourceIP)
		return false
	}

	// Slow path: user has device limit — check and increment atomically under
	// a single write lock so concurrent connections from distinct IPs cannot
	// bypass the device limit.
	d.mu.Lock()
	defer d.mu.Unlock()

	limit, hasLimit = d.deviceLimits[email]
	if !hasLimit || limit <= 0 {
		v, _ := d.unlimitedIPs.LoadOrStore(email, &ipCounter{})
		v.(*ipCounter).add(sourceIP)
		return false
	}
	uid := d.emailToUID[email]

	ips := d.limitedIPs[email]
	if ips == nil {
		ips = make(map[string]int)
		d.limitedIPs[email] = ips
	}

	// Include any connections still open from before a DeviceLimit 0 -> >0 transition.
	var unlimitedAlive map[string]bool
	if v, ok := d.unlimitedIPs.Load(email); ok {
		unlimitedAlive = v.(*ipCounter).aliveIPs()
	}

	if ips[sourceIP] > 0 || unlimitedAlive[sourceIP] {
		ips[sourceIP]++
		return false
	}

	localCount := len(ips)
	for ip := range unlimitedAlive {
		if ips[ip] == 0 {
			localCount++
		}
	}

	// Cannot evict active Xray connections locally, so reject unseen local IPs
	// once local active IPs already reach the limit.
	if localCount >= limit {
		return true
	}

	var globalIPs map[string]struct{}
	d.globalMu.RLock()
	globalFresh := !d.globalLastUpdate.IsZero() && time.Since(d.globalLastUpdate) <= 60*time.Second
	if globalFresh && uid != 0 && d.globalDevices != nil {
		globalIPs = d.globalDevices[uid]
	}
	d.globalMu.RUnlock()

	if globalIPs != nil {
		if _, knownGlobally := globalIPs[sourceIP]; knownGlobally {
			ips[sourceIP]++
			return false
		}
		allIPs := make(map[string]struct{}, localCount+len(globalIPs))
		for ip := range ips {
			allIPs[ip] = struct{}{}
		}
		for ip := range unlimitedAlive {
			allIPs[ip] = struct{}{}
		}
		for ip := range globalIPs {
			allIPs[ip] = struct{}{}
		}
		if len(allIPs) < limit {
			ips[sourceIP]++
			return false
		}
		ipList := make([]string, 0, len(allIPs)+1)
		for ip := range allIPs {
			ipList = append(ipList, ip)
		}
		ipList = append(ipList, sourceIP)
		sort.Strings(ipList)
		for i := 0; i < limit && i < len(ipList); i++ {
			if ipList[i] == sourceIP {
				ips[sourceIP]++
				return false
			}
		}
		return true
	}

	ips[sourceIP]++
	return false
}

// delConn decrements the IP refcount when a connection closes.
func (d *LimitDispatcher) delConn(email, sourceIP string) {
	if sourceIP == "" {
		return
	}
	// Decrement from unlimitedIPs only if sourceIP is actually tracked there.
	// If the user transitioned from unlimited to limited, new connections are
	// tracked in limitedIPs and must fall through to limitedIPs cleanup.
	if v, ok := d.unlimitedIPs.Load(email); ok {
		if v.(*ipCounter).remove(sourceIP) {
			return
		}
	}

	// Limited user — use write lock.
	d.mu.Lock()
	defer d.mu.Unlock()
	if ips, ok := d.limitedIPs[email]; ok {
		ips[sourceIP]--
		if ips[sourceIP] <= 0 {
			delete(ips, sourceIP)
		}
		if len(ips) == 0 {
			delete(d.limitedIPs, email)
		}
	}
}

type closeTrackingWriter struct {
	buf.Writer
	onClose   func()
	closed    atomic.Bool
	stopMu    sync.Mutex
	stopAfter func() bool
}

func (w *closeTrackingWriter) setStopAfter(fn func() bool) {
	w.stopMu.Lock()
	if w.closed.Load() {
		w.stopMu.Unlock()
		fn()
		return
	}
	w.stopAfter = fn
	w.stopMu.Unlock()
}

func (w *closeTrackingWriter) release() {
	if w.closed.CompareAndSwap(false, true) {
		w.stopMu.Lock()
		stop := w.stopAfter
		w.stopAfter = nil
		w.stopMu.Unlock()
		if stop != nil {
			stop()
		}
		if w.onClose != nil {
			w.onClose()
		}
	}
}

func findCloseTrackingWriter(w buf.Writer) *closeTrackingWriter {
	if cw, ok := w.(*closeTrackingWriter); ok {
		return cw
	}
	if sw, ok := w.(*xrayDispatcher.SizeStatWriter); ok {
		if cw, ok := sw.Writer.(*closeTrackingWriter); ok {
			return cw
		}
	}
	return nil
}

func (w *closeTrackingWriter) Close() error {
	w.release()
	return common.Close(w.Writer)
}

func (w *closeTrackingWriter) Interrupt() {
	w.release()
	common.Interrupt(w.Writer)
}
