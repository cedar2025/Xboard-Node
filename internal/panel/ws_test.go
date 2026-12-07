package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// fakeWSServer simulates a minimal Workerman-style WS server for testing.
// It authenticates via token/node_id query params, sends auth.success, then
// delivers the provided events and handles pongs until the client disconnects.
func fakeWSServer(t *testing.T, events []wsMessage) *httptest.Server {
	t.Helper()
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Validate query params
		q := r.URL.Query()
		if q.Get("token") == "" || q.Get("node_id") == "" {
			http.Error(w, "missing auth params", http.StatusUnauthorized)
			return
		}

		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Logf("upgrade error: %v", err)
			return
		}
		defer conn.Close()

		// Send auth.success
		if err := conn.WriteJSON(wsMessage{Event: "auth.success"}); err != nil {
			return
		}

		// Send test events
		for _, evt := range events {
			time.Sleep(50 * time.Millisecond)
			if err := conn.WriteJSON(evt); err != nil {
				return
			}
		}

		// Handle pongs/messages until connection closes
		for {
			var msg wsMessage
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
			if msg.Event == "pong" {
				// Client pong — acknowledged
			}
		}
	}))
}

func TestWSClient_ConnectAndReceiveDataEvents(t *testing.T) {
	configPayload := syncConfigPayload{
		Config:    NodeConfig{Protocol: "vless", ServerPort: 443},
		Timestamp: 1234,
	}
	usersPayload := syncUsersPayload{
		Users:     []User{{ID: 1, UUID: "abc", SpeedLimit: 100, DeviceLimit: 3}},
		Timestamp: 1235,
	}

	configData, _ := json.Marshal(configPayload)
	usersData, _ := json.Marshal(usersPayload)

	events := []wsMessage{
		{Event: WSEventSyncConfig, Data: configData},
		{Event: WSEventSyncUsers, Data: usersData},
	}
	server := fakeWSServer(t, events)
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	var mu sync.Mutex
	var received []WSEvent

	ws := NewWSClient("ws://"+host, "test-token", 1, WSClientConfig{}, func(event WSEvent) {
		mu.Lock()
		received = append(received, event)
		mu.Unlock()
	}, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go ws.Run(ctx)

	// Wait for events
	deadline := time.After(1500 * time.Millisecond)
	for {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 2 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for events, got %d", n)
		case <-time.After(50 * time.Millisecond):
		}
	}

	mu.Lock()
	defer mu.Unlock()

	if len(received) != 2 {
		t.Fatalf("expected 2 events, got %d", len(received))
	}

	// Verify config event
	if received[0].Type != WSEventSyncConfig {
		t.Errorf("event[0].Type = %q, want %q", received[0].Type, WSEventSyncConfig)
	}
	if received[0].Config == nil {
		t.Fatal("event[0].Config is nil")
	}
	if received[0].Config.Protocol != "vless" {
		t.Errorf("config.Protocol = %q, want %q", received[0].Config.Protocol, "vless")
	}
	if received[0].Config.ServerPort != 443 {
		t.Errorf("config.ServerPort = %d, want 443", received[0].Config.ServerPort)
	}

	// Verify users event
	if received[1].Type != WSEventSyncUsers {
		t.Errorf("event[1].Type = %q, want %q", received[1].Type, WSEventSyncUsers)
	}
	if len(received[1].Users) != 1 {
		t.Fatalf("expected 1 user, got %d", len(received[1].Users))
	}
	if received[1].Users[0].UUID != "abc" {
		t.Errorf("user.UUID = %q, want %q", received[1].Users[0].UUID, "abc")
	}

	if !ws.IsConnected() {
		t.Error("expected IsConnected() = true while server is running")
	}
}

func TestWSClient_ReconnectOnDisconnect(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	var mu sync.Mutex
	connectCount := 0

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}

		mu.Lock()
		connectCount++
		count := connectCount
		mu.Unlock()

		// Send auth.success
		conn.WriteJSON(wsMessage{Event: "auth.success"})

		// Close immediately on first connection to trigger reconnect
		if count == 1 {
			conn.Close()
			return
		}

		// Keep second connection alive
		for {
			var msg wsMessage
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
		}
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")
	ws := NewWSClient("ws://"+host, "reconnect-token", 1, WSClientConfig{}, func(WSEvent) {}, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go ws.Run(ctx)

	// Wait for reconnection
	deadline := time.After(4 * time.Second)
	for {
		mu.Lock()
		n := connectCount
		mu.Unlock()
		if n >= 2 {
			break
		}
		select {
		case <-deadline:
			mu.Lock()
			t.Fatalf("expected at least 2 connections, got %d", connectCount)
			mu.Unlock()
		case <-time.After(100 * time.Millisecond):
		}
	}

	if !ws.IsConnected() {
		t.Error("expected IsConnected() = true after reconnect")
	}
}

// TestWSClient_CancelBlockedRead 验证面板不响应时取消能唤醒认证及后续读取。
func TestWSClient_CancelBlockedRead(t *testing.T) {
	for _, authenticated := range []bool{false, true} {
		t.Run(strconv.FormatBool(authenticated), func(t *testing.T) {
			ready := make(chan struct{})
			release := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
				if err != nil {
					return
				}
				defer conn.Close()
				if authenticated {
					if err := conn.WriteJSON(wsMessage{Event: "auth.success"}); err != nil {
						return
					}
				}
				close(ready)
				<-release
			}))
			defer server.Close()
			defer close(release)
			status := make(chan struct{}, 1)
			ws := NewWSClient("ws"+strings.TrimPrefix(server.URL, "http"), "token", 1, WSClientConfig{}, nil, func(s WSStatusChange) {
				if s.Connected {
					status <- struct{}{}
				}
			}, nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			go func() { ws.Run(ctx); close(done) }()
			select {
			case <-ready:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for ws server accept")
			}
			if authenticated {
				select {
				case <-status:
				case <-time.After(time.Second):
					t.Fatal("认证未完成")
				}
			}
			cancel()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("取消后读取仍被阻塞")
			}
		})
	}
}

// TestWSClient_AuthReadDeadline 验证认证超时及成功后读取期限被清除。
func TestWSClient_AuthReadDeadline(t *testing.T) {
	for _, authenticated := range []bool{false, true} {
		t.Run(strconv.FormatBool(authenticated), func(t *testing.T) {
			release := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
				if err != nil {
					return
				}
				defer conn.Close()
				if authenticated {
					_ = conn.WriteJSON(wsMessage{Event: "auth.success"})
				}
				<-release
			}))
			defer server.Close()
			defer close(release)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			status := make(chan struct{}, 1)
			client := NewWSClient("ws"+strings.TrimPrefix(server.URL, "http"), "token", 1, WSClientConfig{HandshakeTimeout: 100 * time.Millisecond}, nil, func(s WSStatusChange) {
				if s.Connected {
					status <- struct{}{}
				}
			}, nil)
			done := make(chan error, 1)
			go func() { done <- client.connect(ctx) }()
			if authenticated {
				select {
				case <-status:
				case <-time.After(time.Second):
					t.Fatal("认证未完成")
				}
				select {
				case err := <-done:
					t.Fatalf("认证后读取意外超时: %v", err)
				case <-time.After(300 * time.Millisecond):
				}
				cancel()
			}
			select {
			case err := <-done:
				if !authenticated && err == nil {
					t.Fatal("预期认证读取超时")
				}
			case <-time.After(time.Second):
				t.Fatal("认证读取未超时或取消未生效")
			}
		})
	}
}

func TestWSClient_FallbackWhenNoServer(t *testing.T) {
	ws := NewWSClient("ws://127.0.0.1:19999", "fallback-token", 1, WSClientConfig{}, func(WSEvent) {}, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	go ws.Run(ctx)

	time.Sleep(500 * time.Millisecond)
	if ws.IsConnected() {
		t.Error("expected IsConnected() = false when no server")
	}
}

// TestWSClient_DeviceSnapshot 验证设备快照兼容不同 JSON 结构且拒绝无效数据。
func TestWSClient_DeviceSnapshot(t *testing.T) {
	tests := []struct {
		name  string
		data  string
		want  map[int][]string
		valid bool
	}{
		{"array", `{"users":{"15029":["1.2.3.4","5.6.7.8"]},"node_id":7}`, map[int][]string{15029: {"1.2.3.4", "5.6.7.8"}}, true},
		{"sparse", `{"users":{"15029":{"10":"5.6.7.8","2":"1.2.3.4"}},"node_id":7}`, map[int][]string{15029: {"1.2.3.4", "5.6.7.8"}}, true},
		{"empty users", `{"users":[],"node_id":7}`, map[int][]string{}, true},
		{"empty devices", `{"users":{"15029":[]},"node_id":7}`, map[int][]string{15029: {}}, true},
		{"invalid IP", `{"users":{"15029":[42]},"node_id":7}`, nil, false},
		{"invalid index", `{"users":{"15029":{"01":"1.2.3.4"}},"node_id":7}`, nil, false},
		{"invalid user", `{"users":{"x":["1.2.3.4"]},"node_id":7}`, nil, false},
		{"nonempty users array", `{"users":[["1.2.3.4"]],"node_id":7}`, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var received []WSEvent
			ws := NewWSClient("", "", 0, WSClientConfig{}, func(event WSEvent) {
				received = append(received, event)
			}, nil, nil)
			ws.handleDataEvent(wsMessage{Event: WSEventSyncDevices, Data: json.RawMessage(tt.data)})
			if !tt.valid {
				if len(received) != 0 {
					t.Fatalf("invalid payload delivered: %+v", received)
				}
				return
			}
			if len(received) != 1 || received[0].NodeID != 7 || !reflect.DeepEqual(received[0].DeviceUsers, tt.want) {
				t.Fatalf("received = %+v, want users %v and node ID 7", received, tt.want)
			}
		})
	}
}

// TestWSClient_UserSnapshots 区分有效的空快照和缺失的用户数据。
func TestWSClient_UserSnapshots(t *testing.T) {
	for _, tt := range []struct {
		name  string
		data  string
		valid bool
	}{
		{"empty", `{"users":[],"node_id":7}`, true},
		{"missing", `{"node_id":7}`, false},
		{"null", `{"users":null,"node_id":7}`, false},
		{"invalid", `{"users":{},"node_id":7}`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var received []WSEvent
			ws := NewWSClient("", "", 0, WSClientConfig{}, func(event WSEvent) {
				received = append(received, event)
			}, nil, nil)
			ws.handleDataEvent(wsMessage{Event: WSEventSyncUsers, Data: json.RawMessage(tt.data)})
			if !tt.valid {
				if len(received) != 0 {
					t.Fatalf("invalid snapshot delivered: %+v", received)
				}
				return
			}
			if len(received) != 1 || received[0].Users == nil || len(received[0].Users) != 0 || received[0].NodeID != 7 {
				t.Fatalf("expected non-nil empty snapshot for node 7, got %+v", received)
			}
		})
	}
}

func TestWSClient_UserDeltaEvent(t *testing.T) {
	deltaPayload := syncUserDeltaPayload{
		Action:    "add",
		Users:     []User{{ID: 42, UUID: "delta-uuid"}},
		Timestamp: 1236,
	}
	deltaData, _ := json.Marshal(deltaPayload)

	events := []wsMessage{
		{Event: WSEventSyncUserDelta, Data: deltaData},
	}
	server := fakeWSServer(t, events)
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	var mu sync.Mutex
	var received []WSEvent

	ws := NewWSClient("ws://"+host, "delta-token", 1, WSClientConfig{}, func(event WSEvent) {
		mu.Lock()
		received = append(received, event)
		mu.Unlock()
	}, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go ws.Run(ctx)

	deadline := time.After(1500 * time.Millisecond)
	for {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("timed out waiting for delta event")
		case <-time.After(50 * time.Millisecond):
		}
	}

	mu.Lock()
	defer mu.Unlock()

	if received[0].Type != WSEventSyncUserDelta {
		t.Errorf("event.Type = %q, want %q", received[0].Type, WSEventSyncUserDelta)
	}
	if received[0].DeltaAction != "add" {
		t.Errorf("event.DeltaAction = %q, want %q", received[0].DeltaAction, "add")
	}
	if len(received[0].DeltaUsers) != 1 || received[0].DeltaUsers[0].ID != 42 {
		t.Errorf("unexpected DeltaUsers: %+v", received[0].DeltaUsers)
	}
}

func TestWSDecodeDuplicateNumericUserID(t *testing.T) {
	_, err := decodeDeviceUsers(map[string]interface{}{"1": []interface{}{}, "01": []interface{}{}})
	if err == nil || !strings.Contains(err.Error(), "duplicate user ID") {
		t.Fatalf("expected duplicate user ID error, got %v", err)
	}
}

func TestWSRetryDeduplicatesDisconnect(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) <= 2 {
			http.Error(w, "retry", http.StatusServiceUnavailable)
			return
		}
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.WriteJSON(wsMessage{Event: "auth.success"})
		var msg wsMessage
		_ = conn.ReadJSON(&msg)
	}))
	defer server.Close()
	statuses := make(chan bool, 8)
	client := NewWSClient("ws"+strings.TrimPrefix(server.URL, "http"), "token", 1, WSClientConfig{BackoffInitial: time.Millisecond, BackoffMax: 2 * time.Millisecond}, nil, func(s WSStatusChange) { statuses <- s.Connected }, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { client.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	for _, want := range []bool{false, true} {
		select {
		case got := <-statuses:
			if got != want {
				t.Fatalf("status = %v, want %v", got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for retry status")
		}
	}
	if attempts.Load() < 3 {
		t.Fatalf("attempts = %d, want >= 3", attempts.Load())
	}
}

func TestWSRawConcurrentSend(t *testing.T) {
	const count = 12
	received := make(chan wsMessage, count)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		if conn.WriteJSON(wsMessage{Event: "auth.success"}) != nil {
			return
		}
		for i := 0; i < count; i++ {
			var msg wsMessage
			if conn.ReadJSON(&msg) != nil {
				return
			}
			received <- msg
		}
	}))
	defer server.Close()
	client := NewWSClient("ws"+strings.TrimPrefix(server.URL, "http"), "token", 1, WSClientConfig{}, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- client.connect(ctx) }()
	defer func() { cancel(); <-done }()
	deadline := time.After(2 * time.Second)
	for client.writeCh.Load() == nil {
		select {
		case <-deadline:
			t.Fatal("timed out waiting for writeCh")
		case <-time.After(time.Millisecond):
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); client.SendRaw("custom", json.RawMessage(fmt.Sprintf(`{"id":%d}`, i))) }(i)
	}
	wg.Wait()
	seen := make(map[int]bool)
	for i := 0; i < count; i++ {
		select {
		case msg := <-received:
			var data struct {
				ID int `json:"id"`
			}
			if err := json.Unmarshal(msg.Data, &data); err != nil || msg.Event != "custom" || seen[data.ID] {
				t.Fatalf("unexpected msg: %+v, err: %v", msg, err)
			}
			seen[data.ID] = true
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for raw msg")
		}
	}
}
