package machine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/panel"
	"github.com/gorilla/websocket"
)

func TestFinishNodeAllowsRediscovery(t *testing.T) {
	o := New(&config.Config{Machine: &config.MachineConfig{}})
	ctx, cancel := context.WithCancel(context.Background())
	h := &nodeHandle{cancel: cancel, done: make(chan struct{}), mailbox: controlplane.NewNodeMailbox()}
	o.nodes[1] = h
	o.mailboxes[1] = h.mailbox
	o.statuses[1] = make(chan controlplane.StatusChange, 1)

	o.finishNode(1, h)
	if _, ok := o.nodes[1]; ok {
		t.Fatal("exited node remains registered")
	}
	if _, ok := o.mailboxes[1]; ok {
		t.Fatal("exited node mailbox remains registered")
	}
	if _, ok := o.statuses[1]; ok {
		t.Fatal("exited node status remains registered")
	}
	select {
	case <-h.done:
	default:
		t.Fatal("node completion was not signaled")
	}
	if ctx.Err() == nil {
		t.Fatal("node context was not canceled")
	}
}

func TestFinishOldNodePreservesNewNode(t *testing.T) {
	o := New(&config.Config{Machine: &config.MachineConfig{}})
	old := &nodeHandle{cancel: func() {}, done: make(chan struct{})}
	current := &nodeHandle{cancel: func() {}, done: make(chan struct{}), mailbox: controlplane.NewNodeMailbox()}
	o.nodes[1] = current
	o.mailboxes[1] = current.mailbox
	status := make(chan controlplane.StatusChange, 1)
	o.statuses[1] = status

	o.finishNode(1, old)
	if o.nodes[1] != current || o.mailboxes[1] != current.mailbox || o.statuses[1] != status {
		t.Fatal("old node cleanup removed current node state")
	}
}

func TestSyncNodesEventsCoalesce(t *testing.T) {
	o := New(&config.Config{Machine: &config.MachineConfig{}})
	for i := 0; i < 100; i++ {
		o.onWSEvent(panel.WSEvent{Type: panel.WSEventSyncNodes})
	}
	if got := len(o.discoveryCh); got != 1 {
		t.Fatalf("expected one queued discovery, got %d", got)
	}
}

func TestStartNodeAfterShutdownOrCancel(t *testing.T) {
	o := New(&config.Config{Machine: &config.MachineConfig{}})
	o.stopAll()
	o.startNode(context.Background(), panel.MachineNode{ID: 1})
	if len(o.nodes) != 0 {
		t.Fatal("started a node after shutdown")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	o = New(&config.Config{Machine: &config.MachineConfig{}})
	o.startNode(ctx, panel.MachineNode{ID: 2})
	if len(o.nodes) != 0 {
		t.Fatal("started a node after cancellation")
	}
}

func TestOnWSEventUsesPerNodeSwitchedKernel(t *testing.T) {
	o := New(&config.Config{
		Machine: &config.MachineConfig{MachineID: 1, Token: "tok"},
		Kernel:  config.KernelConfig{Type: "singbox"},
	})
	mb := controlplane.NewNodeMailbox()
	mb.MarkReady()
	o.mailboxes[5] = mb
	o.nodeKernels[5] = config.KernelConfig{Type: "xray"}

	o.onWSEvent(panel.WSEvent{
		Type:   panel.WSEventSyncConfig,
		NodeID: 5,
		Config: &panel.NodeConfig{
			Protocol:   "vless",
			ServerPort: 443,
			Network:    "xhttp",
		},
	})

	state := mb.DrainIfReady()
	if !state.HasConfig || state.Config == nil || state.Config.Network != "xhttp" {
		t.Fatalf("expected xhttp config to be delivered using per-node xray kernel, got %+v", state)
	}
}

func TestOnWSEventBroadcastsGlobalSyncDevices(t *testing.T) {
	o := New(&config.Config{
		Machine: &config.MachineConfig{MachineID: 1, Token: "tok"},
		Kernel:  config.KernelConfig{Type: "xray"},
	})
	mb1 := controlplane.NewNodeMailbox()
	mb2 := controlplane.NewNodeMailbox()
	mb1.MarkReady()
	mb2.MarkReady()
	o.mailboxes[1] = mb1
	o.mailboxes[2] = mb2

	o.onWSEvent(panel.WSEvent{
		Type:        panel.WSEventSyncDevices,
		NodeID:      0,
		DeviceUsers: map[int][]string{7: {"1.2.3.4"}},
	})

	s1 := mb1.DrainIfReady()
	s2 := mb2.DrainIfReady()
	if !s1.HasDevices || len(s1.DeviceUsers[7]) != 1 || s1.DeviceUsers[7][0] != "1.2.3.4" {
		t.Fatalf("node 1 did not receive broadcast sync.devices: %+v", s1)
	}
	if !s2.HasDevices || len(s2.DeviceUsers[7]) != 1 || s2.DeviceUsers[7][0] != "1.2.3.4" {
		t.Fatalf("node 2 did not receive broadcast sync.devices: %+v", s2)
	}
}

func TestOrchestratorRunCancelledDuringGetMachineNodes(t *testing.T) {
	reqStarted := make(chan struct{})
	stopHandler := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-reqStarted:
		default:
			close(reqStarted)
		}
		select {
		case <-r.Context().Done():
		case <-stopHandler:
		}
	}))
	defer ts.Close()
	defer close(stopHandler)

	o := New(&config.Config{
		Panel:   config.PanelConfig{URL: ts.URL},
		Machine: &config.MachineConfig{MachineID: 1, Token: "tok"},
	})

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- o.Run(ctx)
	}()

	select {
	case <-reqStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for GetMachineNodes request")
	}
	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Orchestrator.Run did not abort GetMachineNodes on ctx cancel")
	}
}

func TestStartNodeCancelledDuringGetConfig(t *testing.T) {
	reqStarted := make(chan struct{})
	stopHandler := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-reqStarted:
		default:
			close(reqStarted)
		}
		select {
		case <-r.Context().Done():
		case <-stopHandler:
		}
	}))
	defer ts.Close()
	defer close(stopHandler)

	o := New(&config.Config{
		Panel:   config.PanelConfig{URL: ts.URL},
		Machine: &config.MachineConfig{MachineID: 1, Token: "tok"},
		Kernel:  config.KernelConfig{Type: "singbox"},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		o.startNode(ctx, panel.MachineNode{ID: 7, Type: "vless"})
		close(done)
	}()

	select {
	case <-reqStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for GetConfig request")
	}
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("startNode did not abort GetConfig on ctx cancel")
	}

	o.mu.Lock()
	_, exists := o.nodes[7]
	o.mu.Unlock()
	if exists {
		t.Fatal("cancelled startNode left node registered in o.nodes")
	}
}

func TestReportMachineStatusHonorsCtxCancellation(t *testing.T) {
	reqStarted := make(chan struct{})
	stopHandler := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-reqStarted:
		default:
			close(reqStarted)
		}
		select {
		case <-r.Context().Done():
		case <-stopHandler:
		}
	}))
	defer ts.Close()
	defer close(stopHandler)

	o := New(&config.Config{
		Panel:   config.PanelConfig{URL: ts.URL},
		Machine: &config.MachineConfig{MachineID: 1, Token: "tok"},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		o.reportMachineStatus(ctx)
		close(done)
	}()

	select {
	case <-reqStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ReportMachineStatus request")
	}
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("reportMachineStatus did not abort on ctx cancel")
	}
}

func TestRunDiscoveryFailureAndSyncShutdown(t *testing.T) {
	t.Run("initial discovery failure", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		}))
		defer server.Close()
		o := New(&config.Config{Panel: config.PanelConfig{URL: server.URL}, Machine: &config.MachineConfig{}})
		if err := o.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "initial node discovery") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("sync nodes triggers rediscovery and cancels cleanly", func(t *testing.T) {
		requests := make(chan struct{}, 4)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v2/server/machine/nodes":
				requests <- struct{}{}
				fmt.Fprint(w, `{"nodes":[],"base_config":{"pull_interval":60,"push_interval":60}}`)
			case "/api/v2/server/handshake":
				fmt.Fprint(w, `{}`)
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()
		o := New(&config.Config{Panel: config.PanelConfig{URL: server.URL}, Machine: &config.MachineConfig{}})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- o.Run(ctx) }()
		select {
		case <-requests:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for initial discovery")
		}
		o.onWSEvent(panel.WSEvent{Type: panel.WSEventSyncNodes})
		select {
		case <-requests:
		case <-time.After(5 * time.Second):
			t.Fatal("sync.nodes did not trigger rediscovery")
		}
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Run() after cancel = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Run() did not exit after cancel")
		}
	})
}

func TestRediscoverReconcilesAndStopsRemovedNodes(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/server/handshake":
			fmt.Fprint(w, `{}`)
		case "/api/v2/server/machine/nodes":
			if fail.Load() {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			fmt.Fprint(w, `{"nodes":[{"id":2,"type":"vless"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	o := New(&config.Config{Panel: config.PanelConfig{URL: server.URL}, Machine: &config.MachineConfig{}})
	removedCtx, removedCancel := context.WithCancel(context.Background())
	defer removedCancel()
	keptCtx, keptCancel := context.WithCancel(context.Background())
	defer keptCancel()
	removed := &nodeHandle{cancel: removedCancel, done: make(chan struct{})}
	kept := &nodeHandle{cancel: keptCancel, done: make(chan struct{})}
	o.nodes[1], o.nodes[2] = removed, kept

	o.rediscover(context.Background())
	if removedCtx.Err() != nil || keptCtx.Err() != nil {
		t.Fatal("rediscovery failure should not stop existing nodes")
	}

	fail.Store(false)
	go func() { <-removedCtx.Done(); o.finishNode(1, removed) }()
	o.rediscover(context.Background())
	if removedCtx.Err() == nil || keptCtx.Err() != nil {
		t.Fatal("rediscovery did not stop removed node or wrongly stopped kept node")
	}
	o.mu.Lock()
	_, removedExists := o.nodes[1]
	current := o.nodes[2]
	o.mu.Unlock()
	if removedExists || current != kept {
		t.Fatal("node map mismatch after rediscovery")
	}
}

func TestMachineWSStatusAndPushLifecycle(t *testing.T) {
	oBroadcast := New(&config.Config{Machine: &config.MachineConfig{}})
	full := make(chan controlplane.StatusChange, 1)
	full <- controlplane.StatusChange{Connected: false}
	available := make(chan controlplane.StatusChange, 1)
	oBroadcast.registerNode(1, full)
	oBroadcast.registerNode(2, available)
	oBroadcast.onWSStatus(panel.WSStatusChange{Connected: true})
	if (<-full).Connected || !(<-available).Connected {
		t.Fatal("unexpected status broadcast result")
	}

	var calls atomic.Int32
	reports := make(chan struct {
		Event string `json:"event"`
		Data  struct {
			NodeID  int                 `json:"node_id"`
			Devices map[string][]string `json:"devices"`
		} `json:"data"`
	}, 1)
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/server/handshake" {
			calls.Add(1)
			_ = json.NewEncoder(w).Encode(panel.HandshakeResponse{WebSocket: panel.WSConfig{Enabled: true, WSURL: "ws" + strings.TrimPrefix(server.URL, "http")}})
			return
		}
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		if conn.WriteJSON(map[string]string{"event": "auth.success"}) != nil {
			return
		}
		for {
			var msg struct {
				Event string `json:"event"`
				Data  struct {
					NodeID  int                 `json:"node_id"`
					Devices map[string][]string `json:"devices"`
				} `json:"data"`
			}
			if conn.ReadJSON(&msg) != nil {
				return
			}
			if msg.Event == panel.WSEventReportDevices {
				reports <- msg
			}
		}
	}))
	defer server.Close()
	o := New(&config.Config{Panel: config.PanelConfig{URL: server.URL}, Machine: &config.MachineConfig{MachineID: 1, Token: "token"}})
	status := make(chan controlplane.StatusChange, 2)
	o.registerNode(1, status)
	p := &machineNodePush{nodeID: 42, orch: o}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o.tryStartWS(ctx)
	defer o.stopAll()
	select {
	case s := <-status:
		if !s.Connected {
			t.Fatal("expected connected status")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for WS connect")
	}
	if !p.IsConnected() {
		t.Fatal("expected shared push connected")
	}
	o.tryStartWS(ctx)
	if calls.Load() != 1 {
		t.Fatalf("expected single handshake while connected, got %d", calls.Load())
	}
	p.SendDeviceReport(map[int][]string{7: {"192.0.2.1", "2001:db8::1"}})
	select {
	case msg := <-reports:
		if msg.Data.NodeID != 42 || !reflect.DeepEqual(msg.Data.Devices, map[string][]string{"7": {"192.0.2.1", "2001:db8::1"}}) {
			t.Fatalf("unexpected device report: %+v", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for device report")
	}
}
