package machine

import (
	"context"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/panel"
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
