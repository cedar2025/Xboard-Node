package singbox

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

// reloadTestInbound 模拟不支持用户热更新的入站。
type reloadTestInbound struct{ adapter.Inbound }

func (reloadTestInbound) Type() string { return "vmess" }
func (reloadTestInbound) Tag() string  { return "vmess-in" }

// reloadWrongInbound 模拟接口用户类型与入站选项不一致的入站。
type reloadWrongInbound struct{ reloadTestInbound }

func (reloadWrongInbound) UpdateUsers([]option.VLESSUser) error { return nil }

// updateBusinessInbound 模拟支持 VMess 热更新的入站并记录最后一次更新的用户。
type updateBusinessInbound struct {
	reloadTestInbound
	users []option.VMessUser
	err   error
}

func (i *updateBusinessInbound) UpdateUsers(users []option.VMessUser) error {
	i.users = append([]option.VMessUser(nil), users...)
	return i.err
}

// reloadTestManager 记录入站重建所使用的选项。
type reloadTestManager struct {
	adapter.InboundManager
	inbound   adapter.Inbound
	created   any
	createErr error
}

func (m *reloadTestManager) Get(string) (adapter.Inbound, bool) { return m.inbound, m.inbound != nil }
func (m *reloadTestManager) Remove(string) error                { m.inbound = nil; return nil }
func (m *reloadTestManager) Create(_ context.Context, _ adapter.Router, _ log.ContextLogger, _ string, _ string, options any) error {
	m.created = options
	return m.createErr
}

// reloadTestRouter 可注入路由更新失败。
type reloadTestRouter struct {
	adapter.Router
	err    error
	called bool
}

func (r *reloadTestRouter) UpdateRules([]option.Rule, []option.RuleSet) error {
	r.called = true
	return r.err
}

// newReloadTestBox 构造可检查用户状态和入站重建行为的内核。
func newReloadTestBox(inbound adapter.Inbound) (*SingBox, *reloadTestManager, *reloadTestRouter) {
	manager := &reloadTestManager{inbound: inbound}
	router := &reloadTestRouter{}
	ctx := include.Context(context.Background())
	ctx = service.ContextWith[adapter.InboundManager](ctx, manager)
	ctx = service.ContextWith[adapter.Router](ctx, router)
	users := []model.UserSpec{{ID: 1, UUID: "aaaaaaaa-1111-2222-3333-444444444444"}}
	tracker := NewConnTracker(0)
	tracker.SetUserMap(buildUserMap(users))
	return &SingBox{cfg: config.KernelConfig{}, box: &box.Box{}, ctx: ctx, nodeConfig: &model.NodeSpec{Protocol: "vmess"}, users: users, connTracker: tracker}, manager, router
}

func TestReloadUsersRecreatesUnmatchedInbound(t *testing.T) {
	for _, tc := range []struct {
		name    string
		inbound adapter.Inbound
	}{
		{"unsupported interface", reloadTestInbound{}},
		{"mismatched options", reloadWrongInbound{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, manager, _ := newReloadTestBox(tc.inbound)
			newUser := model.UserSpec{ID: 2, UUID: "bbbbbbbb-5555-6666-7777-888888888888"}
			count, err := s.AddUsers([]model.UserSpec{newUser})
			if err != nil || count != 1 {
				t.Fatalf("AddUsers() = %d, %v", count, err)
			}
			opts, ok := manager.created.(*option.VMessInboundOptions)
			if !ok || len(opts.Users) != 2 || opts.Users[1].UUID != newUser.UUID {
				t.Fatalf("recreated options = %#v", manager.created)
			}
			if len(s.users) != 2 || s.connTracker.uuidMap[newUser.UUID] != newUser.ID {
				t.Fatalf("user state not updated: users=%v tracker=%v", s.users, s.connTracker.uuidMap)
			}
		})
	}
}

func TestReloadRecreatesUnmatchedInbound(t *testing.T) {
	s, manager, _ := newReloadTestBox(reloadTestInbound{})
	if err := s.Reload(s.nodeConfig, s.users, kernel.TLSCert{}); err != nil {
		t.Fatalf("Reload() error = %v", err)
	}
	if _, ok := manager.created.(*option.VMessInboundOptions); !ok {
		t.Fatalf("recreated options = %#v", manager.created)
	}
}

func TestReloadUsersRecreateFailurePreservesState(t *testing.T) {
	s, manager, _ := newReloadTestBox(reloadTestInbound{})
	manager.createErr = errors.New("create failed")
	oldUsers := append([]model.UserSpec(nil), s.users...)
	newUser := model.UserSpec{ID: 2, UUID: "bbbbbbbb-5555-6666-7777-888888888888"}
	if count, err := s.AddUsers([]model.UserSpec{newUser}); err == nil || count != 0 {
		t.Fatalf("AddUsers() = %d, %v", count, err)
	}
	if !reflect.DeepEqual(s.users, oldUsers) || !reflect.DeepEqual(s.connTracker.uuidMap, buildUserMap(oldUsers)) {
		t.Fatalf("state changed on failure: users=%v tracker=%v", s.users, s.connTracker.uuidMap)
	}
}

// TestReloadRouteFailurePreservesStateAndCanRetry 验证路由失败不触碰入站及用户状态，恢复后可重试。
func TestReloadRouteFailurePreservesStateAndCanRetry(t *testing.T) {
	inbound := &updateBusinessInbound{}
	s, manager, router := newReloadTestBox(inbound)
	oldNode := s.nodeConfig
	oldUsers := append([]model.UserSpec(nil), s.users...)
	oldMap := buildUserMap(oldUsers)
	newUsers := []model.UserSpec{{ID: 2, UUID: "bbbbbbbb-5555-6666-7777-888888888888"}}
	routeErr := errors.New("injected route failure")
	router.err = routeErr

	if err := s.Reload(oldNode, newUsers, kernel.TLSCert{}); !errors.Is(err, routeErr) {
		t.Fatalf("Reload() error = %v, want wrapped route error", err)
	}
	if !router.called || manager.inbound != inbound || manager.created != nil || inbound.users != nil {
		t.Fatal("路由失败后入站被修改")
	}
	if s.nodeConfig != oldNode || !reflect.DeepEqual(s.users, oldUsers) || !reflect.DeepEqual(s.connTracker.uuidMap, oldMap) {
		t.Fatal("路由失败后已提交用户或节点状态")
	}

	// 路由恢复后重试同一配置，确认失败没有污染后续更新。
	router.err = nil
	if err := s.Reload(oldNode, newUsers, kernel.TLSCert{}); err != nil {
		t.Fatalf("重试 Reload() error = %v", err)
	}
	if manager.inbound != inbound || manager.created != nil || len(inbound.users) != 1 || inbound.users[0].UUID != newUsers[0].UUID {
		t.Fatal("重试未通过现有入站更新用户")
	}
	if !reflect.DeepEqual(s.users, newUsers) || !reflect.DeepEqual(s.connTracker.uuidMap, buildUserMap(newUsers)) {
		t.Fatal("重试后用户或追踪器状态不一致")
	}
}

func TestReloadRejectsOutboundChangeAndRoutingFailure(t *testing.T) {
	t.Run("outbound change", func(t *testing.T) {
		s, manager, router := newReloadTestBox(reloadTestInbound{})
		node := *s.nodeConfig
		node.CustomOutbounds = []model.OutboundConfig{{Tag: "custom", Protocol: "direct"}}
		if err := s.Reload(&node, s.users, kernel.TLSCert{}); err == nil || !strings.Contains(err.Error(), "restart required") {
			t.Fatalf("Reload() error = %v", err)
		}
		if router.called || manager.created != nil || s.nodeConfig == &node {
			t.Fatal("outbound change modified live state")
		}
	})
	t.Run("routing failure", func(t *testing.T) {
		s, manager, router := newReloadTestBox(reloadTestInbound{})
		router.err = errors.New("route failed")
		node := *s.nodeConfig
		if err := s.Reload(&node, s.users, kernel.TLSCert{}); err == nil || !strings.Contains(err.Error(), "route failed") {
			t.Fatalf("Reload() error = %v", err)
		}
		if !router.called || manager.created != nil || s.nodeConfig == &node {
			t.Fatal("routing failure modified inbound or saved state")
		}
	})
}

func TestRemoveUsersClosesOnlyRemovedConnections(t *testing.T) {
	s, _, _ := newReloadTestBox(&updateBusinessInbound{})
	first := s.users[0]
	second := model.UserSpec{ID: 2, UUID: "bbbbbbbb-5555-6666-7777-888888888888"}
	if n, err := s.AddUsers([]model.UserSpec{second}); n != 1 || err != nil {
		t.Fatalf("AddUsers() = %d, %v", n, err)
	}
	removed := &testConn{}
	kept := &testConn{}
	s.connTracker.RoutedConnection(context.Background(), removed, testInboundContext(first.UUID, "1.1.1.1"), nil, nil)
	keptConn := s.connTracker.RoutedConnection(context.Background(), kept, testInboundContext(second.UUID, "1.1.1.2"), nil, nil)
	defer keptConn.Close()
	if n, err := s.RemoveUsers([]model.UserSpec{first}); n != 1 || err != nil {
		t.Fatalf("RemoveUsers() = %d, %v", n, err)
	}
	if !removed.closed || kept.closed || s.connTracker.ActiveCount() != 1 {
		t.Fatalf("unexpected connection state: removed=%v kept=%v active=%d", removed.closed, kept.closed, s.connTracker.ActiveCount())
	}

	if n, err := s.RemoveUsers([]model.UserSpec{second}); n != 1 || err != nil {
		t.Fatalf("RemoveUsers(last) = %d, %v", n, err)
	}
	if s.box != nil || len(s.users) != 0 || !kept.closed || s.connTracker.ActiveCount() != 0 {
		t.Fatalf("unexpected stopped state: box=%v users=%v closed=%v active=%d", s.box != nil, s.users, kept.closed, s.connTracker.ActiveCount())
	}
}
