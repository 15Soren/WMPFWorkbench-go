package core

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"wmpfworkbench/internal/launch"
)

// hopFailRuntime is a shared-host runtime whose bridge reports debug_ready but
// whose CDP websocket cannot be dialled, so the hop fails in the connect stage.
type hopFailRuntime struct {
	mu         sync.Mutex
	rows       []map[string]any
	closedSids []string
	closedApps []string
}

func (r *hopFailRuntime) Launch(_ context.Context, appid, _ string, _ int, _ *bool) (any, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	row := map[string]any{
		"session_id":    "sid-hop-fail",
		"appid":         appid,
		"active_appid":  appid,
		"state":         "debug_ready",
		"setup_seen":    true,
		"cdp_websocket": "ws://127.0.0.1:1",
	}
	r.rows = append(r.rows, row)
	return row, nil
}

func (r *hopFailRuntime) WaitReady(_ context.Context, sid string) (any, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, row := range r.rows {
		if row["session_id"] == sid {
			return row, nil
		}
	}
	return nil, nil
}

func (r *hopFailRuntime) CloseSession(_ context.Context, sid string) (any, error) {
	r.mu.Lock()
	r.closedSids = append(r.closedSids, sid)
	r.mu.Unlock()
	return map[string]any{"ok": true, "session_id": sid}, nil
}

func (r *hopFailRuntime) Sessions() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]map[string]any, len(r.rows))
	copy(out, r.rows)
	return out
}

func (r *hopFailRuntime) Close()                          {}
func (r *hopFailRuntime) IsSharedHostSession(string) bool { return true }
func (r *hopFailRuntime) HostControlID(string) string     { return "host-fail" }
func (r *hopFailRuntime) AcquireBridgeJump(context.Context, string) (func(), error) {
	return func() {}, nil
}
func (r *hopFailRuntime) SetRoutePort(string, string, int) error        { return nil }
func (r *hopFailRuntime) ClearRoutePort(string, string) error           { return nil }
func (r *hopFailRuntime) SetAppWindowHidden(string, string, bool) (bool, error) {
	return true, nil
}

func (r *hopFailRuntime) CloseAppletOnHost(_, appid string) (bool, error) {
	r.mu.Lock()
	r.closedApps = append(r.closedApps, appid)
	r.mu.Unlock()
	return true, nil
}

// A failed hop must ask the host to close the bridge applet. Before the fix
// only the success path closed it, so the hidden bridge kept running.
func TestFailedHopClosesBridgeAppletOnSharedHost(t *testing.T) {
	rt := &hopFailRuntime{}
	s := &Service{
		Runtime:     rt,
		BridgeAppID: "wx1644df8e4fe6f725",
		twoHop:      map[string]twoHopSession{},
		Listing: func(context.Context, string) (launch.Listing, error) {
			return launch.Listing{State: "unlisted"}, nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := s.Call(ctx, "launch", map[string]any{
		"appid":      "wxde8ac0a21135c07d",
		"wait_ready": true,
	})
	if err == nil {
		t.Fatal("expected hop failure")
	}
	rt.mu.Lock()
	closedApps := append([]string(nil), rt.closedApps...)
	closedSids := append([]string(nil), rt.closedSids...)
	rt.mu.Unlock()
	if len(closedApps) != 1 || closedApps[0] != "wx1644df8e4fe6f725" {
		t.Fatalf("bridge applet was not closed on failure: closedApps=%v", closedApps)
	}
	if len(closedSids) != 1 || closedSids[0] != "sid-hop-fail" {
		t.Fatalf("failed session was not torn down: closedSids=%v", closedSids)
	}
	row, ok := out.(map[string]any)
	if !ok {
		t.Fatalf("expected a row payload, got %#v", out)
	}
	if row["two_hop_stage"] == nil {
		t.Fatalf("response must carry the failing stage: %#v", row)
	}
	failure, ok := row["two_hop_failure"].(map[string]any)
	if !ok || len(failure["steps"].([]map[string]any)) == 0 {
		t.Fatalf("response must carry two-hop diagnostics: %#v", row["two_hop_failure"])
	}
}

// The timeout error must say what was observed instead of a bare context error.
func TestWaitTargetActiveTimeoutDescribesObservedState(t *testing.T) {
	s := &Service{
		Runtime: &sessionRuntime{
			rows: []map[string]any{
				{"session_id": "s-slow", "state": "running", "active_appid": "wx1644df8e4fe6f725"},
			},
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	err := s.waitTargetActive(ctx, "s-slow", "wxde8ac0a21135c07d")
	if err == nil {
		t.Fatal("expected timeout error")
	}
	msg := err.Error()
	for _, want := range []string{"wxde8ac0a21135c07d", "active_appid=wx1644df8e4fe6f725", "state=running", "row_seen=true"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("timeout error missing %q: %s", want, msg)
		}
	}
}

// Diagnostics must land next to the other session observation files.
func TestTwoHopDiagWritesObservationFile(t *testing.T) {
	dir := t.TempDir()
	diag := newTwoHopDiag("sid-1", "host-1", "wxde8ac0a21135c07d", "wx1644df8e4fe6f725")
	diag.note("jump.trigger", map[string]any{"ok": true})
	path := diag.write(dir)
	if path == "" {
		t.Fatal("diag file was not written")
	}
	if filepath.Dir(path) != filepath.Join(dir, "observation") {
		t.Fatalf("unexpected diag path: %s", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read diag: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("diag is not valid JSON: %v", err)
	}
	if decoded["target"] != "wxde8ac0a21135c07d" || decoded["host_id"] != "host-1" {
		t.Fatalf("unexpected diag header: %#v", decoded)
	}
	steps, _ := decoded["steps"].([]any)
	if len(steps) != 1 {
		t.Fatalf("expected one recorded step, got %#v", decoded["steps"])
	}
}

func TestHostJumpEvidenceKeepsTargetAndJumpLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	lines := []string{
		`{"event":"script","payload":{"event":"container.OnLoadStart","appid":"wx1644df8e4fe6f725"}}`,
		`{"event":"script","payload":{"event":"nav.JsApiNavigateToMiniProgram","appId":""}}`,
		`{"event":"script","payload":{"event":"config.Parse.return","appids":[{"id":"wxaa2fe3ddba152cf8"}]}}`,
		`{"event":"host.stdout","payload":{"line":"[login] noise"}}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	got := hostJumpEvidence(path, "wxaa2fe3ddba152cf8", 10)
	if len(got) != 2 {
		t.Fatalf("expected nav + target lines, got %d: %#v", len(got), got)
	}
	joined := strings.Join(got, "\n")
	if !strings.Contains(joined, "nav.JsApiNavigateToMiniProgram") || !strings.Contains(joined, "wxaa2fe3ddba152cf8") {
		t.Fatalf("unexpected evidence: %#v", got)
	}
}

// A completed hop must disarm the process-wide AppID rewrite. Otherwise every
// later navigateToMiniProgram from the same host is silently rewritten to the
// previous target and the app reports a generic "跳转失败".
func TestFinishTwoHopDisarmsGlobalJumpHook(t *testing.T) {
	targetFlag, armFlag := nativeJumpFlagPaths()
	if err := os.WriteFile(targetFlag, []byte("wx21adea7c2f98c268"), 0600); err != nil {
		t.Fatalf("arm target: %v", err)
	}
	if err := os.WriteFile(armFlag, []byte("1"), 0600); err != nil {
		t.Fatalf("arm flag: %v", err)
	}
	t.Cleanup(func() {
		os.Remove(targetFlag)
		os.Remove(armFlag)
		clearNativeJumpHookForSession("sid-hook")
		clearNativeJumpHookForSession("host-hook")
	})
	if err := armNativeJumpHookForSession("sid-hook", "wx21adea7c2f98c268"); err != nil {
		t.Fatalf("arm session hook: %v", err)
	}
	rt := &hopFailRuntime{}
	s := &Service{Runtime: rt, twoHop: map[string]twoHopSession{}}
	hop := twoHopSession{LauncherAppID: "wx1644df8e4fe6f725", UserHideWindow: true}
	s.rememberTwoHop("sid-hook", hop)
	s.finishTwoHopWindow(context.Background(), "sid-hook", &hop)
	for _, path := range []string{targetFlag, armFlag,
		filepath.Join(os.TempDir(), "wmpf-jump-target-sid-hook.txt"),
		filepath.Join(os.TempDir(), "wmpf-jump-hook-arm-sid-hook.flag")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("jump hook still armed: %s (err=%v)", path, err)
		}
	}
}
