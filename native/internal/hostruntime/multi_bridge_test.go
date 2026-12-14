package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"wmpfworkbench/internal/app"
	"wmpfworkbench/internal/config"
)

func TestAllocateMultipleSessionPortsAndSlots(t *testing.T) {
	root := t.TempDir()
	p, _ := app.Resolve(root)
	if err := os.MkdirAll(p.Data, 0700); err != nil {
		t.Fatal(err)
	}
	m := New(p, config.New(filepath.Join(root, "config.json")), nil)
	m.TargetAddress = "127.0.0.1:49421"
	m.CDPAddress = "127.0.0.1:52000"

	m.mu.Lock()
	defer m.mu.Unlock()

	slot0, dir0, rel0, err := m.allocateSlotLocked(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rel0()
	tAddr0, tPort0, err := m.allocateBridgeAddressLocked(m.TargetAddress, true)
	if err != nil {
		t.Fatal(err)
	}
	cAddr0, cPort0, err := m.allocateBridgeAddressLocked(m.CDPAddress, false)
	if err != nil {
		t.Fatal(err)
	}
	if slot0 != 0 || dir0 != p.Profile {
		t.Fatalf("expected slot 0 using default profile, got slot=%d dir=%s", slot0, dir0)
	}
	m.rows["s0"] = &session{id: "s0", state: "running", profileSlot: slot0, profileDir: dir0, targetAddr: tAddr0, cdpAddr: cAddr0, targetPort: tPort0, cdpPort: cPort0}

	slot1, dir1, rel1, err := m.allocateSlotLocked(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rel1()
	tAddr1, tPort1, err := m.allocateBridgeAddressLocked(m.TargetAddress, true)
	if err != nil {
		t.Fatal(err)
	}
	cAddr1, cPort1, err := m.allocateBridgeAddressLocked(m.CDPAddress, false)
	if err != nil {
		t.Fatal(err)
	}
	if slot1 != 1 || dir1 == dir0 || filepath.Base(dir1) != "runtime-profile-slot-1" {
		t.Fatalf("expected isolated slot 1 profile, got slot=%d dir=%s", slot1, dir1)
	}
	if tPort1 == tPort0 || cPort1 == cPort0 || tAddr1 == tAddr0 || cAddr1 == cAddr0 {
		t.Fatalf("second bridge reused ports: first=(%d,%d) second=(%d,%d)", tPort0, cPort0, tPort1, cPort1)
	}
	m.rows["s1"] = &session{id: "s1", state: "running", profileSlot: slot1, profileDir: dir1, targetAddr: tAddr1, cdpAddr: cAddr1, targetPort: tPort1, cdpPort: cPort1}

	// Closing session 0 frees slot 0 and its ports while session 1 stays isolated.
	m.rows["s0"].state = "closed"
	rel0()
	slot2, dir2, rel2, err := m.allocateSlotLocked(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rel2()
	if slot2 != 0 || dir2 != p.Profile {
		t.Fatalf("expected freed slot 0 to be reused, got slot=%d dir=%s", slot2, dir2)
	}
}

func TestAllocateSlotForProfileScopeUsesDedicatedProfile(t *testing.T) {
	root := t.TempDir()
	p, _ := app.Resolve(root)
	if err := os.MkdirAll(p.Data, 0700); err != nil {
		t.Fatal(err)
	}
	m := New(p, config.New(filepath.Join(root, "config.json")), nil)
	m.mu.Lock()
	defer m.mu.Unlock()
	slot, dir, rel, err := m.allocateSlotForScopeLocked(context.Background(), "pcmgr-abc123")
	if err != nil {
		t.Fatal(err)
	}
	defer rel()
	want := filepath.Join(p.Data, "runtime-profile-pcmgr-abc123")
	if slot != 0 || dir != want {
		t.Fatalf("scope allocation got slot=%d dir=%s, want slot 0 dir %s", slot, dir, want)
	}
	m.rows["s0"] = &session{id: "s0", state: "running", profileSlot: slot, profileDir: dir}
	if _, _, _, err := m.allocateSlotForScopeLocked(context.Background(), "pcmgr-abc123"); err == nil {
		t.Fatal("expected same-scope allocation to be rejected while lock is held")
	}
	slot2, dir2, rel2, err := m.allocateSlotForScopeLocked(context.Background(), "gameassist-def456")
	if err != nil {
		t.Fatal(err)
	}
	defer rel2()
	if slot2 != 1 || dir2 != filepath.Join(p.Data, "runtime-profile-gameassist-def456") || dir2 == dir {
		t.Fatalf("second scope got slot=%d dir=%s", slot2, dir2)
	}
}

func TestAllocateKeepsReservingPortsWhileErrorSessionTeardownRuns(t *testing.T) {
	root := t.TempDir()
	p, _ := app.Resolve(root)
	if err := os.MkdirAll(p.Data, 0700); err != nil {
		t.Fatal(err)
	}
	m := New(p, config.New(filepath.Join(root, "config.json")), nil)
	m.TargetAddress = "127.0.0.1:49521"
	m.CDPAddress = "127.0.0.1:52100"

	m.mu.Lock()
	defer m.mu.Unlock()

	done := make(chan struct{})
	m.rows["s-err"] = &session{
		id: "s-err", state: "error", profileSlot: 0,
		targetPort: 49521, cdpPort: 52100, done: done,
	}

	// While done is still open, port 49521/52100 and slot 0 must stay reserved.
	_, tPort, err := m.allocateBridgeAddressLocked(m.TargetAddress, true)
	if err != nil {
		t.Fatal(err)
	}
	_, cPort, err := m.allocateBridgeAddressLocked(m.CDPAddress, false)
	if err != nil {
		t.Fatal(err)
	}
	if tPort == 49521 || cPort == 52100 {
		t.Fatalf("reused ports of tearing-down error session: target=%d cdp=%d", tPort, cPort)
	}
	slot, _, rel, err := m.allocateSlotLocked(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rel()
	if slot == 0 {
		t.Fatalf("reused slot 0 of tearing-down error session")
	}

	// Once done closes, port 49521/52100 and slot 0 become reusable.
	close(done)
	_, tPort2, err := m.allocateBridgeAddressLocked(m.TargetAddress, true)
	if err != nil {
		t.Fatal(err)
	}
	_, cPort2, err := m.allocateBridgeAddressLocked(m.CDPAddress, false)
	if err != nil {
		t.Fatal(err)
	}
	if tPort2 != 49521 || cPort2 != 52100 {
		t.Fatalf("expected freed ports 49521/52100 after done closed, got %d/%d", tPort2, cPort2)
	}
	slot2, _, rel2, err := m.allocateSlotLocked(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rel2()
	if slot2 != 0 {
		t.Fatalf("expected freed slot 0 after done closed, got %d", slot2)
	}
}
