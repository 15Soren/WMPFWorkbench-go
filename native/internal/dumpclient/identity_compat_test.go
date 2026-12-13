package dumpclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// healthServer answers the three endpoints Ensure probes, with a configurable
// self-reported image path.
func healthServer(exe string, pid int) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "command": "health", "version": "1.0.1", "protocol": 1,
			"data": map[string]any{
				"version": "1.0.1", "build": "1.0.1+abc1234", "pid": pid, "exe": exe,
				"target": "windows-amd64", "os": "windows", "arch": "amd64",
				"startedAt": 1, "uptimeSeconds": 1,
			},
		})
	})
	mux.HandleFunc("/api/ilink/status", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "command": "ilink status", "version": "1.0.1", "protocol": 1,
			"data": map[string]any{},
		})
	})
	mux.HandleFunc("/api/ilink/account/keepalive", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-api-protocol", "1")
		w.WriteHeader(http.StatusNoContent)
	})
	return httptest.NewServer(mux)
}

func TestListenerIdentityPrefersHealth(t *testing.T) {
	srv := healthServer(`C:\old\wxapkg-dump.exe`, 4242)
	defer srv.Close()

	c := New(Options{BaseURL: srv.URL, ExePath: `C:\new\wxapkg-dump.exe`, AutoStart: false})
	match, id := c.listenerMatchesExpected(context.Background())
	if match {
		t.Fatal("a listener at another path must not match the expected binary")
	}
	if id.PID != 4242 || id.Path != `C:\old\wxapkg-dump.exe` {
		t.Fatalf("identity=%+v", id)
	}
}

func TestEnsureRefusesToKillUnmanagedListener(t *testing.T) {
	managed := t.TempDir()
	expected := filepath.Join(managed, "bin", "versions", "new", "wxapkg-dump.exe")
	if err := os.MkdirAll(filepath.Dir(expected), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(expected, []byte("stub"), 0o700); err != nil {
		t.Fatal(err)
	}

	srv := healthServer(`C:\other\wxapkg-dump.exe`, 4242)
	defer srv.Close()

	oldKill := killPID
	killed := 0
	killPID = func(pid int) error {
		killed++
		return nil
	}
	defer func() { killPID = oldKill }()

	c := New(Options{BaseURL: srv.URL, ExePath: expected, ManagedDir: managed, AutoStart: false})
	err := c.Ensure(context.Background())
	if err == nil || !strings.Contains(err.Error(), "不在工作台数据目录内") {
		t.Fatalf("expected a refusal, got %v", err)
	}
	if killed != 0 {
		t.Fatal("must not kill a listener outside the managed directory")
	}
}

func TestUnknownListenerIdentityIsTrusted(t *testing.T) {
	srv := healthServer("", 0) // an older build reports no exe
	defer srv.Close()

	oldInspect := inspectListener
	inspectListener = func(port int) (listenerProcess, error) {
		return listenerProcess{}, errors.New("cannot inspect")
	}
	defer func() { inspectListener = oldInspect }()

	c := New(Options{BaseURL: srv.URL, ExePath: `C:\new\wxapkg-dump.exe`, AutoStart: false})
	if match, _ := c.listenerMatchesExpected(context.Background()); !match {
		t.Fatal("an unknown identity must be treated as a match")
	}
}
