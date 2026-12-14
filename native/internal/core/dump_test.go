package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
	"wmpfworkbench/internal/app"
	"wmpfworkbench/internal/config"
	"wmpfworkbench/internal/dumpclient"
)

func dumpTestService(t *testing.T, base string) *Service {
	p, _ := app.Resolve(t.TempDir())
	cfg := config.New(t.TempDir() + "/config.json")
	_, _ = cfg.Update(context.Background(), map[string]any{"login_mode": "dump"})
	client := dumpclient.New(dumpclient.Options{BaseURL: base, AutoStart: false})
	return &Service{Paths: p, Config: cfg, Dump: client}
}

func TestLoginQRCreateMapsFields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "command": "ilink login qr",
			"version": "1.0.0", "protocol": 1, "data": map[string]any{
				"sessionId": "sid-1", "qrContent": "https://example/qr/sid-1",
				"qrImage": "data:image/jpeg;base64,AAAA", "expiresIn": 240}})
	}))
	defer srv.Close()
	s := dumpTestService(t, srv.URL)
	q, err := s.LoginQRCreate(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if q["session_id"] != "sid-1" || q["image_base64"] != "data:image/jpeg;base64,AAAA" {
		t.Fatalf("unmapped fields: %+v", q)
	}
	// The GUI countdown uses expires_at (absolute ms) + ttl_seconds; missing
	// either renders NaN:NaN.
	exp, ok := q["expires_at"].(int64)
	if !ok || exp <= time.Now().UnixMilli() {
		t.Fatalf("bad expires_at: %v", q["expires_at"])
	}
	if q["ttl_seconds"] != 240 {
		t.Fatalf("bad ttl_seconds: %v", q["ttl_seconds"])
	}
}

func TestNormalizeQRImage(t *testing.T) {
	cases := []struct {
		in, image, kind, url string
	}{
		{"data:image/jpeg;base64,AAAA", "data:image/jpeg;base64,AAAA", "data_url", ""},
		{"https://example.test/qr.png", "https://example.test/qr.png", "url", "https://example.test/qr.png"},
		{"AAAA", "data:image/png;base64,AAAA", "base64", ""},
		{"", "", "none", ""},
	}
	for _, c := range cases {
		image, kind, imageURL := normalizeQRImage(c.in)
		if image != c.image || kind != c.kind || imageURL != c.url {
			t.Fatalf("normalizeQRImage(%q)=(%q,%q,%q), want (%q,%q,%q)", c.in, image, kind, imageURL, c.image, c.kind, c.url)
		}
	}
}

func TestLoginQRCreateKeepsRemoteURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "command": "ilink login qr",
			"version": "1.0.0", "protocol": 1, "data": map[string]any{
				"sessionId": "sid-url", "qrContent": "https://example/qr/sid-url",
				"qrImage": "https://example.test/qr.png", "expiresIn": 120}})
	}))
	defer srv.Close()
	s := dumpTestService(t, srv.URL)
	q, err := s.LoginQRCreate(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if q["image_kind"] != "url" || q["image_base64"] != "https://example.test/qr.png" {
		t.Fatalf("bad QR image mapping: %+v", q)
	}
}

func TestLoginQRPollPersistsOpenID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "command": "ilink login check",
			"version": "1.0.0", "protocol": 1, "data": map[string]any{
				"status": "confirmed", "openid": "owTEST", "nickName": "tester"}})
	}))
	defer srv.Close()
	s := dumpTestService(t, srv.URL)
	p, err := s.LoginQRPoll(context.Background(), "sid-1")
	if err != nil {
		t.Fatal(err)
	}
	if p["status"] != "confirmed" {
		t.Fatalf("status=%v", p["status"])
	}
	v, _ := s.Config.Read()
	if config.String(v, "selected_account") != "owTEST" {
		t.Fatal("confirmed openid not persisted")
	}
	// Confirm must use the cached identity: the QR session is consumed on
	// confirmation, so a second CheckQR would fail with "session unknown".
	srv.Close()
	acc, err := s.LoginQRConfirm(context.Background(), "sid-1")
	if err != nil {
		t.Fatalf("confirm re-polled consumed session: %v", err)
	}
	if acc["openid"] != "owTEST" {
		t.Fatalf("confirm identity=%+v", acc)
	}
}

func TestLoginQRPollMapsScannedToAuthorized(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "command": "ilink login check",
			"version": "1.0.0", "protocol": 1, "data": map[string]any{"status": "scanned"}})
	}))
	defer srv.Close()
	s := dumpTestService(t, srv.URL)
	p, err := s.LoginQRPoll(context.Background(), "sid-1")
	if err != nil {
		t.Fatal(err)
	}
	if p["status"] != "authorized" {
		t.Fatalf("scanned should map to authorized (已扫码待确认), got %v", p["status"])
	}
}

func TestDumpAccountForStatusMapsLastChecked(t *testing.T) {
	remoteHome := t.TempDir()
	t.Setenv("WXAPKG_REMOTE_HOME", remoteHome)
	const last = int64(1795318401)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "command": "ilink status",
			"data": map[string]any{"implementation": "native",
				"account": map[string]any{"openid": "owTEST", "nickName": "tester",
					"status": "在线", "online": true, "lastRefreshAt": last}}})
	}))
	defer srv.Close()
	s := dumpTestService(t, srv.URL)
	out, err := s.dumpAccountForStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	diag := out.(map[string]any)["diagnostics"].(map[string]any)
	if diag["remote_home"] != remoteHome || diag["account_file_exists"] != false {
		t.Fatalf("bad diagnostics: %+v", diag)
	}
	accounts := out.(map[string]any)["accounts"].([]map[string]any)
	if len(accounts) != 1 {
		t.Fatalf("accounts=%v", accounts)
	}
	if accounts[0]["last_checked_at"] != last {
		t.Fatalf("last_checked_at not mapped: %v", accounts[0])
	}
	// A manual check must move "最近检查" even though the sidecar's
	// lastRefreshAt does not change on a plain status read.
	stamp := s.MarkAccountChecked()
	out, _ = s.dumpAccountForStatus(context.Background())
	accounts = out.(map[string]any)["accounts"].([]map[string]any)
	if accounts[0]["last_checked_at"] != stamp {
		t.Fatalf("manual check did not update last_checked_at: %v (want %d)", accounts[0], stamp)
	}
}

// channelServer answers the two probes Ensure performs (health identity and the
// keepalive route) with a handler that also serves the route under test.
func channelServer(t *testing.T, path string, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-api-protocol", "1")
		switch r.URL.Path {
		case "/api/health":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "command": "health",
				"version": "1.0.1", "protocol": 1,
				"data": map[string]any{"exe": "wxapkg-dump.exe", "pid": 1}})
		case "/api/ilink/account/keepalive":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "command": "ilink account keepalive",
				"version": "1.0.1", "protocol": 1, "data": map[string]any{}})
		case path:
			handler(w, r)
		case "/api/ilink/status":
			// Ensure reads the status before it trusts the port.
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "command": "ilink status",
				"version": "1.0.1", "protocol": 1,
				"data": map[string]any{"implementation": "native", "account": nil, "accounts": []any{}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestLoginQRCreatePassesTheChannel(t *testing.T) {
	var product string
	srv := channelServer(t, "/api/ilink/login/qr", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		product, _ = body["product"].(string)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "command": "ilink login qr",
			"version": "1.0.0", "protocol": 1, "data": map[string]any{
				"sessionId": "sid-p", "qrImage": "data:image/png;base64,AAAA", "expiresIn": 240,
				"product": "pcmgr", "channelName": "电脑管家"}})
	})
	defer srv.Close()
	s := dumpTestService(t, srv.URL)
	q, err := s.LoginQRCreate(context.Background(), "pcmgr")
	if err != nil {
		t.Fatal(err)
	}
	if product != "pcmgr" {
		t.Fatalf("sidecar received product=%q", product)
	}
	if q["product"] != "pcmgr" || q["channel_name"] != "电脑管家" {
		t.Fatalf("channel fields not mapped: %+v", q)
	}
}

func TestLoginQRCreateFallsBackToAppstore(t *testing.T) {
	srv := channelServer(t, "/api/ilink/login/qr", func(w http.ResponseWriter, r *http.Request) {
		// A sidecar that predates channels reports neither product nor name.
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "command": "ilink login qr",
			"version": "1.0.0", "protocol": 1, "data": map[string]any{
				"sessionId": "sid-old", "qrImage": "data:image/png;base64,AAAA", "expiresIn": 240}})
	})
	defer srv.Close()
	s := dumpTestService(t, srv.URL)
	q, err := s.LoginQRCreate(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if q["product"] != "appstore" {
		t.Fatalf("product=%v", q["product"])
	}
}

func TestAccountsAreKeyedByChannelIdentity(t *testing.T) {
	srv := channelServer(t, "/api/ilink/status", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "command": "ilink status",
			"version": "1.0.1", "protocol": 1,
			"data": map[string]any{"implementation": "native",
				"accounts": []map[string]any{
					{"openid": "owSAME", "identity": "appstore:owSAME", "provider": "appstore",
						"providerName": "应用宝", "nickName": "同一人", "online": true, "current": true},
					{"openid": "owSAME", "identity": "pcmgr:42", "provider": "pcmgr",
						"providerName": "电脑管家", "nickName": "同一人", "online": true},
					// A PC Manager account may carry no WeChat openid at all; it
					// must still be listed and selectable.
					{"openid": "", "identity": "pcmgr:99", "provider": "pcmgr",
						"providerName": "电脑管家", "nickName": "管家账号", "online": true},
				}}})
	})
	defer srv.Close()
	s := dumpTestService(t, srv.URL)
	out, err := s.dumpAccountForStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	accounts, ok := out.(map[string]any)["accounts"].([]map[string]any)
	if !ok {
		t.Fatalf("accounts not mapped: %#v", out.(map[string]any)["accounts"])
	}
	if len(accounts) != 3 {
		t.Fatalf("accounts=%v", accounts)
	}
	// The same openid on two channels must still be two selectable rows.
	if accounts[0]["id"] == accounts[1]["id"] {
		t.Fatalf("rows collapsed onto one id: %+v", accounts)
	}
	if accounts[1]["provider_name"] != "电脑管家" || accounts[1]["identity"] != "pcmgr:42" {
		t.Fatalf("channel fields missing: %+v", accounts[1])
	}
	if accounts[0]["openid"] != "owSAME" {
		t.Fatalf("openid must stay for display: %+v", accounts[0])
	}
}
