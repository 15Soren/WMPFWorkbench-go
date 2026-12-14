package account

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"wmpfworkbench/internal/config"
)

func TestDumpModeSessionFromFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WXAPKG_REMOTE_HOME", home)
	// 构造最小 account.json（与 wxapkg-dump schema=2 一致）
	jsonData := `{"schema":2,"account":{"nick_name":"tester","avatar":"http://a","state":"online","openid":"owTESTOPENID1234","session":{"login_buffer":"BUF","ual":{"access_token":"TOK","open_id":"owTESTOPENID1234","refresh_token":"REF","login_type":"WX","scope":"snsapi_login,snsapi_runtime_pcsdk","expires_in":7200,"cookies":[["accesstoken","TOK"],["openid","owTESTOPENID1234"],["logintype","WX"]]}}}}`
	if err := os.WriteFile(filepath.Join(home, "account.json"), []byte(jsonData), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.New(filepath.Join(t.TempDir(), "config.json"))
	_, _ = cfg.Update(context.Background(), map[string]any{"login_mode": "dump", "selected_account": "owTESTOPENID1234"})
	s, err := New(cfg).Session(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.SDKToken != "TOK" || s.LoginBuffer != "BUF" {
		t.Fatalf("session=%+v", s)
	}
	if s.Pairs["openid"] != "owTESTOPENID1234" || s.Pairs["logintype"] != "WX" {
		t.Fatalf("pairs=%v", s.Pairs)
	}
	if s.Pairs["device_key"] != "default" {
		t.Fatalf("device_key must default to 'default' (buffer mint), got %q", s.Pairs["device_key"])
	}
}

func TestDumpModeRequestNoLegacyService(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WXAPKG_REMOTE_HOME", home)
	jsonData := `{"schema":2,"account":{"openid":"owTEST","state":"online","session":{"login_buffer":"BUF","ual":{"access_token":"TOK","open_id":"owTEST"}}}}`
	if err := os.WriteFile(filepath.Join(home, "account.json"), []byte(jsonData), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.New(filepath.Join(t.TempDir(), "config.json"))
	_, _ = cfg.Update(context.Background(), map[string]any{"login_mode": "dump"})
	r, err := New(cfg).Request(context.Background(), "/accounts", "GET", nil)
	if err != nil {
		t.Fatal(err)
	}
	items, _ := r.([]any)
	if len(items) != 1 {
		t.Fatalf("accounts=%v", r)
	}
	refreshed, err := New(cfg).Request(context.Background(), "/accounts/refresh", "POST", map[string]any{"ref": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := refreshed.(map[string]any); !ok || m["status"] != "alive" {
		t.Fatalf("refresh=%v", refreshed)
	}
}

func TestPersistDumpTokens(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WXAPKG_REMOTE_HOME", home)
	raw := `{"schema":2,"account":{"openid":"owTEST","session":{"ual":{"access_token":"OLD","refresh_token":"OLDREF","cookies":[["accesstoken","OLD"],["refreshtoken","OLDREF"]]}}}}`
	path := filepath.Join(home, "account.json")
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if err := PersistDumpTokens("NEWTOKEN", "NEWREFRESH"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}
	accountObj := parsed["account"].(map[string]any)
	session := accountObj["session"].(map[string]any)
	ual := session["ual"].(map[string]any)
	if ual["access_token"] != "NEWTOKEN" || ual["refresh_token"] != "NEWREFRESH" {
		t.Fatalf("tokens not persisted: %#v", ual)
	}
	cookies := ual["cookies"].([]any)
	if cookies[0].([]any)[1] != "NEWTOKEN" || cookies[1].([]any)[1] != "NEWREFRESH" {
		t.Fatalf("cookies not updated: %#v", cookies)
	}
}

func TestAccountKeyAndSessionFor(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WXAPKG_REMOTE_HOME", home)
	activeJSON := `{"schema":2,"account":{"nick_name":"accA","state":"online","openid":"owACC_A","session":{"login_buffer":"BUFA","ual":{"access_token":"TOKA","open_id":"owACC_A","refresh_token":"REFA","login_type":"WX","scope":"snsapi_runtime_pcsdk","expires_in":7200}}}}`
	otherJSON := `{"schema":2,"account":{"nick_name":"accB","state":"online","openid":"owACC_B","session":{"login_buffer":"BUFB","ual":{"access_token":"TOKB","open_id":"owACC_B","refresh_token":"REFB","login_type":"WX","scope":"snsapi_runtime_pcsdk","expires_in":7200}}}}`
	if err := os.WriteFile(filepath.Join(home, "account.json"), []byte(activeJSON), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "accounts"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "accounts", "owACC_B.json"), []byte(otherJSON), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.New(filepath.Join(t.TempDir(), "config.json"))
	_, _ = cfg.Update(context.Background(), map[string]any{"login_mode": "dump"})
	client := New(cfg)

	if key := client.AccountKey(context.Background()); key != "owACC_A" {
		t.Fatalf("AccountKey = %q, want owACC_A", key)
	}
	sB, err := client.SessionFor(context.Background(), "owACC_B")
	if err != nil {
		t.Fatalf("SessionFor(owACC_B): %v", err)
	}
	if sB.SDKToken != "TOKB" || sB.LoginBuffer != "BUFB" || sB.Pairs["openid"] != "owACC_B" {
		t.Fatalf("unexpected SessionFor(owACC_B): %+v", sB)
	}
	if _, err := client.SessionFor(context.Background(), "../account"); err == nil {
		t.Fatalf("expected path traversal accountID to fail")
	}
	if err := PersistDumpTokensFor("owACC_B", "NEW_B", "NEW_REFB"); err != nil {
		t.Fatalf("PersistDumpTokensFor: %v", err)
	}
	sB2, err := client.SessionFor(context.Background(), "owACC_B")
	if err != nil {
		t.Fatal(err)
	}
	if sB2.SDKToken != "NEW_B" || sB2.Pairs["refreshtoken"] != "NEW_REFB" {
		t.Fatalf("owACC_B tokens not persisted: %+v", sB2)
	}
	// Active account A must remain untouched when persisting for B.
	sA, err := client.Session(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if sA.SDKToken != "TOKA" {
		t.Fatalf("account A unexpectedly modified: %+v", sA)
	}
}

func TestDumpAccountReadsChannelCredentials(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WXAPKG_REMOTE_HOME", home)
	// A PC Manager account: no WeChat openid, no OAuth access token, only a ticket.
	raw := `{"schema":3,"account":{"provider":"pcmgr","identity":"pcmgr:42","openid":"","nick_name":"管家","state":"online","session":{"login_buffer":"AUTHBUF","launch_buffer":"LAUNCHBUF","credentials":{"open_id":"owBIND","logintype":"WX"}}}}`
	path := filepath.Join(home, "account.json")
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	env, creds, err := readDumpAccountFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if env["launch_buffer"] != "LAUNCHBUF" || env["login_buffer"] != "LAUNCHBUF" {
		t.Fatalf("buffer not taken from launch_buffer: %v", env)
	}
	acc, _ := env["account"].(map[string]any)
	if acc["id"] != "pcmgr:42" || acc["provider"] != "pcmgr" {
		t.Fatalf("channel identity missing: %v", acc)
	}
	if creds["openid"] != "owBIND" {
		t.Fatalf("creds=%v", creds)
	}
}

func TestDumpAccountForFindsTheSelectedChannel(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WXAPKG_REMOTE_HOME", home)
	accounts := filepath.Join(home, "accounts")
	if err := os.MkdirAll(accounts, 0700); err != nil {
		t.Fatal(err)
	}
	appstore := `{"schema":3,"account":{"provider":"appstore","identity":"appstore:owA","openid":"owA","session":{"launch_buffer":"ABUF","credentials":{"access_token":"A","open_id":"owA"}}}}`
	pcmgr := `{"schema":3,"account":{"provider":"pcmgr","identity":"pcmgr:42","session":{"launch_buffer":"PBUF","credentials":{"open_id":"owB"}}}}`
	if err := os.WriteFile(filepath.Join(accounts, "appstore-appstore_owA.json"), []byte(appstore), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(accounts, "pcmgr-pcmgr_42.json"), []byte(pcmgr), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "account.json"), []byte(appstore), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.New(filepath.Join(t.TempDir(), "config.json"))
	env, _, err := readDumpAccountFor(cfg, "pcmgr:42")
	if err != nil {
		t.Fatal(err)
	}
	if env["launch_buffer"] != "PBUF" {
		t.Fatalf("wrong account file picked: %v", env)
	}
	// An openid still addresses the same row.
	env, _, err = readDumpAccountFor(cfg, "owA")
	if err != nil || env["launch_buffer"] != "ABUF" {
		t.Fatalf("openid lookup failed: %v %v", env, err)
	}
}

func TestPersistDumpTokensWritesChannelCredentials(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WXAPKG_REMOTE_HOME", home)
	raw := `{"schema":3,"account":{"provider":"appstore","identity":"appstore:owT","openid":"owT","session":{"launch_buffer":"BUF","credentials":{"access_token":"OLD","refresh_token":"OLDREF","cookies":[["accesstoken","OLD"]]}}}}`
	path := filepath.Join(home, "account.json")
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if err := PersistDumpTokens("NEW", "NEWREF"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}
	session := parsed["account"].(map[string]any)["session"].(map[string]any)
	creds := session["credentials"].(map[string]any)
	if creds["access_token"] != "NEW" || creds["refresh_token"] != "NEWREF" {
		t.Fatalf("credentials not updated: %v", creds)
	}
	if _, ok := session["ual"]; ok {
		t.Fatal("a legacy ual object must not be invented")
	}
}

func TestDumpAccountReadsBarePerAccountFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WXAPKG_REMOTE_HOME", home)
	dir := filepath.Join(home, "accounts")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	// Per-account files are the bare record, unlike the wrapped account.json.
	bare := `{"provider":"qbbrowser","identity":"qbbrowser:owQB","nick_name":"微信用户","state":"online","openid":"owQB","session":{"launch_buffer":"QBUF","credentials":{"access_token":"QBAT","open_id":"owQB"}}}`
	path := filepath.Join(dir, "qbbrowser-qbbrowser_owQB.json")
	if err := os.WriteFile(path, []byte(bare), 0600); err != nil {
		t.Fatal(err)
	}
	env, creds, err := readDumpAccountFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if env["launch_buffer"] != "QBUF" || creds["accesstoken"] != "QBAT" {
		t.Fatalf("bare file not read: env=%v creds=%v", env, creds)
	}
	cfg := config.New(filepath.Join(t.TempDir(), "config.json"))
	if _, _, err := readDumpAccountFor(cfg, "qbbrowser:owQB"); err != nil {
		t.Fatalf("lookup by identity failed: %v", err)
	}
}

func TestDumpAccountNormalizesGameAssistProvider(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WXAPKG_REMOTE_HOME", home)
	dir := filepath.Join(home, "accounts")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	// The sidecar's enum serializes GameAssist as `game_assist`; older and new
	// files both have to map to the canonical `gameassist` provider.
	bare := `{"provider":"game_assist","identity":"gameassist:owGA","nick_name":"微信用户","state":"online","openid":"owGA","session":{"launch_buffer":"GABUF","credentials":{"access_token":"GAAT","open_id":"owGA","scope":"snsapi_login,snsapi_runtime_pcsdk"}}}`
	path := filepath.Join(dir, "gameassist-gameassist_owGA.json")
	if err := os.WriteFile(path, []byte(bare), 0600); err != nil {
		t.Fatal(err)
	}
	env, creds, err := readDumpAccountFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if creds["provider"] != "gameassist" {
		t.Fatalf("provider=%v, want gameassist", creds["provider"])
	}
	if acc, _ := env["account"].(map[string]any); acc == nil || acc["provider"] != "gameassist" {
		t.Fatalf("env account=%v", env["account"])
	}
}

func TestDumpAccountKeepsPCManagerNativeCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pcmgr.json")
	raw := `{"provider":"pcmgr","identity":"pcmgr:42","nick_name":"管家","state":"online","openid":"owPM","session":{"launch_buffer":"PBUF","credentials":{"open_id":"owPM","login_type":"WX","extra":{"account_id":"42","loginkey":"KEY","client_guid":"abcdef0123456789abcdef0123456789"}}}}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	_, creds, err := readDumpAccountFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if creds["account_id"] != "42" || creds["loginkey"] != "KEY" || creds["client_guid"] != "abcdef0123456789abcdef0123456789" {
		t.Fatalf("pcmgr native credentials missing: %v", creds)
	}
}

func TestProfileScopeIsolatesNonAppStoreChannels(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WXAPKG_REMOTE_HOME", home)
	cfg := config.New(filepath.Join(t.TempDir(), "config.json"))
	_, _ = cfg.Update(context.Background(), map[string]any{"login_mode": "dump"})
	client := New(cfg)

	write := func(raw string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(home, "account.json"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"schema":2,"account":{"provider":"appstore","identity":"appstore:owA","openid":"owA","session":{"launch_buffer":"BUF","credentials":{"open_id":"owA"}}}}`)
	if scope := client.ProfileScope(context.Background()); scope != "" {
		t.Fatalf("appstore scope = %q, want empty", scope)
	}
	write(`{"schema":2,"account":{"provider":"pcmgr","identity":"pcmgr:42","openid":"owPM","session":{"launch_buffer":"BUF","credentials":{"open_id":"owPM","extra":{"account_id":"42"}}}}}`)
	pmScope := client.ProfileScope(context.Background())
	if pmScope == "" || !strings.HasPrefix(pmScope, "pcmgr-") {
		t.Fatalf("pcmgr scope = %q", pmScope)
	}
	write(`{"schema":2,"account":{"provider":"game_assist","identity":"gameassist:owGA","openid":"owGA","session":{"launch_buffer":"BUF","credentials":{"open_id":"owGA"}}}}`)
	gaScope := client.ProfileScope(context.Background())
	if gaScope == "" || !strings.HasPrefix(gaScope, "gameassist-") || gaScope == pmScope {
		t.Fatalf("gameassist scope = %q (pcmgr=%q)", gaScope, pmScope)
	}
}
