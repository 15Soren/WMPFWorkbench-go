package launch

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"wmpfworkbench/internal/account"
)

const testID = "wx0123456789abcdef"

func TestConfigMatchesFrozenPythonBytes(t *testing.T) {
	cfg, f27, err := BuildConfig(testID, map[string]any{"iv": "IV", "data": "DATA", "timestamp": "123", "authtag": "TAG"})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString("0a12777830313233343536373839616263646566421c7b22726571756972655f68776e645f6e6f74696679223a747275657dda01280a12777864343439373733323862333665363437120249561a044441544122033132332a03544147")
	if !bytes.Equal(cfg, want) || len(f27) != 40 {
		t.Fatalf("cfg=%x f27=%d", cfg, len(f27))
	}
}
func TestMintSignsActualBodyAndUsesSDKToken(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(string(raw), `\u0026`) {
			t.Error("HTML escaping changed body")
		}
		key, salt := "", ""
		if strings.Contains(r.URL.Path, "encrypt") {
			key = "84e752c6ed95c057"
			salt = "df683a7f1c814b4f"
		}
		if strings.Contains(r.URL.Path, "login_buffer") {
			key = "wgrdg373hy26ww2"
			if !bytes.Contains(raw, []byte("sdk-token")) || bytes.Contains(raw, []byte("main-token")) {
				t.Error("wrong token namespace")
			}
		}
		if key != "" {
			sig := md5.Sum([]byte(string(raw) + r.Header.Get("Ual-Access-Timestamp") + salt + key + r.Header.Get("Ual-Access-Nonce")))
			if r.Header.Get("Ual-Access-Signature") != hex.EncodeToString(sig[:]) {
				t.Error("signature mismatch")
			}
		}
		switch r.URL.Path {
		case "/pc_yyb_client/pcyyb_get_app_detail":
			io.WriteString(w, `{"code":0,"data":{"apps":{"one":{"pkg_name":"wx0123456789abcdef","status":1,"game_type":2,"app_name":"测试"}}}}`)
		case "/v3/pcyyb_encrypt_wx_mini_program_launch_param":
			io.WriteString(w, `{"code":0,"encrypt_param":{"iv":"IV","data":"DATA","timestamp":"123","authtag":"TAG"}}`)
		default:
			io.WriteString(w, `{"code":0,"ext_info":{"list_s":{"login_buffer":{"value":["dGlja2V0"]}}}}`)
		}
	}))
	defer srv.Close()
	client := New(nil)
	client.Endpoint = srv.URL
	session := account.Session{Cookie: "fixture=1", Pairs: map[string]string{"guid": "guid", "accesstoken": "main-token"}, SDKToken: "sdk-token", SDKScope: "snsapi_runtime_pcsdk"}
	client.Session = func(context.Context) (account.Session, error) { return session, nil }
	dest := filepath.Join(t.TempDir(), "inputs")
	meta, err := client.Mint(context.Background(), testID, "?q=中文&x=1", dest)
	if err != nil {
		t.Fatal(err)
	}
	if requests != 3 || meta["game_type"] != 2 {
		t.Fatalf("mint %+v requests %d", meta, requests)
	}
	raw, _ := os.ReadFile(filepath.Join(dest, "login.txt"))
	if string(raw) != "dGlja2V0" {
		t.Fatalf("ticket not published")
	}
	raw, _ = json.Marshal(meta)
	if bytes.Contains(raw, []byte("dGlja2V0")) || bytes.Contains(raw, []byte("sdk-token")) {
		t.Fatal("metadata leaked credentials")
	}
}

func TestMintFreshFetchesTicketInsteadOfUsingCachedBuffer(t *testing.T) {
	var ticketFetches int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pc_yyb_client/pcyyb_get_app_detail":
			io.WriteString(w, `{"code":0,"data":{"apps":{"one":{"pkg_name":"wx0123456789abcdef","status":1,"game_type":2}}}}`)
		case "/v3/pcyyb_encrypt_wx_mini_program_launch_param":
			io.WriteString(w, `{"code":0,"encrypt_param":{"iv":"IV","data":"DATA","timestamp":"123","authtag":"TAG"}}`)
		case "/pc_yyb_auth/pcyyb_get_wx_login_buffer_auth":
			ticketFetches++
			body, _ := io.ReadAll(r.Body)
			for _, want := range []string{`"unionid":{"value":["ow-app"]}`, `"user_id":{"value":["ow-app"]}`, `"user_type":{"value":[0]}`} {
				if !bytes.Contains(body, []byte(want)) {
					t.Errorf("body missing %s: %s", want, body)
				}
			}
			io.WriteString(w, `{"code":0,"ext_info":{"list_s":{"login_buffer":{"value":["bmV3LXRpY2tldA=="]}}}}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	client := New(nil)
	client.Endpoint = srv.URL
	client.Session = func(context.Context) (account.Session, error) {
		return account.Session{Pairs: map[string]string{"guid": "guid", "device_key": "mydevice", "openid": "ow-app", "provider": "appstore"}, SDKToken: "sdk-token", SDKScope: "snsapi_runtime_pcsdk", LoginBuffer: "b2xkLXRpY2tldA=="}, nil
	}
	dest := filepath.Join(t.TempDir(), "inputs")
	oldMeta, err := client.Mint(context.Background(), testID, "", filepath.Join(t.TempDir(), "old-inputs"))
	if err != nil {
		t.Fatal(err)
	}
	meta, err := client.MintFresh(context.Background(), testID, "", dest)
	if err != nil {
		t.Fatal(err)
	}
	if ticketFetches != 1 {
		t.Fatalf("fresh ticket endpoint called %d times, want exactly once", ticketFetches)
	}
	raw, err := os.ReadFile(filepath.Join(dest, "login.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "bmV3LXRpY2tldA==" {
		t.Fatalf("used ticket %q, want freshly fetched ticket", raw)
	}
	if meta["login_sha256"] == "" {
		t.Fatal("fresh ticket fingerprint missing")
	}
	if meta["login_sha256"] == oldMeta["login_sha256"] {
		t.Fatal("retry metadata still identifies the cached ticket")
	}
}

func TestMintRejectsInvalidTicketWithoutPublishing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "detail") {
			io.WriteString(w, `{"data":{"apps":{"one":{"pkg_name":"wx0123456789abcdef","status":1,"game_type":3}}}}`)
		} else {
			io.WriteString(w, `{"encrypt_param":{"iv":"IV","data":"DATA","timestamp":"123","authtag":"TAG"}}`)
		}
	}))
	defer srv.Close()
	client := New(nil)
	client.Endpoint = srv.URL
	client.Session = func(context.Context) (account.Session, error) {
		return account.Session{Pairs: map[string]string{"guid": "guid"}, SDKScope: "snsapi_runtime_pcsdk", LoginBuffer: "invalid!"}, nil
	}
	dest := filepath.Join(t.TempDir(), "inputs")
	_, err := client.Mint(context.Background(), testID, "", dest)
	if err == nil {
		t.Fatal("invalid ticket accepted")
	}
	if _, err = os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("published directory before validation: %v", err)
	}
}

func TestPostRetriesTransportFailure(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			// Simulate a dropped connection (transport error), not a 5xx.
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, _ := hj.Hijack()
				conn.Close()
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), "pkg_name") {
			t.Errorf("retry lost request body: %s", body)
		}
		io.WriteString(w, `{"code":0,"data":{"apps":{}}}`)
	}))
	defer srv.Close()
	client := New(nil)
	client.Endpoint = srv.URL
	session := account.Session{Pairs: map[string]string{"guid": "g"}}
	res, err := client.post(context.Background(), session, "/pc_yyb_client/pcyyb_get_app_detail",
		map[string]any{"pkg_name": testID}, "pc_yyb", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || calls != 2 {
		t.Fatalf("expected 2 attempts (transport fail then success), got calls=%d res=%v", calls, res)
	}
}

func TestRequireLaunchableProvider(t *testing.T) {
	for _, provider := range []string{"", "appstore", "gameassist", "pcmgr"} {
		session := account.Session{Pairs: map[string]string{"provider": provider}}
		if err := requireLaunchableProvider(session); err != nil {
			t.Fatalf("provider %q should be launchable: %v", provider, err)
		}
	}
	for _, provider := range []string{"qbbrowser"} {
		session := account.Session{Pairs: map[string]string{"provider": provider}}
		err := requireLaunchableProvider(session)
		if err == nil || !strings.Contains(err.Error(), "请切换到应用宝账号") {
			t.Fatalf("provider %q must be refused with a clear message, got %v", provider, err)
		}
	}
}

func TestBuildConfigForHostUsesChannelIdentity(t *testing.T) {
	cfg, _, err := BuildConfigForHost(testID, "wx5cd60c5d4817a188", map[string]any{
		"iv": "IV", "data": "DATA", "timestamp": "123", "authtag": "TAG",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(cfg, []byte("wx5cd60c5d4817a188")) || bytes.Contains(cfg, []byte("wxd44977328b36e647")) {
		t.Fatalf("launch config does not carry the channel host: %x", cfg)
	}
	if _, _, err := BuildConfigForHost(testID, "bad", map[string]any{"iv": "IV", "data": "DATA", "timestamp": "123", "authtag": "TAG"}); err == nil {
		t.Fatal("invalid host appid must be refused")
	}
}

func TestMintFreshGameAssistUsesSyzsLoginBuffer(t *testing.T) {
	const syzsKey = "b33c215aeed11ecafdd81f1aaafee732"
	var fetched int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pc_yyb_client/pcyyb_get_app_detail":
			io.WriteString(w, `{"code":0,"data":{"apps":{"one":{"pkg_name":"wx0123456789abcdef","status":1,"game_type":2}}}}`)
		case "/v3/pcyyb_encrypt_wx_mini_program_launch_param":
			io.WriteString(w, `{"code":0,"encrypt_param":{"iv":"IV","data":"DATA","timestamp":"123","authtag":"TAG"}}`)
		case "/v3/syzs_get_wx_login_buffer_auth":
			fetched++
			raw, _ := io.ReadAll(r.Body)
			if r.Header.Get("Ual-Access-Businessid") != "syzslogin_auth" {
				t.Errorf("business=%s", r.Header.Get("Ual-Access-Businessid"))
			}
			want := md5.Sum([]byte(string(raw) + r.Header.Get("Ual-Access-Timestamp") + syzsKey + r.Header.Get("Ual-Access-Nonce")))
			if r.Header.Get("Ual-Access-Signature") != hex.EncodeToString(want[:]) {
				t.Error("syzs login_buffer signature mismatch")
			}
			for _, needle := range []string{`"unionid":{"value":["ow-ga"]}`, `"user_id":{"value":["ow-ga"]}`, `"user_type":{"value":[1]}`} {
				if !bytes.Contains(raw, []byte(needle)) {
					t.Errorf("body missing %s: %s", needle, raw)
				}
			}
			io.WriteString(w, `{"code":0,"extInfo":{"listS":{"login_buffer":{"value":["R0EtVElDS0VU"]}}}}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	client := New(nil)
	client.Endpoint = srv.URL
	client.Session = func(context.Context) (account.Session, error) {
		return account.Session{
			Pairs:    map[string]string{"openid": "ow-ga", "accesstoken": "at-ga", "refreshtoken": "rt-ga", "logintype": "WX", "provider": "gameassist"},
			SDKToken: "at-ga", SDKScope: "snsapi_login,snsapi_runtime_pcsdk", LoginBuffer: "b2xk",
		}, nil
	}
	dest := filepath.Join(t.TempDir(), "inputs")
	meta, err := client.MintFresh(context.Background(), testID, "", dest)
	if err != nil {
		t.Fatal(err)
	}
	if fetched != 1 {
		t.Fatalf("syzs login_buffer called %d times, want 1", fetched)
	}
	raw, err := os.ReadFile(filepath.Join(dest, "login.txt"))
	if err != nil || string(raw) != "R0EtVElDS0VU" {
		t.Fatalf("ticket=%q err=%v", raw, err)
	}
	cfg, err := os.ReadFile(filepath.Join(dest, "launch.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(cfg, []byte("wxef99873dbfab493c")) || bytes.Contains(cfg, []byte("wxd44977328b36e647")) {
		t.Fatalf("gameassist launch config must use its own host appid: %x", cfg)
	}
	if meta["login_sha256"] == "" {
		t.Fatal("missing ticket fingerprint")
	}
}

func TestRefreshGameAssistUsesSyzsEndpoints(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		raw, _ := io.ReadAll(r.Body)
		if r.Header.Get("Ual-Access-Businessid") != "syzslogin" {
			t.Errorf("business=%s", r.Header.Get("Ual-Access-Businessid"))
		}
		want := md5.Sum([]byte(string(raw) + r.Header.Get("Ual-Access-Timestamp") + "syzslogin" + r.Header.Get("Ual-Access-Nonce")))
		if r.Header.Get("Ual-Access-Signature") != hex.EncodeToString(want[:]) {
			t.Error("syzs signature mismatch")
		}
		if !bytes.Contains(raw, []byte(`"loginType":"WX"`)) || !bytes.Contains(raw, []byte(`"refreshToken":"rt-ga"`)) {
			t.Errorf("body=%s", raw)
		}
		switch r.URL.Path {
		case "/v3/syzs_refresh_token":
			io.WriteString(w, `{"code":-109,"msg":"RC_PARAMS_INVALID"}`)
		case "/v3/syzs_check_login":
			io.WriteString(w, `{"code":0,"msg":"","userInfo":{"openId":"","accessToken":"at-ga","refreshToken":"rt-ga","loginType":"WX","expiresIn":"7200"}}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	client := New(nil)
	client.Endpoint = srv.URL
	session := account.Session{
		Pairs:    map[string]string{"openid": "ow-ga", "accesstoken": "at-old", "refreshtoken": "rt-ga", "logintype": "wx", "provider": "gameassist"},
		SDKToken: "at-old",
	}
	access, refresh, err := client.refreshAccessToken(context.Background(), session)
	if err != nil {
		t.Fatal(err)
	}
	if access != "at-ga" || refresh != "rt-ga" {
		t.Fatalf("tokens=%q,%q", access, refresh)
	}
	if len(paths) != 2 || paths[0] != "/v3/syzs_refresh_token" || paths[1] != "/v3/syzs_check_login" {
		t.Fatalf("paths=%v", paths)
	}
}

func TestRefreshAppStoreUsesReferenceSignature(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pc_yyb/pcyyb_refresh_token" || r.Header.Get("Ual-Access-Businessid") != "pc_yyb" {
			t.Errorf("path=%s business=%s", r.URL.Path, r.Header.Get("Ual-Access-Businessid"))
		}
		raw, _ := io.ReadAll(r.Body)
		want := md5.Sum([]byte(string(raw) + r.Header.Get("Ual-Access-Timestamp") + r.Header.Get("Ual-Access-Nonce")))
		if r.Header.Get("Ual-Access-Signature") != hex.EncodeToString(want[:]) {
			t.Error("pc_yyb refresh signature mismatch")
		}
		io.WriteString(w, `{"code":0,"user_info":{"open_id":"OW","access_token":"AT-new","refresh_token":"RT-new"}}`)
	}))
	defer srv.Close()
	client := New(nil)
	client.Endpoint = srv.URL
	session := account.Session{
		Pairs:    map[string]string{"openid": "OW", "accesstoken": "AT-old", "refreshtoken": "RT-old", "logintype": "WX", "provider": "appstore"},
		SDKToken: "AT-old",
	}
	access, refresh, err := client.refreshAccessToken(context.Background(), session)
	if err != nil {
		t.Fatal(err)
	}
	if access != "AT-new" || refresh != "RT-new" {
		t.Fatalf("tokens=%q,%q", access, refresh)
	}
}
