package account

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"wmpfworkbench/internal/config"
)

var dumpTokensMu sync.Mutex

// Dump account file: wxapkg-dump stores the full native iLink session
// (credentials + login_buffer) in <remote-home>/account.json with schema=2.
type dumpCredentials struct {
	AccessToken  string         `json:"access_token"`
	OpenID       string         `json:"open_id"`
	RefreshToken string         `json:"refresh_token"`
	LoginType    string         `json:"login_type"`
	Scope        string         `json:"scope"`
	ExpiresIn    int64          `json:"expires_in"`
	Cookies      [][]string     `json:"cookies"`
	Extra        map[string]any `json:"extra"`
}

type dumpAccountFile struct {
	Schema  int `json:"schema"`
	Account struct {
		NickName string `json:"nick_name"`
		Avatar   string `json:"avatar"`
		State    string `json:"state"`
		OpenID   string `json:"openid"`
		Identity string `json:"identity"` // channel-scoped account key (`appstore:<openid>`)
		Provider string `json:"provider"` // login channel
		Device   string `json:"device"`   // device_key used to mint the login buffer (wxapkg-dump uses "default")
		Session  struct {
			LoginBuffer  string          `json:"login_buffer"`
			LaunchBuffer string          `json:"launch_buffer"`
			ExpireTime   int64           `json:"expire_time"`
			Credentials  dumpCredentials `json:"credentials"`
			UAL          dumpCredentials `json:"ual"` // files written before channels existed
		} `json:"session"`
	} `json:"account"`
}

// credentials returns the token set, preferring the channel-aware field and
// falling back to the pre-channel `ual` object.
func (f dumpAccountFile) credentials() dumpCredentials {
	c := f.Account.Session.Credentials
	if c.AccessToken != "" || c.OpenID != "" || c.RefreshToken != "" || c.Scope != "" || len(c.Cookies) > 0 {
		return c
	}
	return f.Account.Session.UAL
}

// RemoteHome returns the active wxapkg-dump account home. Product code sets
// WXAPKG_REMOTE_HOME to a workbench-owned path before creating the client and
// starting the sidecar, so both sides read the same account.json.
func RemoteHome() string {
	if v := os.Getenv("WXAPKG_REMOTE_HOME"); v != "" {
		return v
	}
	base := os.Getenv("APPDATA")
	if base == "" {
		base, _ = os.UserHomeDir()
	}
	return filepath.Join(base, "wxapkg-dump", "remote")
}

func dumpRemoteHome() string { return RemoteHome() }

// MigrateDumpRemoteHome copies a legacy AppData account into a new workbench
// remote home. It never overwrites an existing target account and skips safely
// when the legacy account does not exist.
func MigrateDumpRemoteHome(target string) error {
	if target == "" {
		return nil
	}
	target, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(target, "account.json")); err == nil {
		return nil
	}
	base := os.Getenv("APPDATA")
	if base == "" {
		base, _ = os.UserHomeDir()
	}
	legacy, err := filepath.Abs(filepath.Join(base, "wxapkg-dump", "remote"))
	if err != nil || legacy == target {
		return nil
	}
	if _, err := os.Stat(filepath.Join(legacy, "account.json")); err != nil {
		return nil
	}
	if err := os.MkdirAll(target, 0700); err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(legacy, "account.json"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(target, "account.json"), raw, 0600); err != nil {
		return err
	}
	copyDirectory(filepath.Join(legacy, "accounts"), filepath.Join(target, "accounts"))
	return nil
}

func copyDirectory(src, dst string) {
	entries, err := os.ReadDir(src)
	if err != nil {
		return
	}
	_ = os.MkdirAll(dst, 0700)
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		from, to := filepath.Join(src, entry.Name()), filepath.Join(dst, entry.Name())
		if entry.IsDir() {
			copyDirectory(from, to)
			continue
		}
		raw, err := os.ReadFile(from)
		if err != nil {
			continue
		}
		if _, err := os.Stat(to); err == nil {
			continue
		}
		_ = os.WriteFile(to, raw, 0600)
	}
}

// readDumpAccount returns the credential map and session envelope in the
// exact shape account.Client.Session() expects, sourced from the sidecar's
// account.json. No network/token is involved.
func readDumpAccount(cfg *config.Store) (map[string]any, map[string]any, error) {
	return readDumpAccountFile(filepath.Join(dumpRemoteHome(), "account.json"))
}

func safeAccountFilename(accountID string) (string, bool) {
	id := strings.TrimSpace(accountID)
	if id == "" || strings.ContainsAny(id, `/\:*?"<>|`) || strings.Contains(id, "..") {
		return "", false
	}
	return id + ".json", true
}

func readDumpAccountFor(cfg *config.Store, accountID string) (map[string]any, map[string]any, error) {
	id := strings.TrimSpace(accountID)
	if id == "" {
		return readDumpAccount(cfg)
	}
	if env, creds, err := readDumpAccount(cfg); err == nil && accountMatchesID(id, env, creds) {
		return env, creds, nil
	}
	// Per-account files are named by the sidecar (`provider-identity.json`), so
	// the caller's key is matched against the contents instead of the file name.
	dir := filepath.Join(dumpRemoteHome(), "accounts")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, errors.New("找不到该账号的授权文件，请重新登录")
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			continue
		}
		env, creds, readErr := readDumpAccountFile(filepath.Join(dir, entry.Name()))
		if readErr != nil {
			continue
		}
		if accountMatchesID(id, env, creds) {
			return env, creds, nil
		}
	}
	return nil, nil, errors.New("找不到该账号的授权文件，请重新登录")
}

// accountMatchesID accepts every key a caller may hold: the channel identity
// (`pcmgr:42`), the openid, or either spelling of the sidecar's account row.
func accountMatchesID(id string, env, creds map[string]any) bool {
	if strings.TrimSpace(text(creds["openid"])) == id {
		return true
	}
	acc, _ := env["account"].(map[string]any)
	if acc == nil {
		return false
	}
	for _, key := range []string{"id", "identity", "openid"} {
		if strings.TrimSpace(text(acc[key])) == id {
			return true
		}
	}
	if provider := strings.TrimSpace(text(acc["provider"])); provider != "" {
		if provider+":"+strings.TrimSpace(text(acc["openid"])) == id {
			return true
		}
	}
	return false
}

func readDumpAccountFile(path string) (map[string]any, map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, errors.New("授权账号文件不存在，请先扫码登录")
	}
	var f dumpAccountFile
	// `account.json` wraps the record in {"schema","account"}; the per-account
	// files under accounts/ are the bare record. Accept both shapes.
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, nil, errors.New("授权账号文件损坏")
	}
	if inner, ok := probe["account"]; ok {
		if err := json.Unmarshal(inner, &f.Account); err != nil {
			return nil, nil, errors.New("授权账号文件损坏")
		}
	} else if err := json.Unmarshal(raw, &f.Account); err != nil {
		return nil, nil, errors.New("授权账号文件损坏")
	}
	u := f.credentials()
	// The account key is channel-scoped; older files only carry the openid, and a
	// PC Manager account may have no WeChat openid at all.
	identity := strings.TrimSpace(f.Account.Identity)
	if identity == "" {
		identity = strings.TrimSpace(f.Account.OpenID)
	}
	if identity == "" {
		identity = strings.TrimSpace(u.OpenID)
	}
	if identity == "" {
		return nil, nil, errors.New("授权账号未登录")
	}
	// `login_buffer` is the one-shot ticket ManualAuth already redeemed. New
	// sidecars keep a second, untouched ticket in `launch_buffer`; older files
	// do not have it, so keep the legacy fallback until the account is renewed.
	launchBuffer := strings.TrimSpace(f.Account.Session.LaunchBuffer)
	if launchBuffer == "" {
		launchBuffer = strings.TrimSpace(f.Account.Session.LoginBuffer)
	}
	// Without a ticket there is nothing to launch with, whatever the token says.
	if launchBuffer == "" {
		return nil, nil, errors.New("授权账号缺少启动票据，请重新登录")
	}
	openID := strings.TrimSpace(u.OpenID)
	if openID == "" {
		openID = strings.TrimSpace(f.Account.OpenID)
	}
	deviceKey := strings.TrimSpace(f.Account.Device)
	if deviceKey == "" {
		deviceKey = "default" // wxapkg-dump hardcodes this when minting the buffer
	}
	expiresAt := f.Account.Session.ExpireTime
	if expiresAt <= 0 {
		expiresAt = time.Now().Unix() + u.ExpiresIn
	}
	provider := canonicalProvider(f.Account.Provider)
	creds := map[string]any{
		"openid": openID, "accesstoken": u.AccessToken, "refreshtoken": u.RefreshToken,
		"logintype": u.LoginType, "scope": strings.Trim(u.Scope, "\""), "appid": "wxd44977328b36e647",
		"nickname": f.Account.NickName, "expires_in": u.ExpiresIn,
		"expires_at": float64(expiresAt),
		"device_key": deviceKey,
		"provider":   provider, "identity": identity,
	}
	// PC Manager signs its native commands with these channel credentials; they
	// live in the sidecar's `extra` object rather than the OAuth token fields.
	for _, key := range []string{"account_id", "loginkey", "client_guid"} {
		if v := strings.TrimSpace(text(u.Extra[key])); v != "" {
			creds[key] = v
		}
	}
	pairs := map[string]string{}
	for _, kv := range u.Cookies {
		if len(kv) == 2 && kv[0] != "" {
			pairs[kv[0]] = kv[1]
		}
	}
	for k, v := range map[string]string{"openid": openID, "accesstoken": u.AccessToken,
		"refreshtoken": u.RefreshToken, "logintype": u.LoginType, "scope": strings.Trim(u.Scope, "\"")} {
		pairs[k] = v
	}
	chunks := []string{}
	for k, v := range pairs {
		if v != "" {
			chunks = append(chunks, k+"="+url.PathEscape(v))
		}
	}
	creds["cookie"] = strings.Join(chunks, "; ")
	creds["wxapp_openid"] = ""
	env := map[string]any{"credentials": creds, "login_buffer": launchBuffer, "launch_buffer": launchBuffer,
		"account": map[string]any{"id": identity, "openid": openID, "identity": identity,
			"provider": provider, "nickname": f.Account.NickName,
			"avatar": f.Account.Avatar, "status": f.Account.State}}
	return env, creds, nil
}

// canonicalProvider maps how the sidecar spells a channel to the id used by
// the channel registry and launch gates. The sidecar's channel enum serializes
// GameAssist as `game_assist`, while its id and identities use `gameassist`.
func canonicalProvider(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "game_assist", "gameassist":
		return "gameassist"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func dumpMode(cfg *config.Store) bool {
	v, err := cfg.Read()
	return err == nil && config.String(v, "login_mode") == "dump"
}

// ProfileScope returns a stable runtime-profile suffix for the selected dump
// account when its channel cannot share the default App Store profile. The
// WMPF runtime keeps the logged-in account in its profile; a forced
// ThirdAppLogin with a different account against a profile already logged in
// as another account is rejected with -10. App Store accounts return "" so they
// keep using the legacy default profile directory unchanged.
func (c *Client) ProfileScope(ctx context.Context) string {
	if c == nil || c.Config == nil || !dumpMode(c.Config) {
		return ""
	}
	env, creds, err := readDumpAccount(c.Config)
	if err != nil {
		return ""
	}
	provider := strings.ToLower(strings.TrimSpace(text(creds["provider"])))
	if provider == "" || provider == "appstore" {
		return ""
	}
	identity := strings.TrimSpace(text(creds["identity"]))
	if identity == "" {
		if acc, _ := env["account"].(map[string]any); acc != nil {
			identity = strings.TrimSpace(text(acc["identity"]))
			if identity == "" {
				identity = strings.TrimSpace(text(acc["id"]))
			}
		}
	}
	if identity == "" {
		identity = strings.TrimSpace(text(creds["openid"]))
	}
	if identity == "" {
		identity = strings.TrimSpace(text(creds["account_id"]))
	}
	if identity == "" {
		return ""
	}
	scopeProvider := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, provider)
	sum := sha256.Sum256([]byte(provider + "\x00" + identity))
	return scopeProvider + "-" + hex.EncodeToString(sum[:8])
}

// dumpRequest handles the legacy Request() paths from the sidecar's account
// file so callers (online search / launch) never touch the old 18766 service.
func (c *Client) dumpRequest(path, method string) (any, error) {
	env, creds, err := readDumpAccount(c.Config)
	if err != nil {
		return nil, err
	}
	switch {
	case strings.HasPrefix(path, "/internal/session"):
		return map[string]any{"credentials": env["credentials"], "login_buffer": env["login_buffer"], "account": env["account"]}, nil
	case path == "/accounts" && method == "GET":
		return []any{env["account"]}, nil
	case path == "/accounts/refresh":
		return map[string]any{"status": "alive"}, nil
	case strings.HasPrefix(path, "/accounts/avatar"):
		return nil, errors.New("头像请从授权服务读取")
	}
	_ = creds
	return nil, errors.New("不支持的账号操作: " + method + " " + path)
}

// dumpSession builds a Session directly from the sidecar account file.
func (c *Client) dumpSession(ctx context.Context) (Session, error) {
	return c.dumpSessionFor(ctx, "")
}

func (c *Client) dumpSessionFor(ctx context.Context, accountID string) (Session, error) {
	env, creds, err := readDumpAccountFor(c.Config, accountID)
	if err != nil {
		return Session{}, err
	}
	pairs := map[string]string{}
	for _, part := range strings.Split(text(creds["cookie"]), ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok {
			pairs[k], _ = url.PathUnescape(v)
		}
	}
	for _, k := range []string{"openid", "accesstoken", "refreshtoken", "guid", "scope", "logintype", "device_key", "provider", "identity", "account_id", "loginkey", "client_guid"} {
		if v, ok := creds[k]; ok {
			pairs[k] = text(v)
		}
	}
	if pairs["guid"] == "" && pairs["client_guid"] != "" {
		pairs["guid"] = pairs["client_guid"]
	}
	chunks := []string{}
	for k, v := range pairs {
		if v != "" {
			chunks = append(chunks, k+"="+Percent(v))
		}
	}
	return Session{Cookie: strings.Join(chunks, "; "), Pairs: pairs,
		SDKToken: text(creds["accesstoken"]), SDKScope: text(creds["scope"]),
		LoginBuffer: text(env["login_buffer"])}, nil
}

// PersistDumpTokens writes refreshed UAL credentials back to the active
// sidecar account.json so the next process starts with the rotated tokens.
func PersistDumpTokens(accessToken, refreshToken string) error {
	return PersistDumpTokensFor("", accessToken, refreshToken)
}

// PersistDumpTokensFor writes refreshed UAL credentials back to the active
// account.json (if openID is empty or matches) and any matching per-account
// file under <remote-home>/accounts/<openID>.json.
func PersistDumpTokensFor(openID, accessToken, refreshToken string) error {
	dumpTokensMu.Lock()
	defer dumpTokensMu.Unlock()
	activePath := filepath.Join(RemoteHome(), "account.json")
	activeErr := persistDumpTokensAt(activePath, openID, accessToken, refreshToken)
	if id := strings.TrimSpace(openID); id != "" {
		if name, ok := safeAccountFilename(id); ok {
			accPath := filepath.Join(RemoteHome(), "accounts", name)
			if _, statErr := os.Stat(accPath); statErr == nil {
				if err := persistDumpTokensAt(accPath, id, accessToken, refreshToken); err != nil && activeErr == nil {
					activeErr = err
				}
			}
		}
	}
	return activeErr
}

func persistDumpTokensAt(path, expectedOpenID, accessToken, refreshToken string) error {
	lockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	release, lockErr := config.AcquireLock(lockCtx, path+".lock")
	cancel()
	if lockErr == nil {
		defer release()
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return err
	}
	acc, ok := root["account"].(map[string]any)
	if !ok {
		return errors.New("account.json 缺少 account 对象")
	}
	if expected := strings.TrimSpace(expectedOpenID); expected != "" {
		if fileOpenID, _ := acc["openid"].(string); fileOpenID != "" && fileOpenID != expected {
			return nil
		}
	}
	session, ok := acc["session"].(map[string]any)
	if !ok {
		return errors.New("account.json 缺少 session 对象")
	}
	// New sidecars write `session.credentials`; only older files have `ual`.
	target, ok := session["credentials"].(map[string]any)
	if !ok || len(target) == 0 {
		target, ok = session["ual"].(map[string]any)
	}
	if !ok {
		return errors.New("account.json 缺少 credentials 对象")
	}
	target["access_token"] = accessToken
	if refreshToken != "" {
		target["refresh_token"] = refreshToken
	}
	target["expires_in"] = 7200
	if _, ok := target["expires_at"]; ok {
		target["expires_at"] = time.Now().Unix() + 7200
	}
	if cookies, ok := target["cookies"].([]any); ok {
		for _, item := range cookies {
			pair, ok := item.([]any)
			if !ok || len(pair) != 2 {
				continue
			}
			key, _ := pair[0].(string)
			switch strings.ToLower(key) {
			case "accesstoken":
				pair[1] = accessToken
			case "refreshtoken":
				if refreshToken != "" {
					pair[1] = refreshToken
				}
			}
		}
	}
	data, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), "account.json.tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	var renameErr error
	for i := 0; i < 5; i++ {
		if renameErr = os.Rename(tmpName, path); renameErr == nil {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	os.Remove(tmpName)
	return renameErr
}
