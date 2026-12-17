// Package launch prepares inputs for the owned C++ host, without logging tickets.
package launch

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"wmpfworkbench/internal/account"
	"wmpfworkbench/internal/app"
)

type refreshFlight struct {
	done    chan struct{}
	access  string
	refresh string
	err     error
}

type recentRefresh struct {
	fromAccess string
	access     string
	refresh    string
	at         time.Time
}

type cachedListing struct {
	row Listing
	at  time.Time
}

type listingFlight struct {
	done chan struct{}
	row  Listing
	err  error
}

const listingCacheTTL = 10 * time.Minute

type Client struct {
	Session         func(context.Context) (account.Session, error)
	HTTP            *http.Client
	Endpoint        string
	PcmgrEndpoint   string
	refreshMu       sync.Mutex
	refreshInFlight map[string]*refreshFlight
	recentRefreshes map[string]recentRefresh
	listingMu       sync.Mutex
	listingCache    map[string]cachedListing
	listingInFlight map[string]*listingFlight
}

func newLaunchHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
			IdleConnTimeout:       30 * time.Second,
			ForceAttemptHTTP2:     false,
		},
		Timeout:       14 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func New(a *account.Client) *Client {
	c := &Client{HTTP: newLaunchHTTPClient(), Endpoint: "https://yybadaccess.3g.qq.com", PcmgrEndpoint: pcmgrNativeURL}
	if a != nil {
		c.Session = a.Session
	}
	return c
}
func object(v any) map[string]any { m, _ := v.(map[string]any); return m }
func text(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}
func integer(v any) int { n, _ := strconv.Atoi(text(v)); return n }
func field(num uint64, value []byte) []byte {
	out := binary.AppendUvarint(nil, num<<3|2)
	out = binary.AppendUvarint(out, uint64(len(value)))
	return append(out, value...)
}
func BuildConfig(id string, encrypted map[string]any) ([]byte, []byte, error) {
	return BuildConfigForHost(id, "wxd44977328b36e647", encrypted)
}

// BuildConfigForHost builds a launch config whose f27 host identity is supplied
// by the channel's launch-parameter response (App Store: wxd449..., PC Manager:
// wx5cd60...).
func BuildConfigForHost(id, hostAppID string, encrypted map[string]any) ([]byte, []byte, error) {
	if !app.AppID.MatchString(id) || !app.AppID.MatchString(hostAppID) {
		return nil, nil, errors.New("invalid appid")
	}
	f27 := field(1, []byte(hostAppID))
	for i, key := range []string{"iv", "data", "timestamp", "authtag"} {
		v, ok := encrypted[key].(string)
		if !ok || v == "" || len(v) > 4<<20 {
			return nil, nil, errors.New("启动信封字段无效")
		}
		f27 = append(f27, field(uint64(i+2), []byte(v))...)
	}
	cfg := field(1, []byte(id))
	cfg = append(cfg, field(8, []byte(`{"require_hwnd_notify":true}`))...)
	cfg = append(cfg, field(27, f27)...)
	return cfg, f27, nil
}
func (c *Client) post(ctx context.Context, session account.Session, path string, value any, business, key, salt string) (map[string]any, error) {
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, errors.New("启动参数编码失败")
	}
	raw := bytes.TrimSuffix(body.Bytes(), []byte{'\n'})
	// The app-store endpoints are slow and flaky (observed 8-17s per call, with
	// occasional timeouts/EOF on stale keep-alive sockets). Retry transport
	// failures and 5xx with a fresh request, nonce, and closed connection — a
	// transient EOF/timeout must not fail the whole launch. Business errors
	// (4xx / non-zero code) are returned immediately: retrying them is useless.
	var res *http.Response
	var err error
	const maxAttempts = 4
	backoffs := []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, 800 * time.Millisecond}
	for attempt := 0; attempt < maxAttempts; attempt++ {
		req, rerr := http.NewRequestWithContext(ctx, "POST", c.Endpoint+path, bytes.NewReader(raw))
		if rerr != nil {
			return nil, errors.New("启动请求地址无效")
		}
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(raw)), nil }
		if attempt > 0 {
			req.Close = true
		}
		ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
		nonce, nerr := rand.Int(rand.Reader, big.NewInt(10000))
		if nerr != nil {
			return nil, errors.New("请求随机数生成失败")
		}
		var requestID [8]byte
		if _, nerr = rand.Read(requestID[:]); nerr != nil {
			return nil, errors.New("请求标识生成失败")
		}
		for hk, hv := range map[string]string{"Content-Type": "application/json", "Cookie": session.Cookie, "User-Agent": "Mozilla/5.0", "Origin": "https://pc.yyb.qq.com", "Referer": "https://pc.yyb.qq.com/", "Ual-Access-Guid": session.Pairs["guid"], "Ual-Access-Openid": session.Pairs["openid"], "Ual-Access-Businessid": business, "Ual-Access-Timestamp": ts, "Ual-Access-Nonce": nonce.String(), "Ual-Access-Requestid": hex.EncodeToString(requestID[:])} {
			req.Header.Set(hk, hv)
		}
		if key != "" {
			hash := md5.Sum([]byte(string(raw) + ts + salt + key + nonce.String()))
			req.Header.Set("Ual-Access-Signature", hex.EncodeToString(hash[:]))
		}
		res, err = c.HTTP.Do(req)
		if err == nil && res.StatusCode < 500 {
			break
		}
		if res != nil {
			res.Body.Close()
		}
		if attempt == maxAttempts-1 {
			if err != nil {
				return nil, fmt.Errorf("启动服务连接失败或请求超时（重试%d次）: %w", maxAttempts, err)
			}
			return nil, fmt.Errorf("启动服务 HTTP %d（重试%d次）", res.StatusCode, maxAttempts)
		}
		wait := backoffs[min(attempt, len(backoffs)-1)]
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("启动服务 HTTP %d", res.StatusCode)
	}
	rawResponse, err := io.ReadAll(io.LimitReader(res.Body, (16<<20)+1))
	if err != nil || len(rawResponse) > 16<<20 {
		return nil, errors.New("启动服务响应超限或读取失败")
	}
	var response map[string]any
	if json.Unmarshal(rawResponse, &response) != nil || response == nil {
		return nil, errors.New("启动服务返回无效 JSON")
	}
	if code, ok := response["code"]; ok {
		if integer(code) != 0 || text(code) != "0" {
			// Preserve the vendor code/message: callers previously saw only
			// "启动服务拒绝请求" and could not tell a blocked appid from a
			// stale ticket or a throttled guid.
			msg := text(response["msg"])
			if msg == "" {
				msg = text(response["message"])
			}
			return nil, fmt.Errorf("启动服务拒绝请求 (code=%v, path=%s, msg=%s)", text(code), path, msg)
		}
	}
	return response, nil
}

func (c *Client) refreshAndApply(ctx context.Context, session *account.Session) error {
	if session == nil {
		return errors.New("账号会话为空")
	}
	if session.Pairs == nil {
		session.Pairs = map[string]string{}
	}
	key := strings.TrimSpace(session.Pairs["openid"])
	if key == "" {
		key = "default"
	}
	oldAccess := session.SDKToken

	c.refreshMu.Lock()
	if c.refreshInFlight == nil {
		c.refreshInFlight = map[string]*refreshFlight{}
	}
	if c.recentRefreshes == nil {
		c.recentRefreshes = map[string]recentRefresh{}
	}
	// If another concurrent launch just rotated this exact expired access_token
	// within the last 60s, reuse the rotated credentials instead of calling
	// pcyyb_refresh_token again with the already-rotated refresh_token.
	if rec, ok := c.recentRefreshes[key]; ok && oldAccess != "" && rec.fromAccess == oldAccess && time.Since(rec.at) < 60*time.Second {
		c.refreshMu.Unlock()
		applyRefreshedTokens(session, rec.access, rec.refresh)
		return nil
	}
	if flight, ok := c.refreshInFlight[key]; ok {
		c.refreshMu.Unlock()
		select {
		case <-flight.done:
			if flight.err != nil {
				return flight.err
			}
			applyRefreshedTokens(session, flight.access, flight.refresh)
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	flight := &refreshFlight{done: make(chan struct{})}
	c.refreshInFlight[key] = flight
	snapshot := *session
	c.refreshMu.Unlock()

	// Run the upstream refresh under a detached timeout so cancelling one
	// waiter does not abort the shared refresh for peer launches.
	refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	access, refresh, err := c.refreshAccessToken(refreshCtx, snapshot)
	cancel()
	if err == nil {
		if perr := account.PersistDumpTokensFor(snapshot.Pairs["openid"], access, refresh); perr != nil && !errors.Is(perr, os.ErrNotExist) {
			err = perr
		}
	}

	c.refreshMu.Lock()
	flight.access = access
	flight.refresh = refresh
	flight.err = err
	if err == nil {
		c.recentRefreshes[key] = recentRefresh{
			fromAccess: oldAccess,
			access:     access,
			refresh:    refresh,
			at:         time.Now(),
		}
	}
	delete(c.refreshInFlight, key)
	close(flight.done)
	c.refreshMu.Unlock()

	if err != nil {
		return err
	}
	applyRefreshedTokens(session, access, refresh)
	return nil
}

func applyRefreshedTokens(session *account.Session, access, refresh string) {
	if session.Pairs == nil {
		session.Pairs = map[string]string{}
	}
	session.SDKToken = access
	session.Pairs["accesstoken"] = access
	session.Pairs["refreshtoken"] = refresh
	session.Cookie = replaceCookieValue(session.Cookie, "accesstoken", access)
	session.Cookie = replaceCookieValue(session.Cookie, "refreshtoken", refresh)
}

// refreshAccessToken renews an expired UAL access_token via the signed
// /pc_yyb/pcyyb_refresh_token endpoint. It returns both rotated tokens; the
// caller persists them so the next process does not have to refresh again.
func (c *Client) refreshAccessToken(ctx context.Context, session account.Session) (string, string, error) {
	openID := session.Pairs["openid"]
	refresh := session.Pairs["refreshtoken"]
	if refresh == "" {
		return "", "", errors.New("PCSDK refresh token 缺失")
	}
	loginType := strings.ToUpper(strings.TrimSpace(session.Pairs["logintype"]))
	if loginType == "" {
		loginType = "WX"
	}
	payload := map[string]any{"userInfo": map[string]any{
		"openId": openID, "refreshToken": refresh,
		"accessToken": session.SDKToken, "loginType": loginType,
	}}
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return "", "", errors.New("刷新请求编码失败")
	}
	raw := bytes.TrimSuffix(body.Bytes(), []byte{'\n'})
	// App Store refreshes on pc_yyb; GameAssist credentials live on the syzslogin
	// business (reference RefreshCredentials/refreshGameAssist).
	path, business, key, checkPath := "/pc_yyb/pcyyb_refresh_token", "pc_yyb", "", "/pc_yyb/pcyyb_check_login"
	if strings.TrimSpace(session.Pairs["provider"]) == "gameassist" {
		path, business, key, checkPath = "/v3/syzs_refresh_token", "syzslogin", "syzslogin", "/v3/syzs_check_login"
	}
	access, nextRefresh, code, err := c.postRefresh(ctx, session, raw, path, business, key)
	if err == nil && code == 0 {
		return access, nextRefresh, nil
	}
	if code == -109 && checkPath != "" {
		checkedAccess, checkedRefresh, checkedCode, checkErr := c.postRefresh(ctx, session, raw, checkPath, business, key)
		if checkErr == nil && checkedCode == 0 {
			return checkedAccess, checkedRefresh, nil
		}
		if err != nil {
			return "", "", fmt.Errorf("%v; check login: %v", err, checkErr)
		}
		if checkErr != nil {
			return "", "", checkErr
		}
	}
	if err != nil {
		return "", "", err
	}
	return "", "", fmt.Errorf("access_token 刷新被拒 (code=%d)", code)
}

// postRefresh performs one signed refresh/check-login request. The signature and
// answer shape mirror protocol.requestCredentials: md5(body+timestamp+key+nonce),
// snake_case or camelCase user info, code as number or numeric string.
func (c *Client) postRefresh(ctx context.Context, session account.Session, raw []byte, path, business, key string) (string, string, int, error) {
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	nonceBig, err := rand.Int(rand.Reader, big.NewInt(10000))
	if err != nil {
		return "", "", 0, err
	}
	nonce := nonceBig.String()
	var requestID [8]byte
	if _, err := rand.Read(requestID[:]); err != nil {
		return "", "", 0, err
	}
	hash := md5.Sum([]byte(string(raw) + ts + key + nonce))
	req, err := http.NewRequestWithContext(ctx, "POST", c.Endpoint+path, bytes.NewReader(raw))
	if err != nil {
		return "", "", 0, err
	}
	headers := map[string]string{
		"Content-Type": "application/json",
		"User-Agent":   "Mozilla/5.0", "Origin": "https://pc.yyb.qq.com", "Referer": "https://pc.yyb.qq.com/",
		"Ual-Access-Businessid": business, "Ual-Access-Timestamp": ts,
		"Ual-Access-Nonce": nonce, "Ual-Access-Signature": hex.EncodeToString(hash[:]),
		"Ual-Access-Requestid": hex.EncodeToString(requestID[:]),
	}
	if guid := session.Pairs["guid"]; guid != "" {
		headers["Ual-Access-Guid"] = guid
	}
	if openID := session.Pairs["openid"]; openID != "" {
		headers["Ual-Access-Openid"] = openID
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", "", 0, fmt.Errorf("刷新请求失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", 0, fmt.Errorf("刷新请求返回 HTTP %d", resp.StatusCode)
	}
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if readErr != nil {
		return "", "", 0, fmt.Errorf("读取刷新响应失败: %w", readErr)
	}
	var response map[string]any
	if json.Unmarshal(data, &response) != nil || response == nil {
		return "", "", 0, fmt.Errorf("刷新响应无效（HTTP %d）", resp.StatusCode)
	}
	code := responseCode(response)
	if code != 0 {
		msg := text(response["msg"])
		if msg == "" {
			msg = text(response["message"])
		}
		return "", "", code, fmt.Errorf("access_token 刷新被拒 (code=%d, msg=%s)", code, msg)
	}
	info := object(response["userInfo"])
	if len(info) == 0 {
		info = object(response["user_info"])
	}
	access := firstString(info, "accessToken", "access_token")
	nextRefresh := firstString(info, "refreshToken", "refresh_token")
	if access == "" {
		for _, ck := range resp.Cookies() {
			if strings.EqualFold(ck.Name, "accesstoken") && ck.Value != "" {
				access = ck.Value
			}
		}
	}
	if access == "" && (firstString(info, "openId", "open_id") != "" ||
		nextRefresh != "" || firstString(info, "expiresIn", "expires_in") != "") {
		// syzs refresh/check-login answers may keep the tokens and only carry
		// user info; the held access token stays valid in that case.
		access = session.SDKToken
	}
	if access == "" {
		return "", "", 0, fmt.Errorf("刷新响应未返回新 access_token (code=%d)", code)
	}
	if nextRefresh == "" {
		nextRefresh = session.Pairs["refreshtoken"]
	}
	return access, nextRefresh, 0, nil
}

func responseCode(response map[string]any) int {
	switch value := response["code"].(type) {
	case float64:
		return int(value)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(value))
		return n
	default:
		return integer(response["code"])
	}
}

func firstString(info map[string]any, keys ...string) string {
	for _, key := range keys {
		if value := strings.TrimSpace(text(info[key])); value != "" {
			return value
		}
	}
	return ""
}

// mintBuffer mints a one-time login ticket with the reference protocol for the
// account's channel: App Store on pc_yyb_auth (user_type 0), GameAssist on
// /v3/syzs_get_wx_login_buffer_auth under syzslogin_auth (user_type 1).
func (c *Client) mintBuffer(ctx context.Context, session account.Session, accessToken string) (string, error) {
	openID := strings.TrimSpace(session.Pairs["openid"])
	endpoint := "/pc_yyb_auth/pcyyb_get_wx_login_buffer_auth"
	business, key, userType := "pc_yyb_auth", "wgrdg373hy26ww2", 0
	if strings.TrimSpace(session.Pairs["provider"]) == "gameassist" {
		endpoint = "/v3/syzs_get_wx_login_buffer_auth"
		business, key, userType = "syzslogin_auth", "b33c215aeed11ecafdd81f1aaafee732", 1
	}
	payload := map[string]any{"extInfo": map[string]any{"listS": map[string]any{
		"unionid":      map[string]any{"value": []any{openID}},
		"user_id":      map[string]any{"value": []any{openID}},
		"access_token": map[string]any{"value": []string{accessToken}},
	}, "listI": map[string]any{"user_type": map[string]any{"value": []int{userType}}}}}
	res, err := c.post(ctx, session, endpoint, payload, business, key, "")
	if err != nil {
		return "", err
	}
	candidates := []any{
		object(object(object(res["ext_info"])["list_s"])["login_buffer"])["value"],
		object(object(object(res["extInfo"])["listS"])["login_buffer"])["value"],
		object(object(object(res["extInfo"])["list_s"])["login_buffer"])["value"],
		object(object(object(res["ext_info"])["listS"])["login_buffer"])["value"],
	}
	for _, raw := range candidates {
		values, _ := raw.([]any)
		if len(values) > 0 {
			if ticket := text(values[0]); ticket != "" {
				return ticket, nil
			}
		}
	}
	return "", errors.New("刷新响应未返回 login_buffer")
}

// replaceCookieValue rewrites one name=value pair in a Cookie header,
// percent-encoding the value the same way dumpsource.go builds it.
func replaceCookieValue(cookie, name, value string) string {
	parts := strings.Split(cookie, ";")
	for i, part := range parts {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 && strings.EqualFold(kv[0], name) {
			parts[i] = kv[0] + "=" + url.PathEscape(value)
			break
		}
	}
	return strings.Join(parts, "; ")
}

// isTokenExpired recognizes the vendor's access_token-expired refusal so the
// mint flow can refresh once and retry.
func isTokenExpired(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "access_token expired") || strings.Contains(msg, "42001") ||
		strings.Contains(msg, "40001") || strings.Contains(msg, "invalid credential") ||
		strings.Contains(msg, "not latest")
}

func (c *Client) Mint(ctx context.Context, id, entry, dest string) (map[string]any, error) {
	return c.mint(ctx, id, entry, dest, false, true)
}

// MintFresh ignores the login buffer cached in the local session and fetches a
// new one from the authenticated login-buffer endpoint. It is intended for a
// single recovery attempt after Runtime rejects the previous ticket.
func (c *Client) MintFresh(ctx context.Context, id, entry, dest string) (map[string]any, error) {
	return c.mint(ctx, id, entry, dest, true, true)
}

type Listing struct {
	AppID    string
	AppName  string
	GameType int
	Listed   bool
	State    string
	Reason   string
	Detail   map[string]any
}

// ClassifyApp checks YingYongBao listing state without minting a launch ticket
// or encrypting launch parameters. Unlisted apps are a normal result, not an
// error: they are launched through the two-hop path.
func (c *Client) ClassifyApp(ctx context.Context, id string) (Listing, error) {
	out := Listing{AppID: id, State: "invalid"}
	if !app.AppID.MatchString(id) {
		return out, errors.New("appid 不合法")
	}
	c.listingMu.Lock()
	if c.listingCache != nil {
		if entry, ok := c.listingCache[id]; ok && time.Since(entry.at) < listingCacheTTL {
			c.listingMu.Unlock()
			return entry.row, nil
		}
	}
	if c.listingInFlight == nil {
		c.listingInFlight = map[string]*listingFlight{}
	}
	if flight, ok := c.listingInFlight[id]; ok {
		c.listingMu.Unlock()
		select {
		case <-flight.done:
			return flight.row, flight.err
		case <-ctx.Done():
			return out, ctx.Err()
		}
	}
	flight := &listingFlight{done: make(chan struct{})}
	c.listingInFlight[id] = flight
	c.listingMu.Unlock()

	var fetchErr error
	defer func() {
		flight.row = out
		flight.err = fetchErr
		c.listingMu.Lock()
		delete(c.listingInFlight, id)
		close(flight.done)
		c.listingMu.Unlock()
	}()

	if c.Session == nil {
		fetchErr = errors.New("登录服务尚未配置")
		return out, fetchErr
	}
	session, err := c.Session(ctx)
	if err != nil {
		fetchErr = err
		return out, err
	}
	if strings.TrimSpace(session.Pairs["provider"]) == "pcmgr" {
		// PC Manager runs applets directly with its native launch-data command
		// (20158); App Store listing state is not its launch gate. Direct launch
		// also avoids the two-hop runtime switch that resets the PC Manager host.
		if _, launchErr := pcmgrFetchLaunchData(ctx, c, session, id, ""); launchErr != nil {
			out.State = "unlisted"
			out.Reason = "电脑管家启动参数不可用: " + launchErr.Error()
			c.putListingCache(id, out)
			return out, nil
		}
		out.Listed = true
		out.State = "listed"
		out.Reason = "电脑管家渠道由原生命令 20158 提供启动参数"
		c.putListingCache(id, out)
		return out, nil
	}
	detail, err := c.post(ctx, session, "/pc_yyb_client/pcyyb_get_app_detail", map[string]any{
		"env_info": map[string]any{"guid": session.Pairs["guid"], "media_channel": "2100100018"},
		"pkg_name": id,
	}, "pc_yyb", "", "")
	if err != nil {
		fetchErr = err
		return out, err
	}
	code, hasCode := detail["code"]
	if hasCode && integer(code) != 0 {
		fetchErr = fmt.Errorf("应用宝详情请求失败：code=%v", code)
		return out, fetchErr
	}
	var info map[string]any
	apps := object(object(detail["data"])["apps"])
	if len(apps) == 0 {
		out.State = "unlisted"
		out.Reason = "应用宝详情未返回小程序列表"
		c.putListingCache(id, out)
		return out, nil
	}
	for _, v := range apps {
		if candidate := object(v); candidate["pkg_name"] == id {
			info = candidate
			break
		}
	}
	if info == nil {
		out.State = "unlisted"
		out.Reason = "应用宝详情未返回目标小程序"
		c.putListingCache(id, out)
		return out, nil
	}
	out.Detail = info
	out.AppName, _ = info["app_name"].(string)
	out.GameType = integer(info["game_type"])
	status := integer(info["status"])
	out.State = "unlisted"
	if status == 1 && (out.GameType == 2 || out.GameType == 3) {
		out.Listed = true
		out.State = "listed"
	} else {
		out.Reason = fmt.Sprintf("status=%d game_type=%d 不支持直启，允许二跳", status, out.GameType)
	}
	c.putListingCache(id, out)
	return out, nil
}

func (c *Client) getCachedListing(id string) (Listing, bool) {
	c.listingMu.Lock()
	defer c.listingMu.Unlock()
	if c.listingCache == nil {
		return Listing{}, false
	}
	entry, ok := c.listingCache[id]
	if !ok || time.Since(entry.at) >= listingCacheTTL {
		return Listing{}, false
	}
	return entry.row, true
}

func (c *Client) putListingCache(id string, row Listing) {
	c.listingMu.Lock()
	defer c.listingMu.Unlock()
	if c.listingCache == nil {
		c.listingCache = map[string]cachedListing{}
	}
	c.listingCache[id] = cachedListing{row: row, at: time.Now()}
}

// MintLaunch prepares everything needed to start the runtime except the one-time
// login ticket. The ticket is minted later only if GetUserInfo reports
// kIlinkRequireManualLogin.
func (c *Client) MintLaunch(ctx context.Context, id, entry, dest string) (map[string]any, error) {
	return c.mint(ctx, id, entry, dest, false, false)
}

// requireLaunchableProvider rejects accounts whose login ticket belongs to
// another host appid than the workbench runtime can drive. QQ Browser tickets
// are minted for its own host and it has no launch-parameter issuing chain.
func requireLaunchableProvider(session account.Session) error {
	switch strings.TrimSpace(session.Pairs["provider"]) {
	case "", "appstore", "gameassist", "pcmgr":
		return nil
	case "qbbrowser":
		return errors.New("QQ 浏览器账号的票据属于 QQ 浏览器宿主，工作台无法用它启动小程序；请切换到应用宝账号再启动")
	default:
		return fmt.Errorf("渠道 %s 的账号不能用于启动小程序；请切换到应用宝账号再启动", session.Pairs["provider"])
	}
}

func (c *Client) mint(ctx context.Context, id, entry, dest string, freshTicket, includeTicket bool) (map[string]any, error) {
	if !app.AppID.MatchString(id) || len(entry) > 4096 {
		return nil, errors.New("appid 或启动路径不合法")
	}
	if c.Session == nil {
		return nil, errors.New("登录服务尚未配置")
	}
	session, err := c.Session(ctx)
	if err != nil {
		return nil, err
	}
	if err := requireLaunchableProvider(session); err != nil {
		return nil, err
	}
	loginProvider := strings.TrimSpace(session.Pairs["provider"])
	var info map[string]any
	kind := 0
	appName := ""
	if loginProvider == "pcmgr" {
		// PC Manager's own native launch-data command (20158) is the authority
		// for launchability; App Store listing state does not apply (an applet
		// may be unlisted there yet still have a valid PC Manager envelope). The
		// App Store detail is still queried opportunistically for display name
		// and game type metadata.
		detail, derr := c.post(ctx, session, "/pc_yyb_client/pcyyb_get_app_detail", map[string]any{"env_info": map[string]any{"guid": session.Pairs["guid"], "media_channel": "2100100018"}, "pkg_name": id}, "pc_yyb", "", "")
		if derr == nil {
			for _, v := range object(object(detail["data"])["apps"]) {
				if candidate := object(v); candidate["pkg_name"] == id {
					info = candidate
					break
				}
			}
		}
		if info != nil {
			appName, _ = info["app_name"].(string)
			kind = integer(info["game_type"])
		}
		if kind != 2 && kind != 3 {
			kind = 3
		}
	} else {
		if cached, ok := c.getCachedListing(id); ok && cached.Listed && len(cached.Detail) > 0 {
			info = cached.Detail
		} else {
			detail, err := c.post(ctx, session, "/pc_yyb_client/pcyyb_get_app_detail", map[string]any{"env_info": map[string]any{"guid": session.Pairs["guid"], "media_channel": "2100100018"}, "pkg_name": id}, "pc_yyb", "", "")
			if err != nil {
				return nil, err
			}
			for _, v := range object(object(detail["data"])["apps"]) {
				if candidate := object(v); candidate["pkg_name"] == id {
					info = candidate
					break
				}
			}
			if info != nil && integer(info["status"]) == 1 {
				cachedKind := integer(info["game_type"])
				if cachedKind == 2 || cachedKind == 3 {
					cachedName, _ := info["app_name"].(string)
					c.putListingCache(id, Listing{AppID: id, State: "listed", Listed: true, AppName: cachedName, GameType: cachedKind, Detail: info})
				}
			}
		}
		if info == nil {
			return nil, errors.New("服务端详情中没有请求的小程序")
		}
		if integer(info["status"]) != 1 {
			return nil, errors.New("小程序当前未上架")
		}
		kind = integer(info["game_type"])
		if kind != 2 && kind != 3 {
			return nil, errors.New("服务端详情未提供有效的小程序类型")
		}
		appName, _ = info["app_name"].(string)
	}
	var encrypted map[string]any
	hostAppID := "wxd44977328b36e647"
	if loginProvider == "gameassist" {
		// GameAssist tickets are issued for its own host appid (login buffer
		// field 3); an App Store host appid makes the TranslateLink CGI reject
		// the launch immediately with code 106 (kILinkTranslateLinkCgiRespInvalid).
		hostAppID = "wxef99873dbfab493c"
	}
	if loginProvider == "pcmgr" {
		encrypted, err = pcmgrFetchLaunchData(ctx, c, session, id, entry)
		if err != nil {
			return nil, err
		}
		hostAppID = text(encrypted["appid"])
	} else {
		launch, err := c.post(ctx, session, "/v3/pcyyb_encrypt_wx_mini_program_launch_param", map[string]any{"app_id": id, "entry_url": entry, "host_scene": "2100100018"}, "pc_yyb", "84e752c6ed95c057", "df683a7f1c814b4f")
		if err != nil {
			return nil, err
		}
		encrypted = object(launch["encrypt_param"])
	}
	cfg, f27, err := BuildConfigForHost(id, hostAppID, encrypted)
	if err != nil {
		return nil, err
	}
	// An empty scope means the channel hands over a login ticket instead of an
	// App Store token (PC Manager, QQ Browser): the ticket already carries the
	// authorization, so the OAuth scope check only applies when one is reported.
	scope := strings.ReplaceAll(session.SDKScope, "%2C", ",")
	if strings.TrimSpace(scope) != "" {
		scoped := false
		for _, s := range strings.Split(scope, ",") {
			if strings.TrimSpace(s) == "snsapi_runtime_pcsdk" {
				scoped = true
			}
		}
		if !scoped {
			return nil, errors.New("需要实际 PCSDK 授权")
		}
	}
	ticket := ""
	if includeTicket {
		ticket = session.LoginBuffer
		if freshTicket || ticket == "" {
			var buf string
			if loginProvider == "pcmgr" {
				buf, err = pcmgrFetchLoginBuffer(ctx, c, session)
				if err != nil {
					return nil, err
				}
			} else {
				if session.SDKToken == "" {
					return nil, errors.New("PCSDK token 缺失")
				}
				buf, err = c.mintBuffer(ctx, session, session.SDKToken)
				if err != nil {
					// access_token expiry is the common case for a long-lived dump
					// account; refresh once and retry, mirroring wxapkg-dump's login
					// flow (which refreshes before minting the buffer).
					if isTokenExpired(err) {
						if rerr := c.refreshAndApply(ctx, &session); rerr != nil {
							return nil, fmt.Errorf("access_token 已过期且刷新失败: %w", rerr)
						}
						buf, err = c.mintBuffer(ctx, session, session.SDKToken)
					}
					if err != nil {
						return nil, err
					}
				}
			}
			ticket = buf
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(ticket)
		if err != nil || len(decoded) == 0 {
			return nil, errors.New("登录票据格式无效")
		}
	}
	cfgHash, ticketHash := sha256.Sum256(cfg), sha256.Sum256([]byte(ticket))
	provider := "launch_only"
	if includeTicket {
		provider = "desktop_login"
	}
	meta := map[string]any{"appid": id, "app_name": appName, "game_type": kind, "entry_empty": entry == "", "minted_at": time.Now().Format("2006-01-02 15:04:05"), "cfg_bytes": len(cfg), "f27_bytes": len(f27), "login_buffer_chars": len(ticket), "cfg_sha256": hex.EncodeToString(cfgHash[:]), "login_sha256": hex.EncodeToString(ticketHash[:]), "provider": provider}
	// Publish a directory only after all responses and formats pass. An existing
	// session directory is never reused, preventing a mixed old/new ticket pair.
	dest, err = filepath.Abs(dest)
	if err != nil {
		return nil, err
	}
	if _, err = os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("启动输入目录已存在或不可访问")
	}
	if err = os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dest), ".launch-inputs-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	files := map[string][]byte{"launch.bin": cfg, "game_type.txt": []byte(strconv.Itoa(kind))}
	if includeTicket {
		files["login.txt"] = []byte(ticket)
	}
	for name, data := range files {
		if err = os.WriteFile(filepath.Join(tmp, name), data, 0600); err != nil {
			return nil, errors.New("无法写入启动输入")
		}
	}
	if err = app.WriteJSON(filepath.Join(tmp, "metadata.json"), meta); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if err = os.Rename(tmp, dest); err != nil {
		return nil, errors.New("无法发布启动输入")
	}
	return meta, nil
}

// MintLoginBuffer writes the one-time login ticket into an existing launch
// input directory. It is called only after the host reports that WMPF requires
// a manual login.
func (c *Client) MintLoginBuffer(ctx context.Context, dest string, fresh bool) error {
	if c.Session == nil {
		return errors.New("登录服务尚未配置")
	}
	session, err := c.Session(ctx)
	if err != nil {
		return err
	}
	if err := requireLaunchableProvider(session); err != nil {
		return err
	}
	ticket := session.LoginBuffer
	if fresh || ticket == "" {
		loginProvider := strings.TrimSpace(session.Pairs["provider"])
		var buf string
		if loginProvider == "pcmgr" {
			buf, err = pcmgrFetchLoginBuffer(ctx, c, session)
			if err != nil {
				return err
			}
		} else {
			if session.SDKToken == "" {
				return errors.New("PCSDK token 缺失")
			}
			buf, err = c.mintBuffer(ctx, session, session.SDKToken)
			if err != nil {
				if isTokenExpired(err) {
					if rerr := c.refreshAndApply(ctx, &session); rerr != nil {
						return fmt.Errorf("access_token 已过期且刷新失败: %w", rerr)
					}
					buf, err = c.mintBuffer(ctx, session, session.SDKToken)
				}
				if err != nil {
					return err
				}
			}
		}
		ticket = buf
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(ticket)
	if err != nil || len(decoded) == 0 {
		return errors.New("登录票据格式无效")
	}
	dir, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return errors.New("启动输入目录不存在")
	}
	tmp, err := os.CreateTemp(dir, ".login-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err = tmp.WriteString(ticket); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Chmod(tmpName, 0600); err != nil {
		return err
	}
	return os.Rename(tmpName, filepath.Join(dir, "login.txt"))
}
