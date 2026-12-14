// Package dumpclient is the Go-side client for the wxapkg-dump HTTP API.
// wxapkg-dump is a Rust sidecar; all login and package-export work is done
// through its local HTTP endpoints. Credentials never leave the sidecar.
package dumpclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	reDownload    = regexp.MustCompile(`downloading package (\d+)/(\d+):\s*(.+)$`)
	reReconstruct = regexp.MustCompile(`reconstructing (\d+)/(\d+):\s*(.+)$`)
	reDownloaded  = regexp.MustCompile(`downloaded (\d+)/(\d+) package\(s\)`)
	reUnpackFiles = regexp.MustCompile(`unpack finished: (\d+) file\(s\)`)
)

const (
	defaultBase   = "http://127.0.0.1:8788"
	healthPath    = "/api/health"
	statusPath    = "/api/ilink/status"
	keepAlivePath = "/api/ilink/account/keepalive"
	loginQRPath   = "/api/ilink/login/qr"
	loginCheck    = "/api/ilink/login/check"
	channelsPath  = "/api/ilink/channels"
	accountsPath  = "/api/ilink/accounts"
	selectPath    = "/api/ilink/account/select"
	downloadPath  = "/api/ilink/download"
	recentPath    = "/api/ilink/recent"
	// exeName is the sidecar binary. It ships inside the release bundle
	// (native/internal/bundle/bin) and is extracted next to the app at runtime,
	// so its location is resolved relative to the executable, never hardcoded.
	exeName = "wxapkg-dump.exe"
)

// Options configures the sidecar connection and process.
type Options struct {
	BaseURL    string // HTTP base, default http://127.0.0.1:8788
	ExePath    string // wxapkg-dump binary; default from WXAPKG_DUMP_EXE or known path
	Workspace  string // server --workspace; empty means the binary's default
	RemoteHome string // WXAPKG_REMOTE_HOME passed to the sidecar child process
	AdminKey   string // optional x-admin-key
	AutoStart  bool   // start the sidecar if not reachable
	ManagedDir string // only a wxapkg-dump.exe under this directory may be replaced
	Logf       func(string, ...any)
}

// startCommand is an indirection for tests. The sidecar is a long-lived
// service: it must never be tied to the context of the tool call that first
// started it, so startLocked always passes a deliberately long-lived context.
var startCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, name, args...)
}

func withEnv(env []string, key, value string) []string {
	if value == "" {
		return env
	}
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	for _, item := range env {
		if !strings.HasPrefix(item, prefix) {
			out = append(out, item)
		}
	}
	return append(out, prefix+value)
}

// Client talks to one wxapkg-dump sidecar.
type Client struct {
	opts     Options
	http     *http.Client
	mu       sync.Mutex
	cmd      *exec.Cmd
	searched []string // locations already checked when the binary was missing
}

// Envelope is the common response shape of wxapkg-dump's HTTP API.
type Envelope struct {
	OK       bool            `json:"ok"`
	Command  string          `json:"command"`
	Version  string          `json:"version"`
	Protocol int             `json:"protocol"`
	Data     json.RawMessage `json:"data"`
	Error    *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Hint    string `json:"hint"`
	} `json:"error"`
}

// AccountView is one account as reported by the sidecar's status/accounts API.
//
// Accounts are keyed by (provider, identity): the same WeChat account may be
// signed in on several channels at once, and each is its own account row.
type AccountView struct {
	NickName     string `json:"nickName"`
	Avatar       string `json:"avatar"`
	Status       string `json:"status"`
	StatusEn     string `json:"statusEn"`
	Online       bool   `json:"online"`
	OpenID       string `json:"openid"`
	Provider     string `json:"provider"`
	ProviderName string `json:"providerName"`
	Identity     string `json:"identity"`
	LastRefresh  int64  `json:"lastRefreshAt"`
	UpdatedAt    int64  `json:"updatedAt"`
	Current      bool   `json:"current"`
}

// Ref is the key the account endpoints take. Sidecars that know channels report
// an identity (`appstore:<openid>`); older ones only have the openid.
func (a AccountView) Ref() string {
	if ref := strings.TrimSpace(a.Identity); ref != "" {
		return ref
	}
	return a.OpenID
}

// ChannelOption is one login channel the sidecar can mint a QR code for.
type ChannelOption struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Default   bool   `json:"default"`
}

// Status is the public account state returned by /api/ilink/status.
type Status struct {
	Implementation string        `json:"implementation"`
	Account        *AccountView  `json:"account"`
	Accounts       []AccountView `json:"accounts"`
	Warnings       []string      `json:"warnings"`
	Version        string        `json:"-"`
	Protocol       int           `json:"-"`
}

// KeepAliveResult is the public result of /api/ilink/account/keepalive.
type KeepAliveResult struct {
	Account  *AccountView  `json:"account"`
	Accounts []AccountView `json:"accounts"`
	All      bool          `json:"all"`
}

// LoginQR is the response of /api/ilink/login/qr.
type LoginQR struct {
	SessionID   string `json:"sessionId"`
	QRContent   string `json:"qrContent"`
	QRImage     string `json:"qrImage"`
	ExpiresIn   int    `json:"expiresIn"`
	Product     string `json:"product"`
	ChannelName string `json:"channelName"`
}

// LoginCheck is the response of /api/ilink/login/check.
type LoginCheck struct {
	Status   string `json:"status"`
	NickName string `json:"nickName"`
	Avatar   string `json:"avatar"`
	OpenID   string `json:"openid"`
	Message  string `json:"message"`
}

// DownloadOptions maps to /api/ilink/download's request body.
type DownloadOptions struct {
	AppID       string `json:"appid,omitempty"`
	Username    string `json:"username,omitempty"`
	Out         string `json:"out"`
	VersionType int    `json:"versionType,omitempty"`
	Version     string `json:"version,omitempty"`
	AllPackages bool   `json:"allPackages,omitempty"`
	Concurrency int    `json:"concurrency,omitempty"`
	Unpack      bool   `json:"unpack,omitempty"`
	Beautify    bool   `json:"beautify,omitempty"`
}

// DownloadResult is the selected subset of /api/ilink/download's data.
type DownloadResult struct {
	AppID       string `json:"appid"`
	Username    string `json:"username"`
	OutDir      string `json:"outDir"`
	UnpackedDir string `json:"unpackedDir"`
	Packages    []struct {
		Module string `json:"module"`
		Type   int    `json:"type"`
		Size   int64  `json:"size"`
		Path   string `json:"path"`
		Error  string `json:"error"`
	} `json:"packages"`
}

func New(o Options) *Client {
	if o.BaseURL == "" {
		o.BaseURL = defaultBase
	}
	o.BaseURL = strings.TrimRight(o.BaseURL, "/")
	c := &Client{opts: o, http: &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
	if o.ExePath == "" {
		c.opts.ExePath, c.searched = resolveExe(inferDataDir(o.ManagedDir))
	}
	return c
}

// inferDataDir maps the managed <data>/bin directory back to <data>.
func inferDataDir(managedDir string) string {
	cleaned := filepath.Clean(strings.TrimSpace(managedDir))
	if cleaned == "" || cleaned == "." {
		return ""
	}
	if strings.EqualFold(filepath.Base(cleaned), "bin") {
		return filepath.Dir(cleaned)
	}
	return cleaned
}

// isExistingFile rejects directories, dangling links and empty paths: an env
// override that points nowhere must not hide a healthy extracted copy.
func isExistingFile(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

// newestVersionExe picks the most recently written wxapkg-dump.exe under
// <data>/bin/versions/*/; an older env override is deliberately not trusted.
func newestVersionExe(versionsDir string) string {
	entries, err := os.ReadDir(versionsDir)
	if err != nil {
		return ""
	}
	bestPath, bestMod := "", time.Time{}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		path := filepath.Join(versionsDir, entry.Name(), exeName)
		st, err := os.Stat(path)
		if err != nil || st.IsDir() {
			continue
		}
		if bestPath == "" || st.ModTime().After(bestMod) || (st.ModTime().Equal(bestMod) && path > bestPath) {
			bestPath, bestMod = path, st.ModTime()
		}
	}
	return bestPath
}

// resolveExe locates the sidecar binary without any hardcoded absolute path.
// Order: a valid WXAPKG_DUMP_EXE, the newest <data>/bin/versions/*/wxapkg-dump.exe,
// then conventional locations relative to the executable and CWD.
// Returns the first existing file, or exeName with the list of places checked.
func resolveExe(extraDataDirs ...string) (string, []string) {
	var searched []string
	if v := strings.TrimSpace(os.Getenv("WXAPKG_DUMP_EXE")); v != "" {
		if isExistingFile(v) {
			return v, nil
		}
		searched = append(searched, v)
	}
	var candidates []string
	dataDirs := make([]string, 0, 3+len(extraDataDirs))
	for _, dir := range extraDataDirs {
		if strings.TrimSpace(dir) != "" {
			dataDirs = append(dataDirs, dir)
		}
	}
	if home := strings.TrimSpace(os.Getenv("WMPF_HOME")); home != "" {
		dataDirs = append(dataDirs, filepath.Join(home, "data"))
	}
	if self, err := os.Executable(); err == nil {
		dir := filepath.Dir(self)
		candidates = append(candidates,
			filepath.Join(dir, exeName),
			filepath.Join(dir, "bin", exeName),
			filepath.Join(dir, "data", "bin", exeName),
		)
		dataDirs = append(dataDirs, filepath.Join(dir, "data"))
	}
	if wd, err := os.Getwd(); err == nil {
		candidates = append(candidates,
			filepath.Join(wd, exeName),
			filepath.Join(wd, "bin", exeName),
		)
		dataDirs = append(dataDirs, filepath.Join(wd, "data"))
	}
	for _, dataDir := range dataDirs {
		versionsDir := filepath.Join(dataDir, "bin", "versions")
		if found := newestVersionExe(versionsDir); found != "" {
			return found, nil
		}
		searched = append(searched, filepath.Join(versionsDir, "*", exeName))
	}
	for _, candidate := range candidates {
		if isExistingFile(candidate) {
			return candidate, nil
		}
		searched = append(searched, candidate)
	}
	return exeName, searched
}

func (c *Client) logf(format string, args ...any) {
	if c.opts.Logf != nil {
		c.opts.Logf(format, args...)
	}
}

func (c *Client) baseHost() string {
	u := strings.TrimPrefix(c.opts.BaseURL, "http://")
	if i := strings.IndexAny(u, "/:"); i > 0 {
		return u[:i]
	}
	return u
}
func (c *Client) port() int {
	u := strings.TrimPrefix(c.opts.BaseURL, "http://")
	if i := strings.LastIndex(u, ":"); i > 0 {
		n, _ := strconv.Atoi(strings.TrimPrefix(u[i+1:], "/"))
		return n
	}
	return 80
}

// Reachable reports whether the sidecar's HTTP API actually answers with a
// valid envelope. A bare TCP listener or a foreign service's 2xx CORS reply is
// not evidence that wxapkg-dump is usable.
func (c *Client) Reachable(ctx context.Context) bool {
	return c.probeHealthy(ctx, healthPath) || c.probeHealthy(ctx, statusPath)
}

func (c *Client) probeHealthy(ctx context.Context, path string) bool {
	probeCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, c.opts.BaseURL+path, nil)
	if err != nil {
		return false
	}
	if c.opts.AdminKey != "" {
		req.Header.Set("x-admin-key", c.opts.AdminKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return false
	}
	var env Envelope
	return json.Unmarshal(body, &env) == nil && env.OK
}

// Ensure starts the sidecar process when AutoStart is set and it is not up.
// If the configured port is occupied by an old wxapkg-dump without the
// keepalive route, the old process is replaced only when it can be proven to
// be a managed wxapkg-dump.exe under ManagedDir.
func (c *Client) Ensure(ctx context.Context) error {
	if c.Reachable(ctx) {
		if _, err := c.Status(ctx); err != nil {
			return fmt.Errorf("端口 %s 已被不兼容服务占用：%w", net.JoinHostPort(c.baseHost(), strconv.Itoa(c.port())), err)
		}
		supported, probeErr := c.keepAliveCompatible(ctx)
		if probeErr != nil {
			return probeErr
		}
		if supported {
			return c.ensureListenerIdentity(ctx)
		}
		if !c.opts.AutoStart {
			return c.incompatibleSidecarError()
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if err := c.ensureExe(); err != nil {
			return err
		}
		if c.Reachable(ctx) {
			supported, probeErr = c.keepAliveCompatible(ctx)
			if probeErr != nil {
				return probeErr
			}
			if supported {
				return nil
			}
		}
		if err := c.replaceIncompatibleSidecar(ctx); err != nil {
			return err
		}
		return c.startLocked(ctx)
	}
	if !c.opts.AutoStart {
		return errors.New("wxapkg-dump server 未运行")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureExe(); err != nil {
		return err
	}
	if c.Reachable(ctx) {
		supported, probeErr := c.keepAliveCompatible(ctx)
		if probeErr != nil {
			return probeErr
		}
		if supported {
			return nil
		}
		if err := c.replaceIncompatibleSidecar(ctx); err != nil {
			return err
		}
	}
	return c.startLocked(ctx)
}

func (c *Client) keepAliveCompatible(ctx context.Context) (bool, error) {
	supported, err := c.supportsKeepAlive(ctx)
	if err != nil {
		return false, fmt.Errorf("无法确认 wxapkg-dump 版本（账号保活探测失败）：%w；为避免误杀，未自动替换进程", err)
	}
	return supported, nil
}

func (c *Client) ensureExe() error {
	// Re-resolve once in case the bundle extracted the helper after New().
	if _, err := os.Stat(c.opts.ExePath); err != nil {
		if resolved, searched := resolveExe(inferDataDir(c.opts.ManagedDir)); resolved != c.opts.ExePath {
			c.opts.ExePath, c.searched = resolved, searched
		}
	}
	if _, err := os.Stat(c.opts.ExePath); err != nil {
		hint := "请确认程序目录下存在 " + exeName + "，或设置环境变量 WXAPKG_DUMP_EXE 指向该文件"
		if len(c.searched) > 0 {
			return fmt.Errorf("未找到 %s（已查找：%s）；%s", exeName, strings.Join(c.searched, "、"), hint)
		}
		return fmt.Errorf("未找到 %s（当前路径：%s）；%s", exeName, c.opts.ExePath, hint)
	}
	return nil
}

func (c *Client) startLocked(ctx context.Context) error {
	args := []string{"serve", "--bind", net.JoinHostPort(c.baseHost(), strconv.Itoa(c.port()))}
	if c.opts.Workspace != "" {
		args = append(args, "--workspace", c.opts.Workspace)
	}
	// The sidecar outlives the call that started it: never bind cmd to ctx.
	cmd := startCommand(context.Background(), c.opts.ExePath, args...)
	cmd.Env = withEnv(os.Environ(), "WXAPKG_REMOTE_HOME", c.opts.RemoteHome)
	// Detached from GUI console on Windows: CREATE_NO_WINDOW (0x08000000).
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x08000000}
	if err := cmd.Start(); err != nil {
		return err
	}
	c.cmd = cmd
	go func(started *exec.Cmd) {
		_ = started.Wait()
		c.mu.Lock()
		if c.cmd == started {
			c.cmd = nil
		}
		c.mu.Unlock()
	}(cmd)
	c.logf("wxapkg-dump sidecar 已启动：%s", c.opts.BaseURL)
	// ctx only bounds how long the caller waits for readiness.
	waitCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if c.Reachable(waitCtx) {
			return nil
		}
		select {
		case <-ticker.C:
		case <-waitCtx.Done():
			// Reclaim only the process launched above; do not treat a ready
			// sidecar as owned by the caller's context.
			_ = cmd.Process.Kill()
			if c.cmd == cmd {
				c.cmd = nil
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			return errors.New("wxapkg-dump server 启动超时")
		}
	}
}

// Stop terminates a sidecar started by this client.
func (c *Client) Stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
		c.cmd = nil
		c.logf("wxapkg-dump sidecar 已停止")
	}
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	return c.doTimeout(ctx, method, path, in, out, 0)
}

// doTimeout runs a request with an optional per-call timeout override. The
// QR check endpoint is a server-side long poll (~15s) and needs more than the
// default client timeout.
func (c *Client) doTimeout(ctx context.Context, method, path string, in, out any, timeout time.Duration) error {
	var rdr io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.opts.BaseURL+path, rdr)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.opts.AdminKey != "" {
		req.Header.Set("x-admin-key", c.opts.AdminKey)
	}
	cli := c.http
	if timeout > 0 {
		clone := *c.http
		clone.Timeout = timeout
		cli = &clone
	}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	var env Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("wxapkg-dump 响应无效 (HTTP %d): %s", resp.StatusCode, string(body[:min(len(body), 200)]))
	}
	if !env.OK {
		if env.Error != nil {
			return fmt.Errorf("%s: %s", env.Error.Code, env.Error.Message)
		}
		return fmt.Errorf("wxapkg-dump 返回失败 (HTTP %d)", resp.StatusCode)
	}
	if out != nil && len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, out); err != nil {
			return err
		}
	}
	if status, ok := out.(*Status); ok {
		status.Version = env.Version
		status.Protocol = env.Protocol
	}
	return nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Status returns the sidecar's public account state.
func (c *Client) Status(ctx context.Context) (Status, error) {
	var s Status
	err := c.do(ctx, http.MethodGet, statusPath, nil, &s)
	return s, err
}

// Health is the build identity a sidecar reports about itself. Older builds
// only fill Version; Build/PID/Exe were added in 1.0.1.
type Health struct {
	Version string `json:"version"`
	Build   string `json:"build"`
	PID     int    `json:"pid"`
	Exe     string `json:"exe"`
}

// Health reads the sidecar's self-description.
func (c *Client) Health(ctx context.Context) (Health, error) {
	var health Health
	err := c.do(ctx, http.MethodGet, healthPath, nil, &health)
	return health, err
}

// KeepAlive renews the current account's UAL/iLink session and persists the
// rotated credentials in the sidecar. This is the real account maintenance
// operation; Status only reads cached state.
func (c *Client) KeepAlive(ctx context.Context) (KeepAliveResult, error) {
	var out KeepAliveResult
	err := c.doTimeout(ctx, http.MethodPost, keepAlivePath, map[string]any{}, &out, 90*time.Second)
	return out, err
}

// LoginQR creates a QR login session on one channel. An empty product means the
// sidecar's default (App Store), which is also what a sidecar predating channels
// understands. It fetches a code from the remote service and can take >10s on a
// slow network, so it uses a longer timeout.
func (c *Client) LoginQR(ctx context.Context, product string) (LoginQR, error) {
	body := map[string]any{}
	if name := strings.TrimSpace(product); name != "" {
		body["product"] = name
	}
	var q LoginQR
	err := c.doTimeout(ctx, http.MethodPost, loginQRPath, body, &q, 60*time.Second)
	return q, err
}

// Channels lists the login channels this sidecar supports. A sidecar built
// before channels answers 404, and the caller keeps its single default.
func (c *Client) Channels(ctx context.Context) ([]ChannelOption, error) {
	var out struct {
		Channels []ChannelOption `json:"channels"`
	}
	if err := c.do(ctx, http.MethodGet, channelsPath, nil, &out); err != nil {
		return nil, err
	}
	return out.Channels, nil
}

// CheckQR polls a QR login session. The server implements this as a long poll
// (~15s per call), so it needs a longer client timeout than regular endpoints.
func (c *Client) CheckQR(ctx context.Context, sessionID string) (LoginCheck, error) {
	var s LoginCheck
	err := c.doTimeout(ctx, http.MethodPost, loginCheck, map[string]any{"sessionId": sessionID}, &s, 60*time.Second)
	return s, err
}

// Accounts lists every remembered account from the sidecar.
func (c *Client) Accounts(ctx context.Context) ([]AccountView, error) {
	var out struct {
		Accounts []AccountView `json:"accounts"`
	}
	if err := c.do(ctx, http.MethodGet, accountsPath, nil, &out); err != nil {
		return nil, err
	}
	return out.Accounts, nil
}

// SelectAccount makes a remembered account current. The reference may be a
// channel identity (`appstore:<openid>`) or a bare openid; both fields are sent
// so a sidecar that predates channels still understands the openid.
func (c *Client) SelectAccount(ctx context.Context, ref string) error {
	ref = strings.TrimSpace(ref)
	body := map[string]any{"identity": ref, "openid": ref}
	return c.do(ctx, http.MethodPost, selectPath, body, nil)
}

// DeleteAccount removes one remembered account by reference (identity or openid).
func (c *Client) DeleteAccount(ctx context.Context, ref string) error {
	ref = strings.TrimSpace(ref)
	return c.do(ctx, http.MethodDelete, "/api/ilink/account/"+url.PathEscape(ref), nil, nil)
}

// Download exports a mini program's packages from the remote service.
func (c *Client) Download(ctx context.Context, o DownloadOptions) (DownloadResult, error) {
	var d DownloadResult
	if o.AppID == "" && o.Username == "" {
		return d, errors.New("appid 或 username 必填")
	}
	if o.Out == "" {
		return d, errors.New("导出目录不能为空")
	}
	if o.Concurrency < 1 || o.Concurrency > 10 {
		o.Concurrency = 3
	}
	// The sidecar's HTTP call is synchronously blocking; use a generous timeout.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	// NOTE: must use doTimeout (client-level), not just ctx — the default
	// 15s http.Client.Timeout fires first and surfaces as "awaiting headers".
	err := c.doTimeout(ctx, http.MethodPost, downloadPath, o, &d, 10*time.Minute)
	return d, err
}

// Progress is a structured snapshot parsed from the sidecar's SSE event stream.
// Done/Total refer to the real package (or reconstruction) counters published
// by wxapkg-dump; Module is the item currently being processed.
type Progress struct {
	Done    int    `json:"done"`
	Total   int    `json:"total"`
	Module  string `json:"module"`
	Message string `json:"message"`
	Stage   string `json:"stage"` // download | reconstruct | done | other
}

// SubscribeEvents connects to the sidecar's SSE event stream and calls onEvent
// for every line until ctx is cancelled. The stream is lossy by design; a slow
// consumer never blocks the server. It is intended to run in its own goroutine.
func (c *Client) SubscribeEvents(ctx context.Context, onEvent func(Progress)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.opts.BaseURL+"/api/events", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	if c.opts.AdminKey != "" {
		req.Header.Set("x-admin-key", c.opts.AdminKey)
	}
	// SSE is long-lived: do not reuse the 15s client timeout.
	cli := &http.Client{}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("events 端点 HTTP %d", resp.StatusCode)
	}
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 16<<10), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		var ev struct {
			Level   string `json:"level"`
			Message string `json:"message"`
		}
		if json.Unmarshal([]byte(payload), &ev) != nil {
			continue
		}
		p := parseProgress(ev.Message)
		p.Message = ev.Message
		onEvent(p)
	}
	return scanner.Err()
}

// parseProgress turns human-readable sidecar events into counters. Known forms:
//
//	"downloading package 2/5: /app.wxapkg"   -> download 2/5
//	"reconstructing 3/12: pages/index.js"    -> reconstruct 3/12
//	"downloaded 5/5 package(s)"              -> done 5/5
//	"unpack finished: 42 file(s)"            -> reconstruct (files)
func parseProgress(msg string) Progress {
	p := Progress{Stage: "other"}
	if m := reDownload.FindStringSubmatch(msg); m != nil {
		p.Stage = "download"
		p.Done, _ = strconv.Atoi(m[1])
		p.Total, _ = strconv.Atoi(m[2])
		p.Module = m[3]
	} else if m := reReconstruct.FindStringSubmatch(msg); m != nil {
		p.Stage = "reconstruct"
		p.Done, _ = strconv.Atoi(m[1])
		p.Total, _ = strconv.Atoi(m[2])
		p.Module = m[3]
	} else if m := reDownloaded.FindStringSubmatch(msg); m != nil {
		p.Stage = "done"
		p.Done, _ = strconv.Atoi(m[1])
		p.Total, _ = strconv.Atoi(m[2])
	} else if m := reUnpackFiles.FindStringSubmatch(msg); m != nil {
		p.Stage = "reconstruct"
		p.Done, _ = strconv.Atoi(m[1])
		p.Total = p.Done
	}
	return p
}

// ResolveExe returns the configured binary path (for diagnostics).
func (c *Client) ResolveExe() string { return c.opts.ExePath }
func (c *Client) BaseURL() string    { return c.opts.BaseURL }
func (c *Client) Workspace() string  { return c.opts.Workspace }

// Ensure the import of filepath is used on all platforms for path hygiene.
var _ = filepath.Clean
