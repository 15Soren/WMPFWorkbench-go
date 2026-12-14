package core

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// twoHopDiag records every observable step of a two-hop launch. A failed jump
// used to leave only a one-line error plus the bridge's own CDP log, which made
// post-mortem analysis guesswork: the JSAPI callback outcome, the CDP channel
// state and the host-side evidence were all discarded. Every step is now kept
// in memory, returned in the tool response and written next to the session's
// other observation files.
type twoHopDiag struct {
	mu        sync.Mutex
	started   time.Time
	SessionID string
	HostID    string
	Target    string
	Launcher  string
	steps     []map[string]any
}

func newTwoHopDiag(sid, hostID, target, launcher string) *twoHopDiag {
	return &twoHopDiag{started: time.Now(), SessionID: sid, HostID: hostID, Target: target, Launcher: launcher}
}

// note appends one step. Keys are copied verbatim so callers can pass the
// decoded CDP payload without reshaping it.
func (d *twoHopDiag) note(stage string, kv map[string]any) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	step := map[string]any{"stage": stage, "t_ms": time.Since(d.started).Milliseconds()}
	for k, v := range kv {
		step[k] = v
	}
	d.steps = append(d.steps, step)
}

func (d *twoHopDiag) payload() map[string]any {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	steps := make([]map[string]any, len(d.steps))
	copy(steps, d.steps)
	return map[string]any{
		"session_id": d.SessionID,
		"host_id":    d.HostID,
		"target":     d.Target,
		"launcher":   d.Launcher,
		"elapsed_ms": time.Since(d.started).Milliseconds(),
		"steps":      steps,
	}
}

// write persists the collected steps as observation/twohop_failure.json inside
// the session directory and returns the written path ("" when it could not be
// written; diagnostics must never break the launch path).
func (d *twoHopDiag) write(sessionDir string) string {
	if d == nil || sessionDir == "" {
		return ""
	}
	dir := filepath.Join(sessionDir, "observation")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return ""
	}
	raw, err := json.MarshalIndent(d.payload(), "", "  ")
	if err != nil {
		return ""
	}
	final := filepath.Join(dir, "twohop_failure.json")
	tmp := final + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0600); err != nil {
		return ""
	}
	if err := os.Rename(tmp, final); err != nil {
		os.Remove(tmp)
		return ""
	}
	return final
}

func twoHopTruncate(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max] + "…(truncated)"
}

func twoHopErrText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// hostJumpEvidence keeps the host observation lines that explain a jump: the
// native JSAPI call and its return value, the appid hook, config parsing,
// window binding and applet close commands. Lines mentioning the target appid
// are always kept, so an unexpected new event is still captured.
func hostJumpEvidence(path, target string, limit int) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	keys := []string{
		"nav.", "native_hook.", "window.bind", "window.restored", "window.cloaked",
		"config.Parse", "runtime.Construct", "devtools.Start", "host.applet_event",
		"applet_cmd", "api.TerminateProcess", "cleanup.",
	}
	out := []string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		hit := target != "" && strings.Contains(line, target)
		if !hit {
			for _, k := range keys {
				if strings.Contains(line, k) {
					hit = true
					break
				}
			}
		}
		if !hit {
			continue
		}
		out = append(out, twoHopTruncate(line, 600))
		if limit > 0 && len(out) > limit {
			out = out[len(out)-limit:]
		}
	}
	return out
}

func hostEventsPath(dataRoot, hostID string) string {
	if dataRoot == "" || hostID == "" {
		return ""
	}
	return filepath.Join(dataRoot, "desktop", "hosts", hostID, "observation", "events.jsonl")
}

// appletCacheState reports whether the runtime profile already holds the
// target's code package, local directory and icon. A jump that resolves the
// appid (icon fetched) but never builds a runtime leaves the package and local
// directories missing, which is exactly the difference between a working and a
// silently failing hop.
func appletCacheState(dataRoot, target string) map[string]any {
	out := map[string]any{}
	if dataRoot == "" || !wxAppIDPattern.MatchString(target) {
		return out
	}
	base := filepath.Join(dataRoot, "runtime-profile", "users", "*", "applet")
	pkgs, _ := filepath.Glob(filepath.Join(base, "packages", target, "*"))
	locals, _ := filepath.Glob(filepath.Join(base, "local", target))
	icons, _ := filepath.Glob(filepath.Join(base, "icon", target+"_*"))
	out["package_versions"] = len(pkgs)
	out["local_dir"] = len(locals) > 0
	out["icon_cached"] = len(icons) > 0
	return out
}

// twoHopTriggerExpr fires navigateToMiniProgram once and records the outcome on
// the frame that owns the bridge. It deliberately does NOT await a promise: an
// applet that goes to background right after the JSAPI call can stop firing
// in-page timers, so a promise-based trigger with a setTimeout fallback could
// hang until the devtools channel died. The Go side polls the recorded state
// with its own deadline instead.
const twoHopTriggerExpr = `(() => {
  const target = __WMPF_TARGET__;
  const frames = [window, ...Array.from(document.querySelectorAll('iframe')).map(f => f.contentWindow).filter(Boolean)];
  for (let i = 0; i < frames.length; i++) {
    const w = frames[i];
    let b = null, api = '';
    try {
      if (w.WeixinJSBridge && typeof w.WeixinJSBridge.invoke === 'function') { b = w.WeixinJSBridge; api = 'WeixinJSBridge.invoke'; }
      else if (w.wx && typeof w.wx.invoke === 'function') { b = w.wx; api = 'wx.invoke'; }
    } catch (e) {}
    if (!b) continue;
    const st = { target: target, api: api, frame: i, state: 'invoked', callback: false, ok: false,
      errMsg: '', exception: '', timerFired: false, hasWxNavigate: false, t0: Date.now(), tCallback: 0 };
    try { st.hasWxNavigate = !!(w.wx && typeof w.wx.navigateToMiniProgram === 'function'); } catch (e) {}
    try { w.__wmpfTwoHop = st; } catch (e) {}
    const done = (ok, msg) => {
      if (st.callback) return;
      st.callback = true; st.ok = !!ok; st.state = ok ? 'success' : 'fail';
      st.errMsg = msg || ''; st.tCallback = Date.now();
    };
    try {
      b.invoke('navigateToMiniProgram', { appId: target, envVersion: 'release' },
        res => done(!res || !res.errMsg || res.errMsg.indexOf(':ok') !== -1, (res && res.errMsg) || ''),
        () => done(false, 'invoke_error_callback'));
      try {
        setTimeout(() => {
          st.timerFired = true;
          if (!st.callback) { st.state = 'no_callback'; st.tCallback = Date.now(); }
        }, 8000);
      } catch (e) {}
    } catch (e) {
      st.exception = String(e); st.callback = true; st.state = 'exception'; st.tCallback = Date.now();
    }
    return { ok: true, target: target, api: api, frame: i, hasWxNavigate: st.hasWxNavigate };
  }
  return { ok: false, target: target, error: 'no_frame_with_bridge', frames: frames.length };
})()`

// twoHopPollExpr reads back the state recorded by twoHopTriggerExpr. It never
// throws and returns null when the state is gone (for example after the applet
// was replaced by the jump target).
const twoHopPollExpr = `(() => {
  const frames = [window, ...Array.from(document.querySelectorAll('iframe')).map(f => f.contentWindow).filter(Boolean)];
  for (const w of frames) {
    try { if (w.__wmpfTwoHop) return w.__wmpfTwoHop; } catch (e) {}
  }
  return null;
})()`
