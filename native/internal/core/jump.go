package core

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var wxAppIDPattern = regexp.MustCompile(`^wx[0-9a-f]{16}$`)

type jumpArgs struct {
	TargetAppID string
	TimeoutMS   int
	SessionID   string
}

func validateJumpArgs(args map[string]any) (jumpArgs, error) {
	out := jumpArgs{}
	out.TargetAppID, _ = args["target_appid"].(string)
	if !wxAppIDPattern.MatchString(out.TargetAppID) {
		return out, errors.New("target_appid must match wx + 16 lowercase hex characters")
	}
	if raw, ok := args["session_id"]; ok && raw != nil {
		sid, ok := raw.(string)
		if !ok {
			return out, errors.New("session_id must be a string")
		}
		sid = strings.TrimSpace(sid)
		if sid != "" && !validSessionID(sid) {
			return out, errors.New("session_id 无效")
		}
		out.SessionID = sid
	}
	out.TimeoutMS = 20000
	if raw, ok := args["timeout_ms"]; ok {
		switch v := raw.(type) {
		case float64:
			out.TimeoutMS = int(v)
		case int:
			out.TimeoutMS = v
		case int64:
			out.TimeoutMS = int(v)
		default:
			return out, errors.New("timeout_ms must be an integer")
		}
	}
	if out.TimeoutMS < 1000 || out.TimeoutMS > 120000 {
		return out, errors.New("timeout_ms must be between 1000 and 120000")
	}
	return out, nil
}

func jsString(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}

func buildJumpTriggerScript(target string) string {
	return strings.ReplaceAll(twoHopTriggerExpr, "__WMPF_TARGET__", jsString(target))
}

func nativeJumpFlagPaths() (targetFlag, armFlag string) {
	dir := os.TempDir()
	return filepath.Join(dir, "wmpf-jump-target-appid.txt"),
		filepath.Join(dir, "wmpf-jump-hook-arm.flag")
}

func armNativeJumpHook(target string) error {
	targetFlag, armFlag := nativeJumpFlagPaths()
	if err := os.WriteFile(targetFlag, []byte(target), 0600); err != nil {
		return err
	}
	return os.WriteFile(armFlag, []byte("1"), 0600)
}

func armNativeJumpHookForSession(sid, target string) error {
	if err := armNativeJumpHook(target); err != nil {
		return err
	}
	if validSessionID(sid) {
		dir := os.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "wmpf-jump-target-"+sid+".txt"), []byte(target), 0600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "wmpf-jump-hook-arm-"+sid+".flag"), []byte("1"), 0600); err != nil {
			return err
		}
	}
	return nil
}

func clearNativeJumpHookForSession(sid string) {
	if !validSessionID(sid) {
		return
	}
	dir := os.TempDir()
	_ = os.Remove(filepath.Join(dir, "wmpf-jump-target-"+sid+".txt"))
	_ = os.Remove(filepath.Join(dir, "wmpf-jump-hook-arm-"+sid+".flag"))
}

// clearNativeJumpHook disarms the process-wide AppID rewrite. It must run as
// soon as a two-hop launch or jump is finished: the hook rewrites EVERY
// navigateToMiniProgram in the browser process to the armed target, so keeping
// it armed turns any later in-app jump into a self-jump.
func clearNativeJumpHook() {
	targetFlag, armFlag := nativeJumpFlagPaths()
	_ = os.Remove(targetFlag)
	_ = os.Remove(armFlag)
}

func jumpTimeout(args jumpArgs) time.Duration {
	return time.Duration(args.TimeoutMS) * time.Millisecond
}
