package core

import (
	"context"
)

// jumpMiniProgram jumps from the current mini program to target_appid with the
// same mechanism as the two-hop launch path: arm the native AppID hook, call
// WeixinJSBridge.invoke('navigateToMiniProgram') through directJumpOnDiag, then
// wait for the target appid to become active. No tap gesture or dialog
// interaction is involved.
func (s *Service) jumpMiniProgram(ctx context.Context, args jumpArgs) (any, error) {
	conn, ws := s.connAndWSForArgs(ctx, map[string]any{"session_id": args.SessionID})
	if conn == nil {
		if args.SessionID != "" {
			return map[string]any{"ok": false, "stage": "connect", "session_id": args.SessionID, "error": "会话未就绪或不存在"}, nil
		}
		return notConnected(), nil
	}
	sid := args.SessionID
	if sid == "" && ws != "" {
		if resolved, _ := s.launchForWS(ws); validSessionID(resolved) {
			sid = resolved
		}
	}
	sourceHidden := false
	sourceAppID := ""
	for _, row := range s.Sessions() {
		if sid != "" && str(row, "session_id") != sid {
			continue
		}
		if active := str(row, "active_appid"); active != "" {
			sourceAppID = active
		} else {
			sourceAppID = str(row, "appid")
		}
		if hidden, ok := row["hide_window"].(bool); ok {
			sourceHidden = hidden
		} else if hidden, ok := row["window_hidden"].(bool); ok {
			sourceHidden = hidden
		}
		break
	}
	controlID := s.hostControlID(sid)
	if sh := s.sharedHost(); sh != nil && sid != "" && sh.IsSharedHostSession(sid) {
		releaseJump, err := sh.AcquireBridgeJump(ctx, "")
		if err != nil {
			return map[string]any{"ok": false, "stage": "lock", "session_id": sid, "error": err.Error()}, nil
		}
		defer releaseJump()
		if err := sh.SetRoutePort(sid, args.TargetAppID, 0); err != nil {
			return map[string]any{"ok": false, "stage": "route_port", "session_id": sid, "error": err.Error()}, nil
		}
		if _, err := sh.SetAppWindowHidden(sid, args.TargetAppID, sourceHidden); err != nil {
			return map[string]any{"ok": false, "stage": "window_policy", "session_id": sid, "error": err.Error()}, nil
		}
	}
	var armErr error
	if sid != "" {
		armErr = armNativeJumpHookForSession(sid, args.TargetAppID)
		if armErr == nil && controlID != "" && controlID != sid {
			armErr = armNativeJumpHookForSession(controlID, args.TargetAppID)
		}
	} else {
		armErr = armNativeJumpHook(args.TargetAppID)
	}
	if armErr != nil {
		return map[string]any{"ok": false, "stage": "arm_native_hook", "session_id": sid, "error": armErr.Error()}, nil
	}
	defer func() {
		clearNativeJumpHook()
		if sid != "" {
			clearNativeJumpHookForSession(sid)
		}
		if controlID != "" && controlID != sid {
			clearNativeJumpHookForSession(controlID)
		}
	}()

	jumpCtx, cancel := context.WithTimeout(ctx, jumpTimeout(args))
	defer cancel()
	diag := newTwoHopDiag(sid, controlID, args.TargetAppID, sourceAppID)
	if err := s.directJumpOnDiag(jumpCtx, conn, args.TargetAppID, diag); err != nil {
		return map[string]any{
			"ok": false, "stage": "jump_api", "session_id": sid,
			"target": args.TargetAppID, "native_hook": true,
			"error": err.Error(), "evidence": diag.payload(),
		}, nil
	}
	if sid != "" {
		if err := s.waitTargetActiveDiag(jumpCtx, sid, args.TargetAppID, diag); err != nil {
			return map[string]any{
				"ok": false, "stage": "wait_target", "session_id": sid,
				"target": args.TargetAppID, "native_hook": true,
				"error": err.Error(), "evidence": diag.payload(),
			}, nil
		}
		if err := s.SetSessionWindowHidden(sid, sourceHidden); err != nil {
			return map[string]any{
				"ok": false, "stage": "window_policy", "session_id": sid,
				"target": args.TargetAppID, "native_hook": true,
				"error": err.Error(), "evidence": diag.payload(),
			}, nil
		}
	}
	return map[string]any{
		"ok": true, "stage": "done", "session_id": sid,
		"target":       args.TargetAppID,
		"active_appid": args.TargetAppID, "jumped": true,
		"native_hook": true, "window_hidden": sourceHidden,
		"evidence": diag.payload(),
	}, nil
}
