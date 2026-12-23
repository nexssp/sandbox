package nexssflow

import (
	"context"
	"fmt"

	"github.com/nexssp/kernel/action"
	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/sandbox"
)

func buildSessionActions(engine sandbox.Engine) []action.AnyAction {
	list := action.New("sandbox.sessions.list", func(_ context.Context, _ map[string]any) (map[string]any, error) {
		sessions := []sandbox.SessionInfo{}
		if lister, ok := engine.(sandbox.SessionLister); ok {
			sessions = lister.ListSessions()
		}
		return map[string]any{"sessions": sessions, "count": len(sessions)}, nil
	}).
		Description("List engine-owned sandbox sessions, images and active state").
		Tag("sandbox", "sessions", "lifecycle").
		Build()

	stop := action.New("sandbox.sessions.stop", func(ctx context.Context, req map[string]any) (map[string]any, error) {
		sessionID, _ := req["session_id"].(string)
		if err := engine.Reset(ctx, sessionID); err != nil {
			return nil, xerr.BadRequest(fmt.Sprintf("sandbox.sessions.stop: %v", err))
		}
		return map[string]any{"ok": true, "session_id": sessionID}, nil
	}).
		Description("Stop and remove one sandbox session container and its workspace").
		Tag("sandbox", "sessions", "lifecycle").
		Build()

	recovered := action.New("sandbox.sessions.recover", func(_ context.Context, _ map[string]any) (map[string]any, error) {
		// Engines prune stale owned containers at startup. This action reports
		// the current recovered session inventory without mutating workspaces.
		sessions := []sandbox.SessionInfo{}
		if lister, ok := engine.(sandbox.SessionLister); ok {
			sessions = lister.ListSessions()
		}
		return map[string]any{"sessions": sessions, "count": len(sessions)}, nil
	}).
		Description("Report sandbox sessions after startup recovery and stale-container pruning").
		Tag("sandbox", "sessions", "lifecycle").
		Build()

	return []action.AnyAction{list, stop, recovered}
}
