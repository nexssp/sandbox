package nexssflow

import (
	"context"
	"time"

	"github.com/nexssp/kernel/action"
	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/sandbox"
)

type workspaceCreateRequest struct {
	Scope   string `json:"scope" validate:"required"`
	GroupID string `json:"group_id,omitempty"`
}

type workspaceResolveRequest struct {
	WorkspaceID string `json:"workspace_id" validate:"required"`
	Scope       string `json:"scope,omitempty"`
	GroupID     string `json:"group_id,omitempty"`
}

type workspaceResolveResponse struct {
	Handle string `json:"handle" validate:"required"`
	Status string `json:"status" validate:"required"`
}

type workspaceCreateResponse struct {
	Handle string `json:"handle" validate:"required"`
	Scope  string `json:"scope" validate:"required"`
	Status string `json:"status" validate:"required"`
	Fence  uint64 `json:"fence"`
}

type workspaceClaimRequest struct {
	Handle string `json:"handle" validate:"required"`
}

type workspaceClaimResponse struct {
	Handle string `json:"handle" validate:"required"`
	Fence  uint64 `json:"fence" validate:"required"`
}

type workspaceWriteRequest struct {
	Handle  string `json:"handle" validate:"required"`
	Fence   uint64 `json:"fence" validate:"required"`
	Path    string `json:"path" validate:"required"`
	Content string `json:"content,omitempty"`
}

type workspaceWriteResponse struct {
	Handle  string `json:"handle" validate:"required"`
	Fence   uint64 `json:"fence" validate:"required"`
	Path    string `json:"path" validate:"required"`
	Written bool   `json:"written"`
}

type workspaceReadRequest struct {
	Handle string `json:"handle" validate:"required"`
	Fence  uint64 `json:"fence" validate:"required"`
	Path   string `json:"path" validate:"required"`
}

type workspaceReadResponse struct {
	Handle  string `json:"handle" validate:"required"`
	Fence   uint64 `json:"fence" validate:"required"`
	Path    string `json:"path" validate:"required"`
	Content string `json:"content"`
}

type workspaceRunRequest struct {
	Handle         string   `json:"handle" validate:"required"`
	Fence          uint64   `json:"fence" validate:"required"`
	Command        string   `json:"command" validate:"required"`
	Args           []string `json:"args,omitempty"`
	Env            []string `json:"env,omitempty"`
	Stdin          string   `json:"stdin,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
}

type workspaceRunResponse struct {
	Handle       string                    `json:"handle" validate:"required"`
	Fence        uint64                    `json:"fence" validate:"required"`
	ExitCode     int                       `json:"exit_code"`
	Stdout       string                    `json:"stdout"`
	Stderr       string                    `json:"stderr"`
	Duration     string                    `json:"duration"`
	Truncated    bool                      `json:"truncated"`
	Passed       bool                      `json:"passed"`
	CgroupLimits sandbox.CgroupLimitStatus `json:"cgroup_limits"`
}

type workspaceFinishRequest struct {
	Handle  string `json:"handle" validate:"required"`
	Fence   uint64 `json:"fence" validate:"required"`
	Outcome string `json:"outcome" validate:"required"`
}

type workspaceFinishResponse struct {
	Handle string `json:"handle" validate:"required"`
	Fence  uint64 `json:"fence" validate:"required"`
	Status string `json:"status" validate:"required"`
}

type workspaceCleanupRequest struct {
	Handle string `json:"handle" validate:"required"`
	Fence  uint64 `json:"fence" validate:"required"`
}

type workspaceCleanupResponse struct {
	Handle string `json:"handle" validate:"required"`
	Fence  uint64 `json:"fence" validate:"required"`
	Status string `json:"status" validate:"required"`
}

type workspaceRecoverRequest struct{}

type workspaceRecoverResponse struct {
	Quarantined int `json:"quarantined"`
	Cleaned     int `json:"cleaned"`
	Busy        int `json:"busy"`
}

func buildRunWorkspaceActions(manager *sandbox.RunWorkspaceManager, initErr error, profile sandbox.Profile) []action.AnyAction {
	if manager == nil && initErr == nil {
		initErr = xerr.Unavailable("sandbox.workspace: manager is unavailable")
	}
	if initErr != nil {
		return unavailableWorkspaceActions(initErr)
	}

	actions := buildWorkspaceIdentityActions(manager)
	actions = append(actions, buildWorkspaceFileActions(manager, profile)...)
	actions = append(actions, buildWorkspaceExecutionActions(manager, profile)...)
	actions = append(actions, buildWorkspaceCleanupActions(manager)...)
	return actions
}

func buildWorkspaceIdentityActions(manager *sandbox.RunWorkspaceManager) []action.AnyAction {
	resolve := action.New("sandbox.workspace.resolve", func(ctx context.Context, req workspaceResolveRequest) (workspaceResolveResponse, error) {
		if req.WorkspaceID == "" {
			return workspaceResolveResponse{}, xerr.BadRequest("sandbox.workspace.resolve: workspace_id is required")
		}
		info, err := manager.Resolve(ctx, req.WorkspaceID, sandbox.RunWorkspaceCreateRequest{Scope: req.Scope, GroupID: req.GroupID})
		if err != nil {
			return workspaceResolveResponse{}, err
		}
		return workspaceResolveResponse{Handle: info.Handle, Status: info.Status}, nil
	}).Description("Resolve or create the persistent workspace selected by a trusted workspace_id").Tag("sandbox", "workspace").Build()

	create := action.New("sandbox.workspace.create", func(ctx context.Context, req workspaceCreateRequest) (workspaceCreateResponse, error) {
		info, err := manager.Create(ctx, sandbox.RunWorkspaceCreateRequest{Scope: req.Scope, GroupID: req.GroupID})
		if err != nil {
			return workspaceCreateResponse{}, err
		}
		return workspaceCreateResponse{Handle: info.Handle, Scope: info.Scope, Status: info.Status, Fence: info.Fence}, nil
	}).Description("Create a persistent workspace handle bound to trusted Kernel identity and scope").Tag("sandbox", "workspace").Build()

	claim := action.New("sandbox.workspace.claim", func(ctx context.Context, req workspaceClaimRequest) (workspaceClaimResponse, error) {
		if req.Handle == "" {
			return workspaceClaimResponse{}, xerr.BadRequest("sandbox.workspace.claim: handle is required")
		}
		fence, err := manager.Claim(ctx, req.Handle)
		if err != nil {
			return workspaceClaimResponse{}, err
		}
		return workspaceClaimResponse{Handle: req.Handle, Fence: fence}, nil
	}).Description("Claim a workspace and receive its monotonic fencing token").Tag("sandbox", "workspace").Build()

	return []action.AnyAction{resolve, create, claim}
}

func buildWorkspaceFileActions(manager *sandbox.RunWorkspaceManager, profile sandbox.Profile) []action.AnyAction {
	write := action.New("sandbox.workspace.write", func(ctx context.Context, req workspaceWriteRequest) (workspaceWriteResponse, error) {
		if req.Handle == "" || req.Path == "" {
			return workspaceWriteResponse{}, xerr.BadRequest("sandbox.workspace.write: handle and path are required")
		}
		if err := manager.WriteFile(ctx, req.Handle, req.Fence, profile, req.Path, []byte(req.Content)); err != nil {
			return workspaceWriteResponse{}, err
		}
		return workspaceWriteResponse{Handle: req.Handle, Fence: req.Fence, Path: req.Path, Written: true}, nil
	}).Description("Write a bounded file confined to a claimed workspace").Tag("sandbox", "workspace").Build()

	read := action.New("sandbox.workspace.read", func(ctx context.Context, req workspaceReadRequest) (workspaceReadResponse, error) {
		if req.Handle == "" || req.Path == "" {
			return workspaceReadResponse{}, xerr.BadRequest("sandbox.workspace.read: handle and path are required")
		}
		content, err := manager.ReadFile(ctx, req.Handle, req.Fence, profile, req.Path)
		if err != nil {
			return workspaceReadResponse{}, err
		}
		return workspaceReadResponse{Handle: req.Handle, Fence: req.Fence, Path: req.Path, Content: string(content)}, nil
	}).Description("Read a confined file from a claimed workspace").Tag("sandbox", "workspace").Build()

	return []action.AnyAction{write, read}
}

func buildWorkspaceExecutionActions(manager *sandbox.RunWorkspaceManager, profile sandbox.Profile) []action.AnyAction {
	run := action.New("sandbox.workspace.run", func(ctx context.Context, req workspaceRunRequest) (workspaceRunResponse, error) {
		if req.Handle == "" || req.Command == "" {
			return workspaceRunResponse{}, xerr.BadRequest("sandbox.workspace.run: handle and command are required")
		}
		runCtx, cancel := workspaceRunContext(ctx, profile, req.TimeoutSeconds)
		defer cancel()
		result, err := manager.Run(runCtx, req.Handle, req.Fence, profile, sandbox.Command{
			Argv:  append([]string{req.Command}, req.Args...),
			Env:   req.Env,
			Stdin: []byte(req.Stdin),
		})
		if err != nil {
			return workspaceRunResponse{}, err
		}
		return workspaceRunResponse{
			Handle: req.Handle, Fence: req.Fence,
			ExitCode: result.ExitCode, Stdout: result.Stdout, Stderr: result.Stderr,
			Duration: result.Duration.String(), Truncated: result.Truncated,
			Passed: result.ExitCode == 0, CgroupLimits: result.CgroupLimits,
		}, nil
	}).Description("Run an allowlisted command in a claimed persistent workspace").Tag("sandbox", "workspace").Build()

	finish := action.New("sandbox.workspace.finish", func(ctx context.Context, req workspaceFinishRequest) (workspaceFinishResponse, error) {
		if req.Handle == "" {
			return workspaceFinishResponse{}, xerr.BadRequest("sandbox.workspace.finish: handle is required")
		}
		if err := manager.Finish(ctx, req.Handle, req.Fence, req.Outcome); err != nil {
			return workspaceFinishResponse{}, err
		}
		return workspaceFinishResponse{Handle: req.Handle, Fence: req.Fence, Status: req.Outcome}, nil
	}).Description("Record a known run outcome and release its claim").Tag("sandbox", "workspace").Build()

	return []action.AnyAction{run, finish}
}

func buildWorkspaceCleanupActions(manager *sandbox.RunWorkspaceManager) []action.AnyAction {
	cleanup := action.New("sandbox.workspace.cleanup", func(ctx context.Context, req workspaceCleanupRequest) (workspaceCleanupResponse, error) {
		if req.Handle == "" {
			return workspaceCleanupResponse{}, xerr.BadRequest("sandbox.workspace.cleanup: handle is required")
		}
		if err := manager.Cleanup(ctx, req.Handle, req.Fence); err != nil {
			return workspaceCleanupResponse{}, err
		}
		return workspaceCleanupResponse{Handle: req.Handle, Fence: req.Fence, Status: "cleaned"}, nil
	}).Description("Idempotently remove an idle, known workspace session").Tag("sandbox", "workspace").Build()

	recoverAction := action.New("sandbox.workspace.recover", func(ctx context.Context, _ workspaceRecoverRequest) (workspaceRecoverResponse, error) {
		result, err := manager.Recover(ctx)
		if err != nil {
			return workspaceRecoverResponse{}, err
		}
		return workspaceRecoverResponse{Quarantined: result.Quarantined, Cleaned: result.Cleaned, Busy: result.Busy}, nil
	}).Description("Quarantine interrupted runs and retry only previously authorized cleanup").Tag("sandbox", "workspace").Build()

	return []action.AnyAction{cleanup, recoverAction}
}

func unavailableWorkspaceActions(initErr error) []action.AnyAction {
	unavailable := func(_ context.Context, _ any) (any, error) { return nil, initErr }
	return []action.AnyAction{
		unavailableWorkspaceAction[workspaceResolveRequest, workspaceResolveResponse]("sandbox.workspace.resolve", unavailable),
		unavailableWorkspaceAction[workspaceCreateRequest, workspaceCreateResponse]("sandbox.workspace.create", unavailable),
		unavailableWorkspaceAction[workspaceClaimRequest, workspaceClaimResponse]("sandbox.workspace.claim", unavailable),
		unavailableWorkspaceAction[workspaceWriteRequest, workspaceWriteResponse]("sandbox.workspace.write", unavailable),
		unavailableWorkspaceAction[workspaceReadRequest, workspaceReadResponse]("sandbox.workspace.read", unavailable),
		unavailableWorkspaceAction[workspaceRunRequest, workspaceRunResponse]("sandbox.workspace.run", unavailable),
		unavailableWorkspaceAction[workspaceFinishRequest, workspaceFinishResponse]("sandbox.workspace.finish", unavailable),
		unavailableWorkspaceAction[workspaceCleanupRequest, workspaceCleanupResponse]("sandbox.workspace.cleanup", unavailable),
		unavailableWorkspaceAction[workspaceRecoverRequest, workspaceRecoverResponse]("sandbox.workspace.recover", unavailable),
	}
}

func unavailableWorkspaceAction[Req, Res any](name string, unavailable func(context.Context, any) (any, error)) action.AnyAction {
	return action.New(name, func(ctx context.Context, req Req) (Res, error) {
		var response Res
		_, err := unavailable(ctx, req)
		return response, err
	}).Description("Run-scoped Sandbox workspace lifecycle").Tag("sandbox", "workspace").Build()
}

func workspaceRunContext(ctx context.Context, profile sandbox.Profile, timeoutSeconds int) (context.Context, context.CancelFunc) {
	timeout := profile.MaxWallTime
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	if timeoutSeconds > 0 && int64(timeoutSeconds) < int64(timeout/time.Second) {
		timeout = time.Duration(timeoutSeconds) * time.Second
	}
	return context.WithTimeout(ctx, timeout)
}
