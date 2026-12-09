package docker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/sandbox"
	"github.com/nexssp/sandbox/internal/gocache"
	"github.com/nexssp/sandbox/internal/gopolicy"
	"github.com/nexssp/sandbox/internal/runtimecleanup"
)

const (
	serviceStopTimeout = 10 * time.Second
	serviceOutputLimit = 1024
)

const (
	serviceOwnerLabel     = "io.nexss.sandbox.service.owner"
	serviceIDLabel        = "io.nexss.sandbox.service.id"
	serviceWorkspaceLabel = "io.nexss.sandbox.service.workspace"
)

type managedService struct {
	id               string
	containerName    string
	networkName      string
	sessionID        string
	containerPort    int
	hostPort         int
	proxy            *serviceProxy
	containerRemoved bool
	networkRemoved   bool
	lease            *runtimecleanup.Lease
}

// StartService starts a profile-bounded service in a dedicated internal
// network. Services require a local, rootful Linux Docker daemon with host-
// routable bridge networking; only an ephemeral loopback port is exposed.
// Socket-forwarded remote daemons and custom firewall/routing setups are not
// supported.
// The service process may not have bound its port when this method returns, so
// callers should retry connections until it is ready. Callers enforce any
// service-count policy specific to their application.
func (d *SandboxEngine) StartService(ctx context.Context, request sandbox.ServiceStartRequest) (sandbox.ServiceInfo, error) {
	release, beginErr := d.beginOperation()
	if beginErr != nil {
		return sandbox.ServiceInfo{}, beginErr
	}
	defer release()
	if err := gocache.RejectOverride(request.Command.Env); err != nil {
		return sandbox.ServiceInfo{}, xerr.Forbidden("docker service: " + err.Error())
	}
	if err := gopolicy.RejectOverride(request.Command.Env); err != nil {
		return sandbox.ServiceInfo{}, xerr.Forbidden("docker service: " + err.Error())
	}

	profile, validationErr := prepareServiceProfile(d.defaultImage, request)
	if validationErr != nil {
		return sandbox.ServiceInfo{}, validationErr
	}
	hostOS := d.serviceHostOS
	if hostOS == "" {
		hostOS = runtime.GOOS
	}
	if err := validateServiceProxyRuntime(ctx, hostOS); err != nil {
		return sandbox.ServiceInfo{}, err
	}

	d.serviceMu.Lock()
	defer d.serviceMu.Unlock()

	session := d.getSession(request.SessionID)
	session.mu.Lock()
	defer session.mu.Unlock()
	if mkdirErr := os.MkdirAll(session.workspaceDir, 0o755); mkdirErr != nil {
		return sandbox.ServiceInfo{}, fmt.Errorf("create service workspace: %w", mkdirErr)
	}
	if strings.Contains(session.workspaceDir, ",") {
		return sandbox.ServiceInfo{}, errors.New("service workspace path cannot contain commas")
	}
	relativeExecutable, workspaceExecutable, validationErr := sandbox.ValidateWorkspaceExecutable(session.workspaceDir, request.Command.Argv[0])
	if validationErr != nil {
		return sandbox.ServiceInfo{}, validationErr
	}
	command := request.Command
	if workspaceExecutable {
		command.Argv = append([]string(nil), request.Command.Argv...)
		command.Argv[0] = path.Join(profile.Workspace, relativeExecutable)
	}

	id := request.ServiceID
	if id == "" {
		var idErr error
		id, idErr = serviceID()
		if idErr != nil {
			return sandbox.ServiceInfo{}, fmt.Errorf("create service ID: %w", idErr)
		}
	} else if !validServiceID(id) {
		return sandbox.ServiceInfo{}, errors.New("service ID must be 32 lowercase hexadecimal characters")
	}
	containerName := "nexss-sandbox-service-" + id
	networkName := "nexss-sandbox-internal-" + id
	lease, leaseErr := runtimecleanup.Acquire(containerName)
	if leaseErr != nil {
		return sandbox.ServiceInfo{}, fmt.Errorf("acquire service container lease: %w", leaseErr)
	}
	service := &managedService{
		id: id, containerName: containerName, networkName: networkName,
		sessionID: request.SessionID, containerPort: request.Port, lease: lease,
	}

	if err := d.createServiceNetwork(ctx, service); err != nil {
		cleanupErr := d.cleanupFailedService(ctx, service)
		return sandbox.ServiceInfo{}, errors.Join(err, cleanupErr)
	}
	if err := d.createServiceContainer(ctx, service, session.workspaceDir, profile, command); err != nil {
		cleanupErr := d.cleanupFailedService(ctx, service)
		return sandbox.ServiceInfo{}, errors.Join(err, cleanupErr)
	}
	if err := d.refreshService(ctx, service); err != nil {
		cleanupErr := d.cleanupFailedService(ctx, service)
		return sandbox.ServiceInfo{}, errors.Join(err, cleanupErr)
	}

	d.services[id] = service
	return service.info(true), nil
}

func validateServiceProxyRuntime(ctx context.Context, hostOS string) error {
	if hostOS != "linux" {
		return fmt.Errorf("managed services require local, rootful Linux Docker; host OS is %q", hostOS)
	}
	local, err := runtimecleanup.IsLocalRuntime(ctx, "docker")
	if err != nil {
		return fmt.Errorf("determine Docker daemon locality for managed service proxy: %w", err)
	}
	if !local {
		return errors.New("managed services require a local Docker daemon; remote Docker endpoints cannot route container bridge IPs to this host")
	}
	output, err := runServiceDocker(ctx, "info", "--format={{.OSType}}|{{.OperatingSystem}}|{{json .SecurityOptions}}")
	if err != nil {
		return fmt.Errorf("verify Docker service-proxy compatibility: %w", err)
	}
	return validateServiceProxyDaemonInfo(hostOS, string(output))
}

func validateServiceProxyDaemonInfo(hostOS, daemonInfo string) error {
	if hostOS != "linux" {
		return fmt.Errorf("managed services require local, rootful Linux Docker; host OS is %q", hostOS)
	}
	parts := strings.SplitN(strings.TrimSpace(daemonInfo), "|", 3)
	if len(parts) != 3 {
		return errors.New("docker returned incomplete service-proxy compatibility information")
	}
	if strings.ToLower(strings.TrimSpace(parts[0])) != "linux" {
		return fmt.Errorf("managed services require a Linux Docker daemon; daemon OS type is %q", strings.TrimSpace(parts[0]))
	}
	if strings.Contains(strings.ToLower(parts[1]), "docker desktop") {
		return errors.New("managed services do not support Docker Desktop because its container bridge is not host-routable")
	}
	if strings.Contains(strings.ToLower(parts[2]), "rootless") {
		return errors.New("managed services do not support rootless Docker because its container bridge is not host-routable")
	}
	return nil
}

func prepareServiceProfile(defaultImage string, request sandbox.ServiceStartRequest) (sandbox.Profile, error) {
	profile := request.Profile
	profile.ApplyDefaults()
	if err := validateServicePort(request.Port); err != nil {
		return sandbox.Profile{}, err
	}
	if err := validateServiceCommand(profile, request.Command); err != nil {
		return sandbox.Profile{}, err
	}
	image, err := serviceImage(profile.Image, defaultImage)
	if err != nil {
		return sandbox.Profile{}, err
	}
	profile.Image = image
	if err := validateServiceLimits(profile); err != nil {
		return sandbox.Profile{}, err
	}
	if err := validateServiceWorkspace(profile.Workspace); err != nil {
		return sandbox.Profile{}, err
	}
	return profile, nil
}

func validateServicePort(port int) error {
	if port < 1024 || port > 65535 {
		return errors.New("service port must be between 1024 and 65535")
	}
	return nil
}

func validateServiceCommand(profile sandbox.Profile, command sandbox.Command) error {
	if len(command.Stdin) > 0 {
		return errors.New("service command must not include stdin")
	}
	if command.Dir != "" && filepath.Clean(command.Dir) != filepath.Clean(profile.Workspace) {
		return errors.New("service command directory must be the profile workspace")
	}
	if err := (sandbox.StaticPolicy{}).ValidateCommand(profile, command); err != nil {
		return fmt.Errorf("validate service command: %w", err)
	}
	return nil
}

func serviceImage(image, defaultImage string) (string, error) {
	if strings.TrimSpace(image) == "" {
		image = defaultImage
	}
	if strings.TrimSpace(image) == "" || strings.TrimSpace(image) != image || strings.ContainsAny(image, "\x00\r\n\t ") || strings.HasPrefix(image, "-") {
		return "", errors.New("service image must be a non-empty Docker image reference")
	}
	return image, nil
}

func validateServiceLimits(profile sandbox.Profile) error {
	if math.IsNaN(profile.CPUs) || math.IsInf(profile.CPUs, 0) || profile.CPUs <= 0 {
		return errors.New("service CPU limit must be a finite positive value")
	}
	if profile.MemoryMB <= 0 || profile.PidsLimit <= 0 {
		return errors.New("service memory and PID limits must be positive")
	}
	return nil
}

func validateServiceWorkspace(workspace string) error {
	if !filepath.IsAbs(workspace) || workspace == string(filepath.Separator) {
		return errors.New("service workspace must be an absolute non-root path")
	}
	if filepath.Clean(workspace) != workspace || strings.ContainsAny(workspace, ",\x00\r\n") {
		return errors.New("service workspace must be a clean path without mount delimiters")
	}
	return nil
}

// ServiceStatus reports the state of a service started by this engine instance.
func (d *SandboxEngine) ServiceStatus(ctx context.Context, id string) (sandbox.ServiceInfo, error) {
	release, err := d.beginOperation()
	if err != nil {
		return sandbox.ServiceInfo{}, err
	}
	defer release()

	d.serviceMu.Lock()
	defer d.serviceMu.Unlock()
	service, ok := d.services[id]
	if !ok {
		return sandbox.ServiceInfo{}, fmt.Errorf("%w: %q", sandbox.ErrUnknownService, id)
	}
	running, err := d.serviceRunning(ctx, service.containerName)
	if err != nil {
		return sandbox.ServiceInfo{}, err
	}
	return service.info(running), nil
}

// StopService removes a service container and its dedicated internal network.
func (d *SandboxEngine) StopService(ctx context.Context, id string) error {
	release, err := d.beginOperation()
	if err != nil {
		return err
	}
	defer release()

	d.serviceMu.Lock()
	defer d.serviceMu.Unlock()
	service, ok := d.services[id]
	if !ok {
		service, err = d.recoverManagedService(ctx, id)
		if err != nil {
			return err
		}
		d.services[id] = service
	}
	return d.stopServiceLocked(ctx, service)
}

// recoverManagedService reconstructs a minimal service owner after process
// restart. It verifies the resource labels before allowing removal, so an
// arbitrary ID cannot be used to delete unrelated Docker resources.
func (d *SandboxEngine) recoverManagedService(ctx context.Context, id string) (*managedService, error) {
	if !validServiceID(id) {
		return nil, fmt.Errorf("%w: %q", sandbox.ErrUnknownService, id)
	}
	containerName := "nexss-sandbox-service-" + id
	networkName := "nexss-sandbox-internal-" + id
	lease, err := runtimecleanup.Acquire(containerName)
	if err != nil {
		return nil, fmt.Errorf("acquire recovered service lease: %w", err)
	}
	service := &managedService{
		id: id, containerName: containerName, networkName: networkName,
		lease: lease,
	}
	containerLabels, containerExists, err := inspectServiceLabels(ctx, "inspect", "--format={{json .Config.Labels}}", containerName)
	if err != nil {
		_ = lease.Close()
		return nil, err
	}
	networkLabels, networkExists, err := inspectServiceLabels(ctx, "network", "inspect", "--format={{json .Labels}}", networkName)
	if err != nil {
		_ = lease.Close()
		return nil, err
	}
	if !containerExists && !networkExists {
		_ = lease.Close()
		return nil, fmt.Errorf("%w: %q", sandbox.ErrUnknownService, id)
	}
	if containerExists && !validRecoveredServiceLabels(containerLabels, serviceOwnerID(d.workspaceDir), id, serviceWorkspaceID(d.workspaceDir)) {
		_ = lease.Close()
		return nil, errors.New("refuse to remove Docker container with mismatched service ownership labels")
	}
	if networkExists && !validRecoveredServiceLabels(networkLabels, serviceOwnerID(d.workspaceDir), id, serviceWorkspaceID(d.workspaceDir)) {
		_ = lease.Close()
		return nil, errors.New("refuse to remove Docker network with mismatched service ownership labels")
	}
	service.containerRemoved = !containerExists
	service.networkRemoved = !networkExists
	return service, nil
}

func inspectServiceLabels(ctx context.Context, args ...string) (labels map[string]string, exists bool, resultErr error) {
	output, err := runServiceDocker(ctx, args...)
	if err != nil {
		if isMissingDockerResource(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	labels = make(map[string]string)
	if err := json.Unmarshal(output, &labels); err != nil {
		return nil, false, fmt.Errorf("decode Docker service ownership labels: %w", err)
	}
	return labels, true, nil
}

func validRecoveredServiceLabels(labels map[string]string, owner, id, workspace string) bool {
	return labels[serviceOwnerLabel] == owner &&
		labels[serviceIDLabel] == id &&
		labels[serviceWorkspaceLabel] == workspace
}

func validServiceID(id string) bool {
	decoded, err := hex.DecodeString(id)
	return err == nil && len(decoded) == 16 && hex.EncodeToString(decoded) == id
}

func (d *SandboxEngine) createServiceNetwork(ctx context.Context, service *managedService) error {
	args := []string{
		"network", "create", "--driver", "bridge", "--internal",
		"--label", serviceOwnerLabel + "=" + serviceOwnerID(d.workspaceDir),
		"--label", serviceIDLabel + "=" + service.id,
		"--label", serviceWorkspaceLabel + "=" + serviceWorkspaceID(d.workspaceDir),
		service.networkName,
	}
	if _, err := runServiceDocker(ctx, args...); err != nil {
		return fmt.Errorf("create internal service network: %w", err)
	}
	return nil
}

func (d *SandboxEngine) createServiceContainer(ctx context.Context, service *managedService, workspace string, profile sandbox.Profile, command sandbox.Command) error {
	goCacheDir := d.goCacheDir
	if goCacheDir == "" {
		return fmt.Errorf("prepare Sandbox shared Go cache: %w", gocache.ErrQuotaBackendUnavailable)
	}
	labels, err := runtimecleanup.LabelArgs(d.workspaceDir, service.containerName)
	if err != nil {
		return fmt.Errorf("prepare service container ownership labels: %w", err)
	}
	args := []string{
		"run", "--detach", "--name", service.containerName,
	}
	args = append(args, labels...)
	args = append(args,
		"--label", serviceIDLabel+"="+service.id,
		"--label", serviceOwnerLabel+"="+serviceOwnerID(d.workspaceDir),
		"--label", serviceWorkspaceLabel+"="+serviceWorkspaceID(d.workspaceDir),
		"--network", service.networkName,
		"--memory", fmt.Sprintf("%dm", profile.MemoryMB),
		"--cpus", strconv.FormatFloat(profile.CPUs, 'f', -1, 64),
		"--pids-limit", strconv.Itoa(profile.PidsLimit),
		"--read-only", "--security-opt", "no-new-privileges",
		"--tmpfs", "/tmp:rw,exec,nosuid,size=512m",
		"--mount", "type=bind,src="+goCacheDir+",dst="+gocache.ContainerPath,
		"--mount", "type=bind,src="+workspace+",dst="+profile.Workspace+",readonly",
		"--workdir", profile.Workspace,
		"--user", profile.User,
		"--env", "GOCACHE="+gocache.ContainerPath,
	)
	for _, env := range gopolicy.Environment() {
		args = append(args, "--env", env)
	}
	for _, env := range command.Env {
		args = append(args, "--env", env)
	}
	args = append(args, profile.Image)
	args = append(args, command.Argv...)
	if _, err := runServiceDocker(ctx, args...); err != nil {
		return fmt.Errorf("start sandbox service container: %w", err)
	}
	if err := gocache.VerifyContainerAccess(ctx, "docker", service.containerName, profile.User); err != nil {
		return fmt.Errorf("verify sandbox service Go-cache access: %w", err)
	}
	return nil
}

func (d *SandboxEngine) refreshService(ctx context.Context, service *managedService) error {
	running, err := d.serviceRunning(ctx, service.containerName)
	if err != nil {
		return err
	}
	if !running {
		return errors.New("sandbox service exited before it could be proxied")
	}
	format := fmt.Sprintf("--format={{(index .NetworkSettings.Networks %q).IPAddress}}", service.networkName)
	output, err := runServiceDocker(ctx, "inspect", format, service.containerName)
	if err != nil {
		return fmt.Errorf("read sandbox service container IP: %w", err)
	}
	containerIP := net.ParseIP(strings.TrimSpace(string(output)))
	if containerIP == nil || containerIP.To4() == nil || !containerIP.IsPrivate() {
		return fmt.Errorf("docker returned an invalid private service container IP %q", strings.TrimSpace(string(output)))
	}
	service.proxy, err = newServiceProxy(ctx, net.JoinHostPort(containerIP.String(), strconv.Itoa(service.containerPort)))
	if err != nil {
		return fmt.Errorf("start loopback proxy for sandbox service: %w", err)
	}
	service.hostPort = service.proxy.hostPort
	return nil
}

func (d *SandboxEngine) serviceRunning(ctx context.Context, containerName string) (bool, error) {
	output, err := runServiceDocker(ctx, "inspect", "--format={{.State.Running}}", containerName)
	if err != nil {
		if isMissingDockerResource(err) {
			return false, nil
		}
		return false, fmt.Errorf("inspect sandbox service: %w", err)
	}
	switch strings.TrimSpace(string(output)) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("docker returned an invalid service state %q", strings.TrimSpace(string(output)))
	}
}

func (d *SandboxEngine) stopServiceLocked(ctx context.Context, service *managedService) error {
	if !service.containerRemoved {
		if _, err := runServiceDocker(ctx, "rm", "--force", service.containerName); err != nil && !isMissingDockerResource(err) {
			return fmt.Errorf("remove sandbox service container: %w", err)
		}
		service.containerRemoved = true
	}
	closeServiceProxy(service)
	if !service.networkRemoved {
		if _, err := runServiceDocker(ctx, "network", "rm", service.networkName); err != nil && !isMissingDockerResource(err) {
			return fmt.Errorf("remove sandbox service network: %w", err)
		}
		service.networkRemoved = true
	}
	if service.lease != nil {
		if err := service.lease.Close(); err != nil {
			return fmt.Errorf("release sandbox service container lease: %w", err)
		}
		service.lease = nil
	}
	delete(d.services, service.id)
	return nil
}

func (d *SandboxEngine) cleanupFailedService(ctx context.Context, service *managedService) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), serviceStopTimeout)
	defer cancel()
	var cleanupErr error
	closeServiceProxy(service)
	if !service.containerRemoved {
		if _, err := runServiceDocker(cleanupCtx, "rm", "--force", service.containerName); err != nil && !isMissingDockerResource(err) {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove failed sandbox service container: %w", err))
		} else {
			service.containerRemoved = true
		}
	}
	if !service.networkRemoved {
		if _, err := runServiceDocker(cleanupCtx, "network", "rm", service.networkName); err != nil && !isMissingDockerResource(err) {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove failed sandbox service network: %w", err))
		} else {
			service.networkRemoved = true
		}
	}
	if cleanupErr == nil && service.lease != nil {
		if err := service.lease.Close(); err != nil {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("release failed sandbox service container lease: %w", err))
		} else {
			service.lease = nil
		}
	}
	if cleanupErr != nil {
		d.services[service.id] = service
	}
	return cleanupErr
}

func closeServiceProxy(service *managedService) {
	if service.proxy != nil {
		service.proxy.Close()
		service.proxy = nil
	}
}

func (d *SandboxEngine) cleanupServices(ctx context.Context) error {
	d.serviceMu.Lock()
	defer d.serviceMu.Unlock()
	var cleanupErr error
	for _, service := range d.services {
		if err := d.stopServiceLocked(ctx, service); err != nil {
			cleanupErr = errors.Join(cleanupErr, err)
		}
		closeServiceProxy(service)
	}
	return cleanupErr
}

func runServiceDocker(ctx context.Context, args ...string) ([]byte, error) {
	// #nosec G204 -- Docker arguments are fixed flags plus an allowlist-validated command and generated resource names.
	output, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if err == nil {
		return output, nil
	}
	message := strings.TrimSpace(string(output))
	if len(message) > serviceOutputLimit {
		message = message[:serviceOutputLimit]
	}
	if message != "" {
		return nil, fmt.Errorf("docker operation %q failed: %w: %s", args[0], err, message)
	}
	return nil, fmt.Errorf("docker operation %q failed: %w", args[0], err)
}

func isMissingDockerResource(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "no such container") || strings.Contains(message, "no such network") || strings.Contains(message, "network not found")
}

func serviceID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func serviceWorkspaceID(workspace string) string {
	digest := sha256.Sum256([]byte(filepath.Clean(workspace)))
	return hex.EncodeToString(digest[:8])
}

func serviceOwnerID(workspace string) string {
	digest := sha256.Sum256([]byte("nexss-sandbox-service-owner\x00" + filepath.Clean(workspace)))
	return hex.EncodeToString(digest[:])
}

func (service *managedService) info(running bool) sandbox.ServiceInfo {
	return sandbox.ServiceInfo{
		ID: service.id, Port: service.containerPort, HostPort: service.hostPort,
		Running: running,
	}
}

var _ sandbox.ServiceEngine = (*SandboxEngine)(nil)
