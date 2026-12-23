package sandbox

import "testing"

func TestStaticPolicyAllowlistNetworkMode(t *testing.T) {
	t.Parallel()
	profile := Profile{
		Name: "egress-test", Image: "alpine:3.20", NetworkMode: "allowlist",
		AllowedExecutables: []string{"sh"},
	}
	profile.ApplyDefaults()
	if err := (StaticPolicy{Engine: "docker", AllowNetworkAllowlist: true}).ValidateProfile(profile); err != nil {
		t.Fatalf("docker allowlist should pass: %v", err)
	}
	if err := (StaticPolicy{Engine: "docker"}).ValidateProfile(profile); err == nil {
		t.Fatal("allowlist was accepted without host support")
	}
	if err := (StaticPolicy{Engine: "podman", AllowNetworkAllowlist: true}).ValidateProfile(profile); err == nil {
		t.Fatal("podman allowlist was accepted")
	}
}
