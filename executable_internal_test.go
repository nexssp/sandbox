package sandbox

import "testing"

func TestRequiresExecutePermissionBitsIsPlatformAware(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		goos string
		want bool
	}{
		{name: "unix exposes execute bits", goos: "linux", want: true},
		{name: "windows does not expose execute bits", goos: "windows", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := requiresExecutePermissionBits(test.goos); got != test.want {
				t.Fatalf("requiresExecutePermissionBits(%q) = %v, want %v", test.goos, got, test.want)
			}
		})
	}
}
