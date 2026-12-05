package streaming

import (
	"strings"
	"testing"
)

func TestDrainCapsCallbackChunksAndTotalBytes(t *testing.T) {
	input := strings.Repeat("abcdef", 20)
	capture := NewCapture(11)
	var forwarded strings.Builder

	truncated, err := Drain(strings.NewReader(input), capture, 11, 4, func(chunk []byte) {
		if len(chunk) > 4 {
			t.Errorf("callback chunk size = %d, want <= 4", len(chunk))
		}
		_, _ = forwarded.Write(chunk)
	}, nil)
	if err != nil {
		t.Fatalf("Drain() error = %v", err)
	}
	if !truncated || !capture.WasTruncated() {
		t.Fatal("Drain() did not report output truncation")
	}
	if got, want := forwarded.String(), input[:11]; got != want {
		t.Fatalf("forwarded output = %q, want %q", got, want)
	}
	if got, want := capture.String(), input[:11]; got != want {
		t.Fatalf("captured output = %q, want %q", got, want)
	}
}

func TestDrainPreservesLineEvents(t *testing.T) {
	var lines []string
	_, err := Drain(strings.NewReader("hello\r\n\nworld"), nil, 128, 4, nil, func(line string) {
		lines = append(lines, line)
	})
	if err != nil {
		t.Fatalf("Drain() error = %v", err)
	}
	if got, want := strings.Join(lines, "|"), "hello||world"; got != want {
		t.Fatalf("line events = %q, want %q", got, want)
	}
}
