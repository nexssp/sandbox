package streaming

import (
	"bytes"
	"sync"
)

const defaultMaxOutputBytes = 1 << 20

// Capture retains at most maxBytes while reporting whether output was dropped.
type Capture struct {
	mu        sync.Mutex
	data      bytes.Buffer
	maxBytes  int
	truncated bool
}

// NewCapture creates an output buffer that retains at most maxBytes.
func NewCapture(maxBytes int) *Capture {
	if maxBytes <= 0 {
		maxBytes = defaultMaxOutputBytes
	}
	return &Capture{maxBytes: maxBytes}
}

// Write retains the prefix of p up to the capture limit and reports all of p as written.
func (c *Capture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	written := len(p)
	remaining := c.maxBytes - c.data.Len()
	if remaining > 0 {
		keep := min(len(p), remaining)
		_, _ = c.data.Write(p[:keep])
		if keep < len(p) {
			c.truncated = true
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return written, nil
}

// String returns the output retained by the capture.
func (c *Capture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.data.String()
}

// WasTruncated reports whether output exceeded the capture limit.
func (c *Capture) WasTruncated() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.truncated
}
