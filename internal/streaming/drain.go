package streaming

import (
	"bytes"
	"errors"
	"io"
)

const (
	defaultChunkBytes = 32 << 10
	maxLineBytes      = 1 << 20
)

// Drain copies all output to r's consumer, but forwards only the first maxOutputBytes
// and in chunks no larger than maxChunkBytes. onLine retains the backends' existing
// line-event behavior; it is independent of the callback output cap.
func Drain(
	r io.Reader,
	capture io.Writer,
	maxOutputBytes, maxChunkBytes int,
	onChunk func([]byte),
	onLine func(string),
) (truncated bool, err error) {
	if maxOutputBytes <= 0 {
		maxOutputBytes = defaultMaxOutputBytes
	}
	if maxChunkBytes <= 0 {
		maxChunkBytes = defaultChunkBytes
	}

	buf := make([]byte, maxChunkBytes)
	var totalRead int64
	var forwarded int
	var lines *lineCollector
	if onLine != nil {
		lines = &lineCollector{
			line:   make([]byte, 0, min(maxChunkBytes, 64<<10)),
			emit:   onLine,
			enable: true,
		}
	}

	for {
		n, readErr := r.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			totalRead += int64(n)
			if capture != nil {
				written, writeErr := capture.Write(chunk)
				if writeErr != nil {
					return totalRead > int64(maxOutputBytes), writeErr
				}
				if written != n {
					return totalRead > int64(maxOutputBytes), io.ErrShortWrite
				}
			}
			if lines != nil {
				lines.write(chunk)
			}
			if onChunk != nil {
				remaining := maxOutputBytes - forwarded
				keep := min(n, max(remaining, 0))
				for offset := 0; offset < keep; {
					end := min(offset+maxChunkBytes, keep)
					onChunk(bytes.Clone(chunk[offset:end]))
					offset = end
				}
				forwarded += keep
			}
		}
		if readErr != nil {
			if lines != nil {
				lines.finish()
			}
			if errors.Is(readErr, io.EOF) {
				return totalRead > int64(maxOutputBytes), nil
			}
			return totalRead > int64(maxOutputBytes), readErr
		}
	}
}

type lineCollector struct {
	line   []byte
	emit   func(string)
	enable bool
}

func (c *lineCollector) write(p []byte) {
	if !c.enable {
		return
	}

	for len(p) > 0 {
		newline := bytes.IndexByte(p, '\n')
		if newline < 0 {
			if len(c.line)+len(p) > maxLineBytes {
				c.disable()
				return
			}
			c.line = append(c.line, p...)
			return
		}

		part := p[:newline]
		if len(c.line)+len(part) > maxLineBytes {
			c.disable()
			return
		}
		c.line = append(c.line, part...)
		c.emitLine()
		p = p[newline+1:]
	}
}

func (c *lineCollector) finish() {
	if c.enable && len(c.line) > 0 {
		c.emitLine()
	}
}

func (c *lineCollector) emitLine() {
	line := c.line
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	c.emit(string(line))
	c.line = c.line[:0]
}

func (c *lineCollector) disable() {
	c.line = nil
	c.enable = false
}
