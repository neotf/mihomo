package masque

import (
	"io"
	"net"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/httputils"
	N "github.com/metacubex/mihomo/common/net"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/sing/common/buf"
)

// streamDeadline implements net.Conn style deadlines for HTTP streams, which
// have no deadline of their own: expiry tears the stream down. Callers that
// need non-destructive deadlines wrap the conn with N.NewDeadlineConn.
type streamDeadline struct {
	closeFn func()

	mu    sync.Mutex
	timer *time.Timer
}

func (d *streamDeadline) set(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if t.IsZero() {
		if d.timer != nil {
			d.timer.Stop()
			d.timer = nil
		}
		return nil
	}
	if d.timer != nil {
		d.timer.Reset(time.Until(t))
		return nil
	}
	d.timer = time.AfterFunc(time.Until(t), d.closeFn)
	return nil
}

func (d *streamDeadline) stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
}

var _ net.Conn = (*h3StreamConn)(nil)

// h3StreamConn adds the request addresses to a taken over HTTP/3 stream.
type h3StreamConn struct {
	*http3.Stream
	httputils.NetAddr
}

func (c *h3StreamConn) Close() error {
	c.Stream.CancelRead(0)
	return c.Stream.Close()
}

var _ net.Conn = (*serverStreamConn)(nil)

// serverStreamConn adapts the server side of an HTTP/2 CONNECT stream to a
// net.Conn: reads come from the request body and writes go to the response
// body, which is flushed after every write so that nothing stays buffered.
type serverStreamConn struct {
	writer  io.Writer
	flusher http.Flusher
	body    io.ReadCloser
	httputils.NetAddr

	closeOnce sync.Once
	closeErr  error
	deadline  streamDeadline
}

func newServerStreamConn(writer io.Writer, flusher http.Flusher, body io.ReadCloser) *serverStreamConn {
	conn := &serverStreamConn{writer: writer, flusher: flusher, body: body}
	conn.deadline.closeFn = func() { _ = conn.Close() }
	return conn
}

func (c *serverStreamConn) Read(b []byte) (int, error) {
	return c.body.Read(b)
}

func (c *serverStreamConn) Write(b []byte) (int, error) {
	n, err := c.writer.Write(b)
	if c.flusher != nil {
		c.flusher.Flush()
	}
	return n, err
}

func (c *serverStreamConn) Close() error {
	c.closeOnce.Do(func() {
		c.deadline.stop()
		c.closeErr = c.body.Close()
	})
	return c.closeErr
}

func (c *serverStreamConn) SetDeadline(t time.Time) error      { return c.deadline.set(t) }
func (c *serverStreamConn) SetReadDeadline(t time.Time) error  { return c.deadline.set(t) }
func (c *serverStreamConn) SetWriteDeadline(t time.Time) error { return c.deadline.set(t) }

// h2ConnWrapper is used to avoid "panic: Write called after Handler finished",
// the same guard trusttunnel needs for its HTTP/2 conns.
type h2ConnWrapper struct {
	N.ExtendedConn
	access sync.Mutex
	closed bool
}

func (w *h2ConnWrapper) Write(p []byte) (n int, err error) {
	w.access.Lock()
	defer w.access.Unlock()
	if w.closed {
		return 0, net.ErrClosed
	}
	return w.ExtendedConn.Write(p)
}

func (w *h2ConnWrapper) WriteBuffer(buffer *buf.Buffer) error {
	w.access.Lock()
	defer w.access.Unlock()
	if w.closed {
		return net.ErrClosed
	}
	return w.ExtendedConn.WriteBuffer(buffer)
}

func (w *h2ConnWrapper) CloseWrapper() {
	w.access.Lock()
	defer w.access.Unlock()
	w.closed = true
}

func (w *h2ConnWrapper) Upstream() any {
	return w.ExtendedConn
}
