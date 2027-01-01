package proxy

import (
	"net"
	"sync"
)

const (
	connReadBufSize  = 64 * 1024
	connWriteBufSize = 256 * 1024
)

var connReadBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, connReadBufSize)
		return &b
	},
}

var connWriteBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, connWriteBufSize)
		return &b
	},
}

// BufferedConn wraps a raw TCP net.Conn beneath tls.Client / tls.Server to
// drastically cut kernel read/write syscalls:
//   - Reads borrow a pooled read-ahead buffer while data keeps arriving, so
//     crypto/tls pulls multiple TLS records per syscall. An idle connection
//     waits in the caller's slice and holds no buffer, except in the rare case
//     described at readAhead.
//   - Writes pass straight through by default (preserving TLS handshakes and
//     AnyTLS padding record boundaries), and batch multiple encrypted TLS
//     records into a single write syscall while corked via Cork()/Flush().
type BufferedConn struct {
	net.Conn

	// rbuf is set only while it holds unread bytes, in rbuf[r:w].
	rbuf    *[]byte
	r, w    int
	readErr error // returned once rbuf is drained
	// readAhead is set when the last read filled its slice, which means the
	// kernel probably has more data ready. If the data ended exactly there, the
	// next read waits with a borrowed buffer until more data arrives. This is
	// rare, and ruling it out would take a non-blocking read on the raw socket.
	readAhead bool

	corked bool
	wbuf   *[]byte
}

// NewBufferedConn wraps conn with read-ahead buffering and optional write corking.
func NewBufferedConn(conn net.Conn) *BufferedConn {
	return &BufferedConn{Conn: conn}
}

func (c *BufferedConn) Read(p []byte) (int, error) {
	if c.rbuf == nil {
		if err := c.readErr; err != nil {
			c.readErr = nil
			return 0, err
		}
		if !c.readAhead || len(p) >= connReadBufSize {
			return c.readConn(p)
		}
		if err := c.fill(); err != nil || c.rbuf == nil {
			return 0, err
		}
	}
	n := copy(p, (*c.rbuf)[c.r:c.w])
	c.r += n
	if c.r == c.w {
		connReadBufPool.Put(c.rbuf)
		c.rbuf = nil
	}
	return n, nil
}

func (c *BufferedConn) readConn(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.readAhead = n > 0 && n == len(p)
	return n, err
}

// fill reads into a pooled buffer and keeps it only if it received data.
func (c *BufferedConn) fill() error {
	bp := connReadBufPool.Get().(*[]byte)
	n, err := c.readConn(*bp)
	if n == 0 {
		connReadBufPool.Put(bp)
		return err
	}
	c.rbuf, c.r, c.w, c.readErr = bp, 0, n, err
	return nil
}

func (c *BufferedConn) Write(p []byte) (int, error) {
	if !c.corked {
		return c.Conn.Write(p)
	}
	b := *c.wbuf
	if len(b)+len(p) > cap(b) {
		if len(b) > 0 {
			if _, err := c.Conn.Write(b); err != nil {
				*c.wbuf = b[:0]
				return 0, err
			}
			b = b[:0]
		}
		if len(p) >= cap(b) {
			*c.wbuf = b
			return c.Conn.Write(p)
		}
	}
	b = append(b, p...)
	*c.wbuf = b
	return len(p), nil
}

// Cork enables write batching until Flush is called. Must only be called by the
// goroutine holding the writer lock (Session.writeLoop).
func (c *BufferedConn) Cork() {
	if !c.corked {
		c.wbuf = connWriteBufPool.Get().(*[]byte)
		*c.wbuf = (*c.wbuf)[:0]
		c.corked = true
	}
}

// Flush writes any buffered bytes in a single syscall, disables corking, and
// returns the temporary buffer to the pool.
func (c *BufferedConn) Flush() error {
	if !c.corked {
		return nil
	}
	c.corked = false
	bp := c.wbuf
	c.wbuf = nil
	b := *bp
	var err error
	if len(b) > 0 {
		_, err = c.Conn.Write(b)
	}
	*bp = b[:0]
	connWriteBufPool.Put(bp)
	return err
}

func (c *BufferedConn) Upstream() any {
	return c.Conn
}
