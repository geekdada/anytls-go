package proxy

import (
	"bufio"
	"net"
	"sync"
)

const (
	connReadBufSize  = 128 * 1024
	connWriteBufSize = 256 * 1024
)

var connWriteBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, connWriteBufSize)
		return &b
	},
}

// BufferedConn wraps a raw TCP net.Conn beneath tls.Client / tls.Server to
// drastically cut kernel read/write syscalls:
//   - Reads use a 64 KiB read-ahead buffer so crypto/tls pulls multiple TLS
//     records per syscall instead of issuing 2 syscalls per record.
//   - Writes pass straight through by default (preserving TLS handshakes and
//     AnyTLS padding record boundaries), and batch multiple encrypted TLS
//     records into a single write syscall while corked via Cork()/Flush().
type BufferedConn struct {
	net.Conn
	br *bufio.Reader

	corked bool
	wbuf   *[]byte
}

// NewBufferedConn wraps conn with read-ahead buffering and optional write corking.
func NewBufferedConn(conn net.Conn) *BufferedConn {
	return &BufferedConn{
		Conn: conn,
		br:   bufio.NewReaderSize(conn, connReadBufSize),
	}
}

func (c *BufferedConn) Read(p []byte) (int, error) {
	return c.br.Read(p)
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
