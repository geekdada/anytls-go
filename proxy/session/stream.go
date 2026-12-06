package session

import (
	"anytls/proxy/pipe"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
)

var (
	errStreamClosed = net.ErrClosed
	errStreamPipe   = io.ErrClosedPipe
	errStreamEOF    = io.EOF
)

var streamCopyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// Stream implements net.Conn, sing's ExtendedConn, FrontHeadroom, and io.WriterTo.
type Stream struct {
	id uint32

	sess *Session

	rb            recvBuffer
	writeDeadline pipe.PipeDeadline

	closed   atomic.Bool
	dieHook  func()
	dieErr   atomic.Pointer[error]
	reported atomic.Bool

	// Counter, when non-nil, receives this stream's own Tx/Rx byte counts
	// (in addition to the session-wide Session.Identity). The server sets it
	// to a per-stream stats record so /dump/streams can report per-stream
	// traffic. Read lock-free from the data path.
	Counter TrafficCounter

	// CountIdentity makes this stream count its bytes into Session.Identity.
	// The server enables it on TCP streams once the target address is read,
	// so the header stays out of user traffic as in hysteria. UoT streams
	// leave it off and count the UDP payload at the packet layer instead.
	// Set it before the stream's payload is read or written.
	CountIdentity bool
}

// ID returns the stream's per-session identifier.
func (s *Stream) ID() uint32 { return s.id }

// FrontHeadroom lets sing's bufio.Copy reserve 7 bytes ahead of the payload so
// WriteBuffer can prepend the AnyTLS frame header in place with zero copy.
func (s *Stream) FrontHeadroom() int { return headerOverHeadSize }

// newStream initiates a Stream struct
func newStream(id uint32, sess *Session) *Stream {
	s := &Stream{
		id:   id,
		sess: sess,
	}
	s.rb.init()
	return s
}

// Read implements net.Conn
func (s *Stream) Read(b []byte) (n int, err error) {
	n, err = s.rb.Read(b)
	if n == 0 && err != os.ErrDeadlineExceeded {
		if p := s.dieErr.Load(); p != nil {
			err = *p
		}
	}
	if n > 0 {
		// Server-side accounting: reading a stream yields the payload the client
		// sent toward its target — the user's upload, which hysteria 2 reports as
		// Tx. (Identity/Counter are only ever set on the server.)
		if tc := s.sess.Identity; tc != nil && s.CountIdentity {
			tc.AddTx(int64(n))
		}
		if tc := s.Counter; tc != nil {
			tc.AddTx(int64(n))
		}
	}
	return
}

// ReadBuffer implements sing's network.ExtendedReader.
func (s *Stream) ReadBuffer(buffer *buf.Buffer) error {
	n, err := s.Read(buffer.FreeBytes())
	buffer.Truncate(n)
	if n > 0 && err == io.EOF {
		return nil
	}
	return err
}

// WriteTo implements io.WriterTo so io.Copy(dst, stream) avoids small 8 KiB
// buffers (e.g. io.Discard) and per-call 32 KiB allocations.
func (s *Stream) WriteTo(w io.Writer) (int64, error) {
	bp := streamCopyBufPool.Get().(*[]byte)
	tmp := *bp
	defer streamCopyBufPool.Put(bp)

	var total int64
	for {
		nr, er := s.Read(tmp)
		if nr > 0 {
			nw, ew := w.Write(tmp[:nr])
			if nw > 0 {
				total += int64(nw)
			}
			if ew != nil {
				return total, ew
			}
			if nr != nw {
				return total, io.ErrShortWrite
			}
		}
		if er != nil {
			if er == io.EOF {
				return total, nil
			}
			return total, er
		}
	}
}

// Write implements net.Conn
func (s *Stream) Write(b []byte) (n int, err error) {
	if s.writeDeadline.HasDeadline() {
		select {
		case <-s.writeDeadline.Wait():
			return 0, os.ErrDeadlineExceeded
		default:
		}
	}
	if p := s.dieErr.Load(); p != nil {
		return 0, *p
	}
	n, err = s.sess.writeDataFrame(s.id, b)
	if n > 0 {
		// Server-side accounting: writing to a stream sends the target's payload
		// back to the client — the user's download, which hysteria 2 reports as
		// Rx. (Identity/Counter are only ever set on the server.)
		if tc := s.sess.Identity; tc != nil && s.CountIdentity {
			tc.AddRx(int64(n))
		}
		if tc := s.Counter; tc != nil {
			tc.AddRx(int64(n))
		}
	}
	return
}

// WriteBuffer implements sing's network.ExtendedWriter. Always releases buffer.
func (s *Stream) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	if s.writeDeadline.HasDeadline() {
		select {
		case <-s.writeDeadline.Wait():
			return os.ErrDeadlineExceeded
		default:
		}
	}
	if p := s.dieErr.Load(); p != nil {
		return *p
	}
	dataLen := buffer.Len()
	if dataLen == 0 {
		return nil
	}
	_, err := s.sess.writeDataBuffer(s.id, buffer)
	if err == nil {
		if tc := s.sess.Identity; tc != nil && s.CountIdentity {
			tc.AddRx(int64(dataLen))
		}
		if tc := s.Counter; tc != nil {
			tc.AddRx(int64(dataLen))
		}
	}
	return err
}

// Close implements net.Conn
func (s *Stream) Close() error {
	return s.closeWithErrorPtr(&errStreamPipe)
}

func (s *Stream) runDieHooks() {
	if s.dieHook != nil {
		s.dieHook()
		s.dieHook = nil
	}
	if s.sess.onStreamClose != nil {
		s.sess.onStreamClose(s)
	}
}

// closeLocally closes the stream on remote cmdFIN without replying with cmdFIN.
// Any already-buffered inbound bytes remain readable until drained, then Read
// returns io.EOF.
func (s *Stream) closeLocally() {
	if s.closed.CompareAndSwap(false, true) {
		s.dieErr.Store(&errStreamEOF)
		s.rb.closeWrite(io.EOF)
		s.runDieHooks()
	}
}

// closeSessionClosed is called when the parent Session closes.
func (s *Stream) closeSessionClosed() {
	if s.closed.CompareAndSwap(false, true) {
		s.dieErr.Store(&errStreamClosed)
		s.rb.closeWrite(net.ErrClosed)
		s.runDieHooks()
	}
}

func (s *Stream) closeWithError(err error) error {
	if err == io.ErrClosedPipe {
		return s.closeWithErrorPtr(&errStreamPipe)
	}
	e := err
	return s.closeWithErrorPtr(&e)
}

func (s *Stream) closeWithErrorPtr(ep *error) error {
	if s.closed.CompareAndSwap(false, true) {
		s.dieErr.Store(ep)
		s.rb.closeRead(*ep)
		cerr := s.sess.streamClosed(s.id)
		s.runDieHooks()
		return cerr
	}
	// Ensure any remaining unread buffer is released even if closeLocally ran first.
	s.rb.closeRead(*ep)
	if p := s.dieErr.Load(); p != nil {
		return *p
	}
	return *ep
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	s.rb.setReadDeadline(t)
	return nil
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.writeDeadline.Set(t)
	return nil
}

func (s *Stream) SetDeadline(t time.Time) error {
	s.SetWriteDeadline(t)
	return s.SetReadDeadline(t)
}

// LocalAddr satisfies net.Conn interface
func (s *Stream) LocalAddr() net.Addr {
	if ts, ok := s.sess.conn.(interface {
		LocalAddr() net.Addr
	}); ok {
		return ts.LocalAddr()
	}
	return nil
}

// RemoteAddr satisfies net.Conn interface
func (s *Stream) RemoteAddr() net.Addr {
	if ts, ok := s.sess.conn.(interface {
		RemoteAddr() net.Addr
	}); ok {
		return ts.RemoteAddr()
	}
	return nil
}

// HandshakeFailure should be called when Server fail to create outbound proxy
func (s *Stream) HandshakeFailure(err error) error {
	if s.reported.CompareAndSwap(false, true) && err != nil && s.sess.peerVersion.Load() >= 2 {
		f := newFrame(cmdSYNACK, s.id)
		f.data = []byte(err.Error())
		if _, err := s.sess.writeControlFrame(f); err != nil {
			return err
		}
	}
	return nil
}

// HandshakeSuccess should be called when Server success to create outbound proxy
func (s *Stream) HandshakeSuccess() error {
	if s.reported.CompareAndSwap(false, true) && s.sess.peerVersion.Load() >= 2 {
		if _, err := s.sess.writeControlFrame(newFrame(cmdSYNACK, s.id)); err != nil {
			return err
		}
	}
	return nil
}
