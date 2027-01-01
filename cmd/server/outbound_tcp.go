package main

import (
	"anytls/acl"
	"anytls/proxy/session"
	"anytls/resolver"
	"anytls/stats"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/task"
	"github.com/sagernet/sing/common/uot"
	"github.com/sirupsen/logrus"
)

var (
	errClientBlocked       = errors.New("blocked by server policy")
	errClientResolveFailed = errors.New("resolve failed")
	errClientDialFailed    = errors.New("dial failed")
)

// targetWriteTimeout is how long a target may accept no data at all before its
// stream is closed. It is a variable so tests can shorten it.
var targetWriteTimeout = 60 * time.Second

// stallGuard fails a write once the peer has accepted nothing for timeout. A
// target that stops reading fills the stream's buffer and then blocks the
// session's receive loop. That stalls every stream of the session and hides
// the client's disconnect.
type stallGuard struct {
	conn    net.Conn
	timeout time.Duration
}

// Write restarts the timeout whenever some bytes were accepted, so a slow
// target is not cut off.
func (g stallGuard) Write(p []byte) (int, error) {
	written := 0
	for {
		if err := g.conn.SetWriteDeadline(time.Now().Add(g.timeout)); err != nil {
			return written, err
		}
		n, err := g.conn.Write(p[written:])
		written += n
		if n == 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			return written, err
		}
	}
}

var outboundCopyBufPool = sync.Pool{
	New: func() any {
		// Fits cleanly within uint16 max frame payload (65535) while cutting
		// read/write syscalls in half compared to 32 KiB chunks.
		b := make([]byte, 64*1024-16)
		return &b
	},
}

func copyPooled(dst io.Writer, src io.Reader) error {
	bp := outboundCopyBufPool.Get().(*[]byte)
	buf := *bp
	defer outboundCopyBufPool.Put(bp)

	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			nw, ew := dst.Write(buf[:nr])
			if ew != nil {
				return ew
			}
			if nr != nw {
				return io.ErrShortWrite
			}
		}
		if er != nil {
			if er == io.EOF {
				return nil
			}
			return er
		}
	}
}

// clientError maps an outbound failure to the message sent back to the client.
// The full error goes to the server log only, because it can name the
// resolver and internal addresses.
func clientError(err error) error {
	var resolveErr resolver.Error
	switch {
	case errors.Is(err, errACLRejected), errors.Is(err, errPrivateDestination):
		return errClientBlocked
	case errors.As(err, &resolveErr):
		return errClientResolveFailed
	default:
		return errClientDialFailed
	}
}

func proxyOutboundTCP(ctx context.Context, conn net.Conn, destination M.Socksaddr, st *stats.StreamStats, policy *outboundPolicy) error {
	r, err := policy.selectRoute(ctx, destination, acl.ProtocolTCP)
	if err != nil {
		logrus.Warnln("proxyOutboundTCP:", destination, err)
		return E.Errors(err, N.ReportHandshakeFailure(conn, clientError(err)))
	}

	c, err := r.outbound.DialTCP(ctx, r.target)
	if err != nil {
		logrus.Warnln("proxyOutboundTCP DialTCP:", destination, err)
		return E.Errors(err, N.ReportHandshakeFailure(conn, clientError(err)))
	}

	err = N.ReportHandshakeSuccess(conn)
	if err != nil {
		c.Close()
		return err
	}
	if st != nil {
		st.SetState(stats.StreamStateEstablished)
	}

	target := stallGuard{conn: c, timeout: targetWriteTimeout}
	var group task.Group
	group.Append("upload", func(ctx context.Context) error {
		// cmdFIN closes the whole stream, so nobody is left to receive the
		// download. With only a half-close, a target that stays silent would
		// block the download forever, beyond the reach of Session.Close.
		defer common.Close(c)
		err := copyPooled(target, conn)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			logrus.Debugln("proxyOutboundTCP: target stopped reading:", destination)
		}
		return err
	})
	group.Append("download", func(ctx context.Context) error {
		defer common.Close(conn)
		return copyPooled(conn, c)
	})
	group.Cleanup(func() {
		common.Close(conn, c)
	})
	return group.Run(ctx)
}

// proxyOutboundUoT relays a UoT stream. A non-nil counter receives the UDP
// payload bytes, the way hysteria counts UDP traffic.
func proxyOutboundUoT(ctx context.Context, conn net.Conn, legacy bool, counter session.TrafficCounter, policy *outboundPolicy) error {
	// Legacy v1 has no request header. Every packet carries its own address.
	request := &uot.Request{}
	if !legacy {
		var err error
		request, err = uot.ReadRequest(conn)
		if err != nil {
			logrus.Debugln("proxyOutboundUoT ReadRequest:", err)
			return err
		}
	}
	_ = conn.SetReadDeadline(time.Time{})

	uotConn := N.PacketConn(uot.NewConn(conn, *request))
	if counter != nil {
		uotConn = bufio.NewCounterPacketConn(uotConn,
			[]N.CountFunc{func(n int64) { counter.AddTx(n) }},
			[]N.CountFunc{func(n int64) { counter.AddRx(n) }})
	}

	err := N.ReportHandshakeSuccess(conn)
	if err != nil {
		return err
	}

	return bufio.CopyPacketConn(ctx, uotConn, newRoutedPacketConn(ctx, policy))
}
