package session

import (
	"anytls/proxy"
	"anytls/proxy/padding"
	"anytls/util"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/bufio"
)

func encodeFrame(cmd byte, sid uint32, data []byte) []byte {
	b := make([]byte, headerOverHeadSize+len(data))
	b[0] = cmd
	binary.BigEndian.PutUint32(b[1:5], sid)
	binary.BigEndian.PutUint16(b[5:7], uint16(len(data)))
	copy(b[headerOverHeadSize:], data)
	return b
}

type testFrame struct {
	cmd  byte
	sid  uint32
	data []byte
}

// frameReader decodes the frames a server session writes to the peer end of a
// net.Pipe.
func frameReader(t *testing.T, conn net.Conn) <-chan testFrame {
	t.Helper()
	frames := make(chan testFrame, 4096)
	go func() {
		defer close(frames)
		var hdr rawHeader
		for {
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return
			}
			data := make([]byte, hdr.Length())
			if _, err := io.ReadFull(conn, data); err != nil {
				return
			}
			frames <- testFrame{cmd: hdr.Cmd(), sid: hdr.StreamID(), data: data}
		}
	}()
	return frames
}

func waitFrame(t *testing.T, frames <-chan testFrame, cmd byte) testFrame {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case f, ok := <-frames:
			if !ok {
				t.Fatalf("connection closed while waiting for cmd %d", cmd)
			}
			if f.cmd == cmd {
				return f
			}
		case <-timeout:
			t.Fatalf("timed out waiting for cmd %d", cmd)
		}
	}
}

// startServerSession runs a server session whose stream handler blocks until
// the test ends, so every opened stream stays open.
func startServerSession(t *testing.T, clientVersion string) (net.Conn, <-chan testFrame) {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	release := make(chan struct{})
	sess := NewServerSession(serverConn, func(*Stream) { <-release }, &padding.DefaultPaddingFactory)
	go sess.Run()
	t.Cleanup(func() {
		close(release)
		sess.Close()
		clientConn.Close()
	})
	frames := frameReader(t, clientConn)
	settings := "v=" + clientVersion + "\npadding-md5=" + padding.DefaultPaddingFactory.Load().Md5
	writeFrame(t, clientConn, encodeFrame(cmdSettings, 0, []byte(settings)))
	return clientConn, frames
}

func writeFrame(t *testing.T, conn net.Conn, b []byte) {
	t.Helper()
	if _, err := conn.Write(b); err != nil {
		t.Fatal(err)
	}
}

func openStreams(t *testing.T, conn net.Conn, count int) {
	t.Helper()
	for sid := 1; sid <= count; sid++ {
		writeFrame(t, conn, encodeFrame(cmdSYN, uint32(sid), nil))
	}
}

func TestServerRefusesStreamsOverCapV1(t *testing.T) {
	conn, frames := startServerSession(t, "1")
	openStreams(t, conn, maxServerStreams+1)

	f := waitFrame(t, frames, cmdFIN)
	if f.sid != maxServerStreams+1 {
		t.Fatalf("FIN for stream %d, want %d", f.sid, maxServerStreams+1)
	}
}

func TestServerRefusesStreamsOverCapV2(t *testing.T) {
	conn, frames := startServerSession(t, "2")
	waitFrame(t, frames, cmdServerSettings)
	openStreams(t, conn, maxServerStreams+1)

	f := waitFrame(t, frames, cmdSYNACK)
	if f.sid != maxServerStreams+1 || len(f.data) == 0 {
		t.Fatalf("SYNACK = (sid %d, %q), want an error for stream %d", f.sid, f.data, maxServerStreams+1)
	}
}

func TestWriteSplitsOversizedPayload(t *testing.T) {
	serverConn, peer := net.Pipe()
	defer peer.Close()
	sess := NewServerSession(serverConn, nil, &padding.DefaultPaddingFactory)
	defer sess.Close()
	frames := frameReader(t, peer)

	payload := make([]byte, maxFramePayload*2+10)
	stream := newStream(1, sess)
	n, err := stream.Write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(payload))
	}

	var sizes []int
	for range 3 {
		sizes = append(sizes, len(waitFrame(t, frames, cmdPSH).data))
	}
	if sizes[0] != maxFramePayload || sizes[1] != maxFramePayload || sizes[2] != 10 {
		t.Fatalf("frame sizes = %v, want [%d %d 10]", sizes, maxFramePayload, maxFramePayload)
	}
}

// Run with -race: Write reads dieErr while closeLocally stores it.
func TestStreamCloseConcurrentWithWrite(t *testing.T) {
	serverConn, peer := net.Pipe()
	defer peer.Close()
	go io.Copy(io.Discard, peer)
	sess := NewServerSession(serverConn, nil, &padding.DefaultPaddingFactory)
	defer sess.Close()

	stream := newStream(1, sess)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			stream.Write([]byte("x"))
		}
	}()
	stream.closeLocally()
	<-done
	if _, err := stream.Write([]byte("x")); err == nil {
		t.Fatal("Write after close succeeded, want an error")
	}
}

// memPipe is a fast O(1) ring-buffer in-memory pipe for benchmarking session overhead
// without artificial O(N) memmove or net.Pipe synchronization caps.
type memPipe struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	r, w   int
	count  int
	closed bool
}

func newMemPipe() *memPipe {
	m := &memPipe{buf: make([]byte, 4*1024*1024)}
	m.cond = sync.NewCond(&m.mu)
	return m
}

func (m *memPipe) Read(p []byte) (int, error) {
	m.mu.Lock()
	for m.count == 0 && !m.closed {
		m.cond.Wait()
	}
	if m.count == 0 && m.closed {
		m.mu.Unlock()
		return 0, io.EOF
	}
	toRead := len(p)
	if toRead > m.count {
		toRead = m.count
	}
	first := len(m.buf) - m.r
	if first > toRead {
		first = toRead
	}
	copy(p[:first], m.buf[m.r:m.r+first])
	if toRead > first {
		copy(p[first:toRead], m.buf[:toRead-first])
	}
	m.r = (m.r + toRead) % len(m.buf)
	m.count -= toRead
	m.cond.Signal()
	m.mu.Unlock()
	return toRead, nil
}

func (m *memPipe) Write(p []byte) (int, error) {
	m.mu.Lock()
	written := 0
	for written < len(p) {
		for m.count == len(m.buf) && !m.closed {
			m.cond.Wait()
		}
		if m.closed {
			m.mu.Unlock()
			return written, io.ErrClosedPipe
		}
		space := len(m.buf) - m.count
		toWrite := len(p) - written
		if toWrite > space {
			toWrite = space
		}
		first := len(m.buf) - m.w
		if first > toWrite {
			first = toWrite
		}
		copy(m.buf[m.w:m.w+first], p[written:written+first])
		if toWrite > first {
			copy(m.buf[:toWrite-first], p[written+first:written+toWrite])
		}
		m.w = (m.w + toWrite) % len(m.buf)
		m.count += toWrite
		written += toWrite
		m.cond.Signal()
	}
	m.mu.Unlock()
	return written, nil
}

func (m *memPipe) Close() {
	m.mu.Lock()
	m.closed = true
	m.cond.Broadcast()
	m.mu.Unlock()
}

type memConn struct {
	r *memPipe
	w *memPipe
}

func newMemConnPair() (net.Conn, net.Conn) {
	a := newMemPipe()
	b := newMemPipe()
	return &memConn{r: a, w: b}, &memConn{r: b, w: a}
}

func (c *memConn) Read(p []byte) (int, error)         { return c.r.Read(p) }
func (c *memConn) Write(p []byte) (int, error)        { return c.w.Write(p) }
func (c *memConn) Close() error                       { c.r.Close(); c.w.Close(); return nil }
func (c *memConn) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }
func (c *memConn) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2} }
func (c *memConn) SetDeadline(t time.Time) error      { return nil }
func (c *memConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *memConn) SetWriteDeadline(t time.Time) error { return nil }

type atomicCounter struct {
	tx atomic.Int64
	rx atomic.Int64
}

func (c *atomicCounter) AddTx(n int64) { c.tx.Add(n) }
func (c *atomicCounter) AddRx(n int64) { c.rx.Add(n) }

func TestSessionEchoAndHandshake(t *testing.T) {
	cConn, sConn := newMemConnPair()
	defer cConn.Close()
	defer sConn.Close()

	srvCounter := &atomicCounter{}
	streamCounter := &atomicCounter{}

	serverSess := NewServerSession(sConn, func(stream *Stream) {
		defer stream.Close()
		stream.CountIdentity = true
		stream.Counter = streamCounter
		_ = stream.HandshakeSuccess()
		_, _ = io.Copy(stream, stream)
	}, &padding.DefaultPaddingFactory)
	serverSess.Identity = srvCounter
	go serverSess.Run()
	defer serverSess.Close()

	clientSess := NewClientSession(cConn, &padding.DefaultPaddingFactory)
	clientSess.Run()
	defer clientSess.Close()

	stream, err := clientSess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer stream.Close()

	payload := bytes.Repeat([]byte("hello-anytls-0123456789"), 2000) // 46000 bytes
	errCh := make(chan error, 1)
	go func() {
		_, err := stream.Write(payload)
		errCh <- err
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("Write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echoed payload mismatch")
	}

	if srvCounter.rx.Load() != int64(len(payload)) || srvCounter.tx.Load() != int64(len(payload)) {
		t.Fatalf("server Identity counter tx=%d rx=%d want %d", srvCounter.tx.Load(), srvCounter.rx.Load(), len(payload))
	}
	if streamCounter.rx.Load() != int64(len(payload)) || streamCounter.tx.Load() != int64(len(payload)) {
		t.Fatalf("stream Counter tx=%d rx=%d want %d", streamCounter.tx.Load(), streamCounter.rx.Load(), len(payload))
	}
}

func TestSessionHandshakeFailure(t *testing.T) {
	cConn, sConn := newMemConnPair()
	defer cConn.Close()
	defer sConn.Close()

	serverSess := NewServerSession(sConn, func(stream *Stream) {
		defer stream.Close()
		buf := make([]byte, 4)
		_, _ = io.ReadFull(stream, buf)
		_ = stream.HandshakeFailure(errors.New("dial refused"))
	}, &padding.DefaultPaddingFactory)
	go serverSess.Run()
	defer serverSess.Close()

	clientSess := NewClientSession(cConn, &padding.DefaultPaddingFactory)
	clientSess.Run()
	defer clientSess.Close()

	stream, err := clientSess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer stream.Close()

	if _, err := stream.Write([]byte("dest")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	var b [16]byte
	_, err = stream.Read(b[:])
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("dial refused")) {
		t.Fatalf("expected remote dial refused error, got %v", err)
	}
}

func TestSessionLargeWriteOver64KB(t *testing.T) {
	cConn, sConn := newMemConnPair()
	defer cConn.Close()
	defer sConn.Close()

	serverSess := NewServerSession(sConn, func(stream *Stream) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
	}, &padding.DefaultPaddingFactory)
	go serverSess.Run()
	defer serverSess.Close()

	clientSess := NewClientSession(cConn, &padding.DefaultPaddingFactory)
	clientSess.Run()
	defer clientSess.Close()

	stream, err := clientSess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer stream.Close()

	payload := make([]byte, 256*1024)
	for i := range payload {
		payload[i] = byte(i*31 + 7)
	}
	go func() {
		for off := 0; off < len(payload); off += 32768 {
			end := off + 32768
			if end > len(payload) {
				end = len(payload)
			}
			_, _ = stream.Write(payload[off:end])
		}
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch")
	}
}

func TestClientSessionReuse(t *testing.T) {
	var dialCount atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client := NewClient(ctx, func(ctx context.Context) (net.Conn, error) {
		dialCount.Add(1)
		cConn, sConn := newMemConnPair()
		srv := NewServerSession(sConn, func(stream *Stream) {
			defer stream.Close()
			_ = stream.HandshakeSuccess()
			_, _ = io.Copy(stream, stream)
		}, &padding.DefaultPaddingFactory)
		go srv.Run()
		return cConn, nil
	}, &padding.DefaultPaddingFactory, time.Second*30, time.Second*30, 2, false)
	defer client.Close()

	for i := 0; i < 10; i++ {
		st, err := client.CreateStream(ctx)
		if err != nil {
			t.Fatalf("CreateStream %d: %v", i, err)
		}
		msg := []byte("ping-reuse")
		if _, err := st.Write(msg); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(st, buf); err != nil {
			t.Fatalf("ReadFull %d: %v", i, err)
		}
		if !bytes.Equal(buf, msg) {
			t.Fatalf("mismatch: %q", buf)
		}
		_ = st.Close()
		if i == 0 {
			time.Sleep(10 * time.Millisecond)
		}
	}

	if got := dialCount.Load(); got != 1 {
		t.Fatalf("dialCount = %d, want 1 (session reuse)", got)
	}
}

func TestSynTimeoutFiresOnReusedSession(t *testing.T) {
	oldTimeout := synAckTimeout
	synAckTimeout = 200 * time.Millisecond
	t.Cleanup(func() { synAckTimeout = oldTimeout })

	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	go func() { _, _ = io.Copy(io.Discard, serverConn) }()
	sess := NewClientSession(clientConn, &padding.DefaultPaddingFactory)
	defer sess.Close()
	sess.Run()
	writeFrame(t, serverConn, encodeFrame(cmdServerSettings, 0, []byte("v=2")))
	// net.Pipe delivers this frame only after the client handled the previous
	// one, so the peer version is stored once the write returns.
	writeFrame(t, serverConn, encodeFrame(cmdHeartResponse, 0, nil))

	for sid := uint32(1); sid <= 3; sid++ {
		if _, err := sess.OpenStream(); err != nil {
			t.Fatal(err)
		}
		writeFrame(t, serverConn, encodeFrame(cmdSYNACK, sid, nil))
	}
	time.Sleep(2 * synAckTimeout)
	if sess.IsClosed() {
		t.Fatal("session closed although every SYN was acknowledged")
	}

	if _, err := sess.OpenStream(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sess.die:
	case <-time.After(5 * time.Second):
		t.Fatal("session still open after a missing SYNACK")
	}
}

func TestStreamReadDeadline(t *testing.T) {
	cConn, sConn := newMemConnPair()
	defer cConn.Close()
	defer sConn.Close()

	serverSess := NewServerSession(sConn, func(stream *Stream) {
		defer stream.Close()
		time.Sleep(200 * time.Millisecond)
	}, &padding.DefaultPaddingFactory)
	go serverSess.Run()
	defer serverSess.Close()

	clientSess := NewClientSession(cConn, &padding.DefaultPaddingFactory)
	clientSess.Run()
	defer clientSess.Close()

	stream, err := clientSess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()

	_ = stream.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	var b [8]byte
	_, err = stream.Read(b[:])
	if err == nil {
		t.Fatal("expected deadline error")
	}
}

func BenchmarkSessionBulkIO(b *testing.B) {
	cConn, sConn := newMemConnPair()
	defer cConn.Close()
	defer sConn.Close()

	serverSess := NewServerSession(sConn, func(stream *Stream) {
		defer stream.Close()
		_, _ = io.Copy(io.Discard, stream)
	}, &padding.DefaultPaddingFactory)
	go serverSess.Run()
	defer serverSess.Close()

	clientSess := NewClientSession(cConn, &padding.DefaultPaddingFactory)
	clientSess.Run()
	defer clientSess.Close()

	stream, err := clientSess.OpenStream()
	if err != nil {
		b.Fatal(err)
	}
	defer stream.Close()

	warm := make([]byte, 32*1024)
	for i := 0; i < 10; i++ {
		if _, err := stream.Write(warm); err != nil {
			b.Fatal(err)
		}
	}

	chunk := make([]byte, 32*1024)
	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := stream.Write(chunk); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSessionBulkSingCopy(b *testing.B) {
	const transferSize = 4 * 1024 * 1024 // 4 MiB per op
	cConn, sConn := newMemConnPair()
	defer cConn.Close()
	defer sConn.Close()

	serverSess := NewServerSession(sConn, func(stream *Stream) {
		defer stream.Close()
		_, _ = bufio.Copy(io.Discard, stream)
	}, &padding.DefaultPaddingFactory)
	go serverSess.Run()
	defer serverSess.Close()

	clientSess := NewClientSession(cConn, &padding.DefaultPaddingFactory)
	clientSess.Run()
	defer clientSess.Close()

	stream, err := clientSess.OpenStream()
	if err != nil {
		b.Fatal(err)
	}
	defer stream.Close()

	for i := 0; i < 11; i++ {
		_, _ = stream.Write(make([]byte, 16*1024))
	}

	data := make([]byte, transferSize)
	b.SetBytes(transferSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := bufio.Copy(stream, bytes.NewReader(data))
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSessionSmallWrites(b *testing.B) {
	cConn, sConn := newMemConnPair()
	defer cConn.Close()
	defer sConn.Close()

	serverSess := NewServerSession(sConn, func(stream *Stream) {
		defer stream.Close()
		_, _ = io.Copy(io.Discard, stream)
	}, &padding.DefaultPaddingFactory)
	go serverSess.Run()
	defer serverSess.Close()

	clientSess := NewClientSession(cConn, &padding.DefaultPaddingFactory)
	clientSess.Run()
	defer clientSess.Close()

	stream, err := clientSess.OpenStream()
	if err != nil {
		b.Fatal(err)
	}
	defer stream.Close()

	for i := 0; i < 10; i++ {
		_, _ = stream.Write([]byte("warmup-packet"))
	}

	chunk := make([]byte, 128)
	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := stream.Write(chunk); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSessionMultiplexed(b *testing.B) {
	const numStreams = 16
	const chunkSize = 16 * 1024

	cConn, sConn := newMemConnPair()
	defer cConn.Close()
	defer sConn.Close()

	serverSess := NewServerSession(sConn, func(stream *Stream) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
	}, &padding.DefaultPaddingFactory)
	go serverSess.Run()
	defer serverSess.Close()

	clientSess := NewClientSession(cConn, &padding.DefaultPaddingFactory)
	clientSess.Run()
	defer clientSess.Close()

	streams := make([]*Stream, numStreams)
	for i := 0; i < numStreams; i++ {
		st, err := clientSess.OpenStream()
		if err != nil {
			b.Fatal(err)
		}
		defer st.Close()
		streams[i] = st
	}

	for i := 0; i < 10; i++ {
		_, _ = streams[0].Write([]byte("w"))
		var tmp [1]byte
		_, _ = io.ReadFull(streams[0], tmp[:])
	}

	b.SetBytes(int64(numStreams * chunkSize * 2))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var wg sync.WaitGroup
		wg.Add(numStreams)
		for s := 0; s < numStreams; s++ {
			go func(st *Stream) {
				defer wg.Done()
				var sendBuf [chunkSize]byte
				var recvBuf [chunkSize]byte
				if _, err := st.Write(sendBuf[:]); err != nil {
					b.Error(err)
					return
				}
				if _, err := io.ReadFull(st, recvBuf[:]); err != nil {
					b.Error(err)
					return
				}
			}(streams[s])
		}
		wg.Wait()
	}
}

func BenchmarkClientStreamReuse(b *testing.B) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client := NewClient(ctx, func(ctx context.Context) (net.Conn, error) {
		cConn, sConn := newMemConnPair()
		srv := NewServerSession(sConn, func(stream *Stream) {
			defer stream.Close()
			_ = stream.HandshakeSuccess()
			var buf [16]byte
			n, err := stream.Read(buf[:])
			if err == nil && n > 0 {
				_, _ = stream.Write(buf[:n])
			}
		}, &padding.DefaultPaddingFactory)
		go srv.Run()
		return cConn, nil
	}, &padding.DefaultPaddingFactory, time.Second*30, time.Second*30, 5, false)
	defer client.Close()

	st, err := client.CreateStream(ctx)
	if err != nil {
		b.Fatal(err)
	}
	_, _ = st.Write([]byte("hello"))
	var tmp [5]byte
	_, _ = io.ReadFull(st, tmp[:])
	_ = st.Close()
	time.Sleep(10 * time.Millisecond)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		st, err := client.CreateStream(ctx)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := st.Write([]byte("hello")); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(st, tmp[:]); err != nil {
			b.Fatal(err)
		}
		_ = st.Close()
	}
}

func BenchmarkEndToEndTLS(b *testing.B) {
	tlsCert, err := util.GenerateKeyPair(time.Now, "localhost")
	if err != nil {
		b.Fatal(err)
	}
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{*tlsCert},
	}
	cliTLS := &tls.Config{
		ServerName:         "localhost",
		InsecureSkipVerify: true,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				tc := tls.Server(proxy.NewBufferedConn(raw), srvTLS)
				srv := NewServerSession(tc, func(stream *Stream) {
					defer stream.Close()
					_, _ = bufio.Copy(io.Discard, stream)
				}, &padding.DefaultPaddingFactory)
				srv.Run()
				srv.Close()
			}(c)
		}
	}()

	rawConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer rawConn.Close()
	tc := tls.Client(proxy.NewBufferedConn(rawConn), cliTLS)
	if err := tc.Handshake(); err != nil {
		b.Fatal(err)
	}

	clientSess := NewClientSession(tc, &padding.DefaultPaddingFactory)
	clientSess.Run()
	defer clientSess.Close()

	stream, err := clientSess.OpenStream()
	if err != nil {
		b.Fatal(err)
	}
	defer stream.Close()

	const transferSize = 4 * 1024 * 1024
	data := make([]byte, transferSize)

	for i := 0; i < 10; i++ {
		_, _ = stream.Write(data[:16*1024])
	}

	b.SetBytes(transferSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := bufio.Copy(stream, bytes.NewReader(data)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTLSHandshake(b *testing.B) {
	tlsCert, err := util.GenerateKeyPair(time.Now, "localhost")
	if err != nil {
		b.Fatal(err)
	}
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{*tlsCert},
	}
	cliTLS := &tls.Config{
		ServerName:         "localhost",
		InsecureSkipVerify: true,
		ClientSessionCache: tls.NewLRUClientSessionCache(64),
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				tc := tls.Server(proxy.NewBufferedConn(raw), srvTLS)
				_ = tc.Handshake()
			}(c)
		}
	}()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		raw, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		tc := tls.Client(proxy.NewBufferedConn(raw), cliTLS)
		if err := tc.Handshake(); err != nil {
			raw.Close()
			b.Fatal(err)
		}
		tc.Close()
	}
}

func BenchmarkEndToEndTLSSmallWrites(b *testing.B) {
	tlsCert, err := util.GenerateKeyPair(time.Now, "localhost")
	if err != nil {
		b.Fatal(err)
	}
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{*tlsCert},
	}
	cliTLS := &tls.Config{
		ServerName:         "localhost",
		InsecureSkipVerify: true,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				tc := tls.Server(proxy.NewBufferedConn(raw), srvTLS)
				srv := NewServerSession(tc, func(stream *Stream) {
					defer stream.Close()
					_, _ = bufio.Copy(io.Discard, stream)
				}, &padding.DefaultPaddingFactory)
				srv.Run()
				srv.Close()
			}(c)
		}
	}()

	rawConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer rawConn.Close()
	tc := tls.Client(proxy.NewBufferedConn(rawConn), cliTLS)
	if err := tc.Handshake(); err != nil {
		b.Fatal(err)
	}

	clientSess := NewClientSession(tc, &padding.DefaultPaddingFactory)
	clientSess.Run()
	defer clientSess.Close()

	stream, err := clientSess.OpenStream()
	if err != nil {
		b.Fatal(err)
	}
	defer stream.Close()

	for i := 0; i < 10; i++ {
		_, _ = stream.Write([]byte("warmup-packet"))
	}

	chunk := make([]byte, 128)
	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := stream.Write(chunk); err != nil {
			b.Fatal(err)
		}
	}
}
