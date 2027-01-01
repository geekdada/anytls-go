package session

import (
	"bytes"
	"io"
	"net"
	"testing"
	"testing/iotest"
	"time"

	"anytls/proxy/padding"
)

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestIdleStreamReleasesRecvBuffer(t *testing.T) {
	var rb recvBuffer
	rb.init()
	burst := bytes.Repeat([]byte("x"), recvTier2+1)
	if _, err := rb.Write(burst); err != nil {
		t.Fatal(err)
	}

	next := make(chan string, 1)
	go func() {
		_, _ = io.ReadFull(readerFunc(rb.Read), make([]byte, len(burst)))
		p := make([]byte, 16)
		n, _ := rb.Read(p)
		next <- string(p[:n])
	}()
	waitUntil(t, "the blocked reader holds no buffer", func() bool {
		rb.mu.Lock()
		defer rb.mu.Unlock()
		return rb.readWaiting == 1 && rb.bufPtr == nil
	})

	if _, err := rb.Write([]byte("after idle")); err != nil {
		t.Fatal(err)
	}
	if got := <-next; got != "after idle" {
		t.Fatalf("read after idle = %q", got)
	}
}

// One burst must not make every later small message borrow a large buffer.
func TestRecvBufferTierFollowsLastUse(t *testing.T) {
	var rb recvBuffer
	rb.init()
	for _, step := range []struct{ size, wantTier int }{
		{recvTier2 + 1, 3}, // burst
		{10, 3},            // starts at the tier the burst needed
		{10, 0},            // the last use needed only the smallest tier
	} {
		if _, err := rb.Write(make([]byte, step.size)); err != nil {
			t.Fatal(err)
		}
		if rb.bufTier != step.wantTier {
			t.Fatalf("tier for %d bytes = %d, want %d", step.size, rb.bufTier, step.wantTier)
		}
		if _, err := io.ReadFull(readerFunc(rb.Read), make([]byte, step.size)); err != nil {
			t.Fatal(err)
		}
		rb.setReadDeadline(time.Now().Add(time.Millisecond)) // block once, as an idle reader does
		if _, err := rb.Read(make([]byte, 1)); err == nil {
			t.Fatal("read on an empty buffer succeeded")
		}
		rb.setReadDeadline(time.Time{})
	}
}

func TestIdleSessionReleasesWriteBuffers(t *testing.T) {
	conn, peer := net.Pipe()
	defer peer.Close()
	sess := NewServerSession(conn, nil, &padding.DefaultPaddingFactory)
	defer sess.Close()

	payload := bytes.Repeat([]byte("y"), 200*1024)
	for range 2 { // the second round must work after the buffers were released
		if _, err := sess.writeDataFrame(1, payload); err != nil {
			t.Fatal(err)
		}
		frames := int64((len(payload) + maxFramePayload - 1) / maxFramePayload)
		if _, err := io.CopyN(io.Discard, peer, int64(len(payload))+frames*headerOverHeadSize); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, "the sleeping write loop holds no buffers", func() bool {
			sess.writeMu.Lock()
			defer sess.writeMu.Unlock()
			return sess.writeSleeping && sess.writeBuf == nil && sess.flushBuf == nil
		})
	}
}

// oneByteConn delivers one byte per read, so every frame header is split.
type oneByteConn struct {
	net.Conn
	r io.Reader
}

func (c *oneByteConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func TestRecvLoopReassemblesSplitHeaders(t *testing.T) {
	conn, peer := net.Pipe()
	got := make(chan string, 1)
	sess := NewServerSession(&oneByteConn{Conn: conn, r: iotest.OneByteReader(conn)}, func(stream *Stream) {
		defer stream.Close()
		body, _ := io.ReadAll(stream)
		got <- string(body)
	}, &padding.DefaultPaddingFactory)
	go sess.Run()
	defer sess.Close()
	defer peer.Close()
	go func() { _, _ = io.Copy(io.Discard, peer) }()

	writeFrame(t, peer, encodeFrame(cmdSettings, 0, []byte("v=1\npadding-md5="+padding.DefaultPaddingFactory.Load().Md5)))
	writeFrame(t, peer, encodeFrame(cmdSYN, 1, nil))
	writeFrame(t, peer, encodeFrame(cmdPSH, 1, []byte("hello ")))
	writeFrame(t, peer, encodeFrame(cmdPSH, 1, []byte("world")))
	writeFrame(t, peer, encodeFrame(cmdFIN, 1, nil))

	select {
	case body := <-got:
		if body != "hello world" {
			t.Fatalf("stream body = %q, want hello world", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stream never finished")
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }
