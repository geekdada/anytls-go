package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"anytls/stats"

	M "github.com/sagernet/sing/common/metadata"
)

func TestStallGuardKeepsSlowTarget(t *testing.T) {
	conn, target := net.Pipe()
	defer conn.Close()
	defer target.Close()
	const timeout = 200 * time.Millisecond
	want := []byte("slow target")
	got := make(chan []byte, 1)
	go func() {
		var received []byte
		for len(received) < len(want) {
			time.Sleep(timeout / 4)
			b := make([]byte, 1)
			if _, err := target.Read(b); err != nil {
				break
			}
			received = append(received, b...)
		}
		got <- received
	}()

	// The whole write takes well over one timeout.
	n, err := stallGuard{conn: conn, timeout: timeout}.Write(want)
	if err != nil || n != len(want) {
		t.Fatalf("Write = %d, %v, want %d bytes", n, err, len(want))
	}
	if received := <-got; !bytes.Equal(received, want) {
		t.Fatalf("target received %q, want %q", received, want)
	}
}

func TestStallGuardFailsSilentTarget(t *testing.T) {
	conn, target := net.Pipe()
	defer conn.Close()
	defer target.Close()
	_, err := stallGuard{conn: conn, timeout: 20 * time.Millisecond}.Write([]byte("x"))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Write error = %v, want a deadline error", err)
	}
}

func TestBlockedTargetDoesNotStallOtherStreams(t *testing.T) {
	shortenTargetWriteTimeout(t, 200*time.Millisecond)
	registry := stats.NewRegistry()
	conn := openStream(t, registry, blockedTarget(t), nil, newOutboundPolicy(nil, nil, false, nil))
	var request bytes.Buffer
	if err := M.SocksaddrSerializer.WriteAddrPort(&request, tcpEcho(t)); err != nil {
		t.Fatal(err)
	}
	request.WriteString("ping")
	go func() {
		floodOpenStream(conn, registry)
		_, _ = conn.Write(append(frameBytes(1, 2, nil), frameBytes(2, 2, request.Bytes())...))
	}()

	if got := readPSH(t, conn, 2); string(got) != "ping" {
		t.Fatalf("echo on the second stream = %q, want ping", got)
	}
}

func TestBlockedTargetDoesNotHideDisconnect(t *testing.T) {
	shortenTargetWriteTimeout(t, 500*time.Millisecond)
	registry := stats.NewRegistry()
	conn := openStream(t, registry, blockedTarget(t), nil, newOutboundPolicy(nil, nil, false, nil))
	go func() { _, _ = io.Copy(io.Discard, conn) }()
	flooded := make(chan struct{})
	go func() {
		defer close(flooded)
		floodOpenStream(conn, registry)
	}()
	select {
	case <-flooded:
		t.Fatal("the flood ended early, so the target never blocked the session")
	case <-time.After(250 * time.Millisecond):
	}
	conn.(interface{ NetConn() net.Conn }).NetConn().Close()

	deadline := time.Now().Add(5 * time.Second)
	for len(registry.Online()) != 0 || len(registry.DumpStreams()) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("after disconnect: online = %v, streams = %d, want none", registry.Online(), len(registry.DumpStreams()))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func shortenTargetWriteTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := targetWriteTimeout
	targetWriteTimeout = d
	t.Cleanup(func() { targetWriteTimeout = old })
}

// floodOpenStream waits until stream 1 is open, because openStream sends its
// frames in the background. It then uploads more data than the kernel and
// stream buffers hold.
func floodOpenStream(conn net.Conn, registry *stats.Registry) {
	for len(registry.DumpStreams()) == 0 {
		time.Sleep(time.Millisecond)
	}
	frame := frameBytes(2, 1, make([]byte, 60000))
	for range 400 {
		if _, err := conn.Write(frame); err != nil {
			return
		}
	}
}

// blockedTarget accepts connections and never reads from them.
func blockedTarget(t *testing.T) M.Socksaddr {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	t.Cleanup(func() {
		close(stop)
		l.Close()
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				<-stop
				c.Close()
			}()
		}
	}()
	return M.SocksaddrFromNet(l.Addr())
}
