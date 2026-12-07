package session

import (
	"anytls/proxy/padding"
	"anytls/util"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	singAtomic "github.com/sagernet/sing/common/atomic"
)

// recordingConn records every Write's length and bytes to verify exact padding
// wire framing while forwarding to an underlying net.Conn.
type recordingConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (r *recordingConn) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	r.mu.Lock()
	r.writes = append(r.writes, cp)
	r.mu.Unlock()
	return r.Conn.Write(p)
}

func (r *recordingConn) getWrites() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]byte, len(r.writes))
	copy(out, r.writes)
	return out
}

func TestProtocolPaddingExactness(t *testing.T) {
	// Deterministic padding scheme: stop=3, pkt 1 = 150-150 (leaves room for cmdWaste),
	// pkt 2 = 20-20,c,30-30 (CheckMark stops extra waste packet when payload fits).
	rawScheme := []byte("stop=3\n0=16-16\n1=150-150\n2=20-20,c,30-30")
	pf := padding.NewPaddingFactory(rawScheme)
	if pf == nil {
		t.Fatal("failed to parse scheme")
	}
	var padVal singAtomic.TypedValue[*padding.PaddingFactory]
	padVal.Store(pf)

	cConn, sConn := newMemConnPair()
	defer cConn.Close()
	defer sConn.Close()

	rec := &recordingConn{Conn: cConn}

	received := make(chan []byte, 4)
	srv := NewServerSession(sConn, func(stream *Stream) {
		defer stream.Close()
		buf := make([]byte, 1024)
		for {
			n, err := stream.Read(buf)
			if n > 0 {
				received <- append([]byte(nil), buf[:n]...)
			}
			if err != nil {
				return
			}
		}
	}, &padVal)
	go srv.Run()
	defer srv.Close()

	cli := NewClientSession(rec, &padVal)
	cli.Run()
	defer cli.Close()

	st, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// pkt 1: cmdSettings + cmdSYN + cmdPSH("addr") should be flushed together and padded to 150 bytes
	if _, err := st.Write([]byte("addr")); err != nil {
		t.Fatal(err)
	}
	// pkt 2: payload of 10 bytes (frame = 17 bytes < 20, 20-17-7 < 0 so writes 17 bytes),
	// then hits CheckMark 'c' with 0 remaining payload and stops (no 30-byte waste packet!)
	if _, err := st.Write([]byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	// pkt 3 (>= stop): raw frame, switches to fast path
	if _, err := st.Write([]byte("after-stop")); err != nil {
		t.Fatal(err)
	}

	// Verify server received all data intact despite padding and cmdWaste
	var all []byte
	deadline := time.After(2 * time.Second)
	for len(all) < len("addr")+len("0123456789")+len("after-stop") {
		select {
		case chunk := <-received:
			all = append(all, chunk...)
		case <-deadline:
			t.Fatalf("timed out waiting for data, got %q", all)
		}
	}
	if string(all) != "addr0123456789after-stop" {
		t.Fatalf("received = %q, want %q", all, "addr0123456789after-stop")
	}

	writes := rec.getWrites()
	if len(writes) < 2 {
		t.Fatalf("expected at least 2 padded writes, got %d", len(writes))
	}
	if len(writes[0]) != 150 {
		t.Fatalf("pkt 1 wire len = %d, want 150", len(writes[0]))
	}
	// Verify pkt 1 starts with cmdSettings
	if writes[0][0] != cmdSettings {
		t.Fatalf("pkt 1 first cmd = %d, want cmdSettings(%d)", writes[0][0], cmdSettings)
	}
	if len(writes[1]) != 17 {
		t.Fatalf("pkt 2 wire len = %d, want 17", len(writes[1]))
	}
}

// TestUnmodifiedRawV1ClientCompat simulates an unmodified third-party AnyTLS v1
// client speaking raw wire frames directly to our optimized server.
func TestUnmodifiedRawV1ClientCompat(t *testing.T) {
	cConn, sConn := newMemConnPair()
	defer cConn.Close()
	defer sConn.Close()

	srv := NewServerSession(sConn, func(stream *Stream) {
		defer stream.Close()
		_ = stream.HandshakeSuccess() // must NOT send cmdSYNACK to v1 client
		buf := make([]byte, 1024)
		n, err := stream.Read(buf)
		if err == nil && n > 0 {
			_, _ = stream.Write(buf[:n])
		}
	}, &padding.DefaultPaddingFactory)
	go srv.Run()
	defer srv.Close()

	// Send v1 cmdSettings (matching md5 so no cmdUpdatePaddingScheme), cmdSYN(1), cmdPSH(1, "hello-v1")
	writeRaw := func(cmd byte, sid uint32, data []byte) {
		hdr := make([]byte, 7+len(data))
		hdr[0] = cmd
		binary.BigEndian.PutUint32(hdr[1:5], sid)
		binary.BigEndian.PutUint16(hdr[5:7], uint16(len(data)))
		copy(hdr[7:], data)
		if _, err := cConn.Write(hdr); err != nil {
			t.Fatal(err)
		}
	}

	writeRaw(cmdSettings, 0, []byte("v=1\nclient=legacy-client/1.0\npadding-md5="+padding.DefaultPaddingFactory.Load().Md5))
	writeRaw(cmdSYN, 1, nil)
	writeRaw(cmdPSH, 1, []byte("hello-v1"))

	// First frame back from server MUST be cmdPSH (NOT cmdServerSettings, NOT cmdSYNACK!)
	var hdr rawHeader
	if _, err := io.ReadFull(cConn, hdr[:]); err != nil {
		t.Fatal(err)
	}
	if hdr.Cmd() != cmdPSH || hdr.StreamID() != 1 {
		t.Fatalf("v1 client received unexpected cmd=%d sid=%d (v2 frames must not be sent to v1 clients)", hdr.Cmd(), hdr.StreamID())
	}
	body := make([]byte, hdr.Length())
	if _, err := io.ReadFull(cConn, body); err != nil {
		t.Fatal(err)
	}
	if string(body) != "hello-v1" {
		t.Fatalf("body = %q, want hello-v1", body)
	}
	// Next frame must be cmdFIN(1)
	if _, err := io.ReadFull(cConn, hdr[:]); err != nil {
		t.Fatal(err)
	}
	if hdr.Cmd() != cmdFIN || hdr.StreamID() != 1 {
		t.Fatalf("expected cmdFIN(1), got cmd=%d sid=%d", hdr.Cmd(), hdr.StreamID())
	}
}

// TestUnmodifiedRawV2ClientCompat simulates an unmodified third-party AnyTLS v2
// client (including padding-md5 mismatch -> cmdUpdatePaddingScheme, cmdWaste,
// cmdSYNACK, and session reuse across multiple streams).
func TestUnmodifiedRawV2ClientCompat(t *testing.T) {
	cConn, sConn := newMemConnPair()
	defer cConn.Close()
	defer sConn.Close()

	srv := NewServerSession(sConn, func(stream *Stream) {
		defer stream.Close()
		_ = stream.HandshakeSuccess()
		buf := make([]byte, 1024)
		n, err := stream.Read(buf)
		if err == nil && n > 0 {
			_, _ = stream.Write(buf[:n])
		}
	}, &padding.DefaultPaddingFactory)
	go srv.Run()
	defer srv.Close()

	writeRaw := func(cmd byte, sid uint32, data []byte) {
		hdr := make([]byte, 7+len(data))
		hdr[0] = cmd
		binary.BigEndian.PutUint32(hdr[1:5], sid)
		binary.BigEndian.PutUint16(hdr[5:7], uint16(len(data)))
		copy(hdr[7:], data)
		if _, err := cConn.Write(hdr); err != nil {
			t.Fatal(err)
		}
	}
	readRaw := func() (byte, uint32, []byte) {
		var hdr rawHeader
		if _, err := io.ReadFull(cConn, hdr[:]); err != nil {
			t.Fatal(err)
		}
		var body []byte
		if hdr.Length() > 0 {
			body = make([]byte, hdr.Length())
			if _, err := io.ReadFull(cConn, body); err != nil {
				t.Fatal(err)
			}
		}
		return hdr.Cmd(), hdr.StreamID(), body
	}

	// Send v2 cmdSettings with stale padding-md5 + cmdWaste + cmdSYN(1) + cmdPSH(1, "req1")
	writeRaw(cmdSettings, 0, []byte("v=2\nclient=third-party/2.0\npadding-md5=00000000000000000000000000000000"))
	writeRaw(cmdWaste, 0, make([]byte, 64))
	writeRaw(cmdSYN, 1, nil)
	writeRaw(cmdPSH, 1, []byte("req1"))

	gotUpdate := false
	gotServerSettings := false
	gotSynAck := false
	gotPayload := false
	gotFin := false
	for !gotFin {
		cmd, sid, body := readRaw()
		switch cmd {
		case cmdUpdatePaddingScheme:
			if !bytes.Equal(body, padding.DefaultPaddingFactory.Load().RawScheme) {
				t.Fatal("unexpected padding scheme update body")
			}
			gotUpdate = true
		case cmdServerSettings:
			if string(body) != "v=2" {
				t.Fatalf("server settings = %q, want v=2", body)
			}
			gotServerSettings = true
		case cmdSYNACK:
			if sid != 1 || len(body) != 0 {
				t.Fatalf("unexpected SYNACK sid=%d body=%q", sid, body)
			}
			gotSynAck = true
		case cmdPSH:
			if sid != 1 || string(body) != "req1" {
				t.Fatalf("unexpected PSH sid=%d body=%q", sid, body)
			}
			gotPayload = true
		case cmdFIN:
			if sid != 1 {
				t.Fatalf("unexpected FIN sid=%d", sid)
			}
			gotFin = true
		default:
			t.Fatalf("unexpected cmd=%d", cmd)
		}
	}
	if !gotUpdate || !gotServerSettings || !gotSynAck || !gotPayload {
		t.Fatalf("missing expected v2 frames: update=%v settings=%v synack=%v payload=%v",
			gotUpdate, gotServerSettings, gotSynAck, gotPayload)
	}

	// Reuse same session for stream 2!
	writeRaw(cmdSYN, 2, nil)
	writeRaw(cmdPSH, 2, []byte("req2"))
	gotSynAck2, gotPayload2, gotFin2 := false, false, false
	for !gotFin2 {
		cmd, sid, body := readRaw()
		switch cmd {
		case cmdSYNACK:
			if sid != 2 {
				t.Fatalf("synack sid=%d want 2", sid)
			}
			gotSynAck2 = true
		case cmdPSH:
			if sid != 2 || string(body) != "req2" {
				t.Fatalf("psh sid=%d body=%q", sid, body)
			}
			gotPayload2 = true
		case cmdFIN:
			if sid != 2 {
				t.Fatalf("fin sid=%d", sid)
			}
			gotFin2 = true
		}
	}
	if !gotSynAck2 || !gotPayload2 {
		t.Fatalf("stream 2 reuse incomplete: synack=%v payload=%v", gotSynAck2, gotPayload2)
	}
}

func TestProtocolAlertOnSynBeforeSettings(t *testing.T) {
	cConn, sConn := newMemConnPair()
	defer cConn.Close()
	defer sConn.Close()

	srvDone := make(chan struct{})
	srv := NewServerSession(sConn, func(stream *Stream) {
		stream.Close()
	}, &padding.DefaultPaddingFactory)
	go func() {
		srv.Run()
		close(srvDone)
	}()
	defer srv.Close()

	// Manually write cmdSYN without cmdSettings
	var syn [headerOverHeadSize]byte
	syn[0] = cmdSYN
	binary.BigEndian.PutUint32(syn[1:5], 1)
	binary.BigEndian.PutUint16(syn[5:7], 0)
	if _, err := cConn.Write(syn[:]); err != nil {
		t.Fatal(err)
	}

	// Server MUST send cmdAlert before closing
	var hdr rawHeader
	if _, err := io.ReadFull(cConn, hdr[:]); err != nil {
		t.Fatalf("expected cmdAlert header, got err: %v", err)
	}
	if hdr.Cmd() != cmdAlert {
		t.Fatalf("cmd = %d, want cmdAlert(%d)", hdr.Cmd(), cmdAlert)
	}
	msg := make([]byte, hdr.Length())
	if _, err := io.ReadFull(cConn, msg); err != nil {
		t.Fatalf("read alert body: %v", err)
	}
	if !bytes.Contains(msg, []byte("settings")) {
		t.Fatalf("unexpected alert msg: %q", msg)
	}

	select {
	case <-srvDone:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not close session after alert")
	}
}

func TestProtocolHeartRequestResponse(t *testing.T) {
	cConn, sConn := newMemConnPair()
	defer cConn.Close()
	defer sConn.Close()

	srv := NewServerSession(sConn, func(stream *Stream) { stream.Close() }, &padding.DefaultPaddingFactory)
	go srv.Run()
	defer srv.Close()

	// Send cmdSettings then cmdHeartRequest(sid=42)
	settings := util.StringMap{"v": "2", "client": "test", "padding-md5": padding.DefaultPaddingFactory.Load().Md5}.ToBytes()
	var frameBuf []byte
	frameBuf = appendFrame(frameBuf, cmdSettings, 0, settings)
	frameBuf = appendFrame(frameBuf, cmdHeartRequest, 42, nil)
	if _, err := cConn.Write(frameBuf); err != nil {
		t.Fatal(err)
	}

	// Read frames until we see cmdHeartResponse(sid=42) (server also sends cmdServerSettings)
	gotHeart := false
	gotServerSettings := false
	for !gotHeart || !gotServerSettings {
		var hdr rawHeader
		if _, err := io.ReadFull(cConn, hdr[:]); err != nil {
			t.Fatalf("ReadFull hdr: %v", err)
		}
		if hdr.Length() > 0 {
			body := make([]byte, hdr.Length())
			if _, err := io.ReadFull(cConn, body); err != nil {
				t.Fatalf("ReadFull body: %v", err)
			}
		}
		switch hdr.Cmd() {
		case cmdServerSettings:
			gotServerSettings = true
		case cmdHeartResponse:
			if hdr.StreamID() != 42 {
				t.Fatalf("heart response sid = %d, want 42", hdr.StreamID())
			}
			gotHeart = true
		}
	}
}

func TestMultiplexedNoHeadOfLineBlocking(t *testing.T) {
	cConn, sConn := newMemConnPair()
	defer cConn.Close()
	defer sConn.Close()

	srv := NewServerSession(sConn, func(stream *Stream) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
	}, &padding.DefaultPaddingFactory)
	go srv.Run()
	defer srv.Close()

	cli := NewClientSession(cConn, &padding.DefaultPaddingFactory)
	cli.Run()
	defer cli.Close()

	// Stream 1: slow/unread stream — write 64KB and DO NOT read it yet!
	slowStream, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer slowStream.Close()

	slowData := bytes.Repeat([]byte("S"), 64*1024)
	if _, err := slowStream.Write(slowData); err != nil {
		t.Fatal(err)
	}

	// Give server a moment to echo slowData back into slowStream's recvBuffer.
	time.Sleep(10 * time.Millisecond)

	// Streams 2..5: fast streams must complete immediately without being blocked by slowStream!
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st, err := cli.OpenStream()
			if err != nil {
				t.Errorf("OpenStream %d: %v", idx, err)
				return
			}
			defer st.Close()

			payload := bytes.Repeat([]byte{byte('A' + idx)}, 32*1024)
			wantHash := sha256.Sum256(payload)
			go func() {
				_, _ = st.Write(payload)
			}()
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(st, got); err != nil {
				t.Errorf("ReadFull %d: %v", idx, err)
				return
			}
			if sha256.Sum256(got) != wantHash {
				t.Errorf("hash mismatch on stream %d", idx)
			}
		}(i)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("fast streams were head-of-line blocked by unread slowStream!")
	}

	// Finally drain slowStream and verify its data is completely intact
	gotSlow := make([]byte, len(slowData))
	if _, err := io.ReadFull(slowStream, gotSlow); err != nil {
		t.Fatalf("ReadFull slowStream: %v", err)
	}
	if !bytes.Equal(gotSlow, slowData) {
		t.Fatal("slowStream data corrupted")
	}
}

func TestClientPoolLIFOAndMinIdleCleanup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var dials atomic.Int32
	client := NewClient(ctx, func(ctx context.Context) (net.Conn, error) {
		dials.Add(1)
		cConn, sConn := newMemConnPair()
		srv := NewServerSession(sConn, func(stream *Stream) {
			defer stream.Close()
			_, _ = io.Copy(stream, stream)
		}, &padding.DefaultPaddingFactory)
		go srv.Run()
		return cConn, nil
	}, &padding.DefaultPaddingFactory, time.Hour, time.Hour, 2, false)
	defer client.Close()

	// Open 4 concurrent streams -> forces 4 sessions (seq 1, 2, 3, 4)
	streams := make([]net.Conn, 4)
	for i := range streams {
		st, err := client.CreateStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		streams[i] = st
	}
	if dials.Load() != 4 {
		t.Fatalf("dials = %d, want 4", dials.Load())
	}

	// Close in out-of-order sequence: 1, 3, 0, 2 -> all 4 enter idle pool
	for _, idx := range []int{1, 3, 0, 2} {
		_ = streams[idx].Close()
	}

	// Next getIdleSession MUST return highest seq (4)
	top := client.getIdleSession()
	if top == nil || top.seq != 4 {
		t.Fatalf("expected newest seq 4, got %v", top)
	}
	// Put it back
	client.putIdleSession(top)

	// Run cleanup with future expTime: all 4 are expired, minIdleSession=2 must keep seq 4 and seq 3 and close seq 1 and seq 2!
	client.idleCleanupExpTime(time.Now().Add(time.Hour))

	client.idleSessionLock.Lock()
	remaining := len(client.idleSessions)
	seqs := make([]uint64, remaining)
	for i, s := range client.idleSessions {
		seqs[i] = s.seq
	}
	client.idleSessionLock.Unlock()

	if remaining != 2 || seqs[0] != 3 || seqs[1] != 4 {
		t.Fatalf("after cleanup with minIdleSession=2, remaining seqs = %v, want [3 4]", seqs)
	}
}

func TestClientDisableReuse(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var dials atomic.Int32
	client := NewClient(ctx, func(ctx context.Context) (net.Conn, error) {
		dials.Add(1)
		cConn, sConn := newMemConnPair()
		srv := NewServerSession(sConn, func(stream *Stream) {
			defer stream.Close()
			_, _ = io.Copy(stream, stream)
		}, &padding.DefaultPaddingFactory)
		go srv.Run()
		return cConn, nil
	}, &padding.DefaultPaddingFactory, time.Hour, time.Hour, 2, true)
	defer client.Close()

	for i := 0; i < 3; i++ {
		st, err := client.CreateStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = st.Close()
	}
	if dials.Load() != 3 {
		t.Fatalf("disableReuse=true should dial per stream: dials=%d, want 3", dials.Load())
	}
}
