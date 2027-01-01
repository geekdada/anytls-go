package main

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"anytls/proxy/padding"
	"anytls/proxy/session"

	M "github.com/sagernet/sing/common/metadata"
)

func TestRemoteFINClosesLocalConn(t *testing.T) {
	client := newPipeClient(t, func(stream *session.Stream) {
		defer stream.Close()
		if _, err := M.SocksaddrSerializer.ReadAddrPort(stream); err != nil {
			return
		}
		_, _ = io.WriteString(stream, "bye")
	})
	app, local := tcpPair(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = client.NewConnection(context.Background(), local, M.Metadata{Destination: M.ParseSocksaddr("192.0.2.1:80")})
	}()

	// The application reads the whole response but keeps its socket open.
	_ = app.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(app)
	if err != nil || string(got) != "bye" {
		t.Fatalf("response = %q, %v, want bye", got, err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handler still running after the remote FIN")
	}
}

// newPipeClient returns a client whose sessions run against an in-memory server
// that hands every stream to onStream.
func newPipeClient(t *testing.T, onStream func(*session.Stream)) *myClient {
	t.Helper()
	oldHash := passwordSha256
	passwordSha256 = make([]byte, 32)
	t.Cleanup(func() { passwordSha256 = oldHash })

	paddingLen := padding.DefaultPaddingFactory.Load().GenerateRecordPayloadSizes(0)[0]
	authLen := int64(len(passwordSha256) + 2 + paddingLen)
	client := NewMyClient(context.Background(), func(context.Context) (net.Conn, error) {
		clientConn, serverConn := net.Pipe()
		go func() {
			if _, err := io.CopyN(io.Discard, serverConn, authLen); err != nil {
				return
			}
			session.NewServerSession(serverConn, onStream, &padding.DefaultPaddingFactory).Run()
		}()
		return clientConn, nil
	}, 0, false)
	t.Cleanup(func() { client.sessionClient.Close() })
	return client
}

func tcpPair(t *testing.T) (dialed, accepted net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if dialed, err = net.Dial("tcp", l.Addr().String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dialed.Close() })
	if accepted, err = l.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { accepted.Close() })
	return dialed, accepted
}
