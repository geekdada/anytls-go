package proxy

import (
	"bytes"
	"io"
	"math/rand/v2"
	"net"
	"testing"
	"testing/iotest"
	"time"
)

// readerConn serves reads from r.
type readerConn struct {
	net.Conn
	r io.Reader
}

func (c *readerConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func TestBufferedConnReadsEveryByte(t *testing.T) {
	want := make([]byte, 5*connReadBufSize+123)
	for i := range want {
		want[i] = byte(rand.Uint32())
	}
	sources := map[string]func(io.Reader) io.Reader{
		"full reads":     func(r io.Reader) io.Reader { return r },
		"half reads":     iotest.HalfReader,
		"data with EOF":  iotest.DataErrReader,
		"data then fail": iotest.TimeoutReader,
	}
	for name, wrap := range sources {
		t.Run(name, func(t *testing.T) {
			conn := NewBufferedConn(&readerConn{r: wrap(bytes.NewReader(want))})
			var got []byte
			p := make([]byte, 20000)
			for len(got) <= len(want) {
				n, err := conn.Read(p[:1+rand.IntN(len(p))])
				got = append(got, p[:n]...)
				if err == io.EOF {
					break
				}
				if err != nil && err != iotest.ErrTimeout {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("read %d bytes that differ from the %d sent", len(got), len(want))
			}
		})
	}
}

func TestBufferedConnIdleHoldsNoBuffer(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	conn := NewBufferedConn(server)
	defer conn.Close()

	// The first read fills p, so the second one takes a read-ahead buffer.
	go func() { _, _ = client.Write(make([]byte, 3000)) }()
	p := make([]byte, 1000)
	if _, err := io.ReadFull(conn, p); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, p); err != nil {
		t.Fatal(err)
	}
	if conn.rbuf == nil {
		t.Fatal("no read-ahead while data keeps arriving")
	}
	if _, err := io.ReadFull(conn, p); err != nil {
		t.Fatal(err)
	}
	if conn.rbuf != nil {
		t.Fatal("drained connection still holds its read buffer")
	}

	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	if _, err := conn.Read(p); err == nil {
		t.Fatal("read on an idle connection succeeded")
	}
	if conn.rbuf != nil {
		t.Fatal("failed read left a buffer behind")
	}
}
