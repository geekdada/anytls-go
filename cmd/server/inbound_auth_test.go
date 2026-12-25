package main

import (
	"bytes"
	"crypto/tls"
	"strings"
	"testing"
	"time"
)

// recordingAuthenticator rejects every client and keeps the blobs it was sent.
type recordingAuthenticator struct{ blobs []string }

func (a *recordingAuthenticator) Authenticate(_, authBlob string, _ int64) (string, bool, error) {
	a.blobs = append(a.blobs, authBlob)
	return "", false, nil
}

func TestOnlyAnyTLSPacketsReachAuthenticator(t *testing.T) {
	hash := bytes.Repeat([]byte{0xab}, 32)
	packet := func(tail ...byte) []byte { return append(bytes.Clone(hash), tail...) }
	for name, tc := range map[string]struct {
		packet []byte
		want   int
	}{
		"no padding":        {packet(0, 0), 1},
		"default padding":   {packet(append([]byte{0, 30}, make([]byte, 30)...)...), 1},
		"frames in packet":  {packet(0, 1, 0, 4, 0, 0, 0, 0, 0, 0), 1},
		"hash only":         {packet(), 0},
		"truncated length":  {packet(0), 0},
		"truncated padding": {packet(0, 30, 0), 0},
		"http request":      {[]byte("GET / HTTP/1.1\r\nHost: 192.0.2.168:1443\r\nUser-Agent: Mozilla/5.0\r\n\r\n"), 0},
		"pulsar connect":    {[]byte("\x00\x00\x00\x24\x00\x00\x00\x20\x08\x02\x12\x1c\x0a\x18Pulsar-Client-Go-v0.10.0"), 0},
	} {
		t.Run(name, func(t *testing.T) {
			authenticator := &recordingAuthenticator{}
			s := testServer(t, "pw")
			s.auth = authenticator
			clientConn, done := serve(t, s)
			conn := tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true})
			if _, err := conn.Write(tc.packet); err != nil {
				t.Fatal(err)
			}
			// The server's close_notify needs a reader on the unbuffered pipe.
			go func() { _, _ = conn.Read(make([]byte, 1)) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("handler did not return")
			}
			if len(authenticator.blobs) != tc.want {
				t.Fatalf("authenticator calls = %d, want %d", len(authenticator.blobs), tc.want)
			}
			if tc.want == 1 && authenticator.blobs[0] != strings.Repeat("ab", 32) {
				t.Fatalf("auth blob = %s", authenticator.blobs[0])
			}
		})
	}
}
