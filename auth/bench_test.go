package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func BenchmarkPasswordAuthenticate(b *testing.B) {
	a := NewPasswordAuthenticator("supersecretpassword")
	sum := sha256.Sum256([]byte("supersecretpassword"))
	blob := hex.EncodeToString(sum[:])
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, ok, err := a.Authenticate("127.0.0.1:1234", blob, 0)
		if !ok || err != nil {
			b.Fatal("auth failed")
		}
	}
}
