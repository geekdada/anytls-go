package padding

import (
	"testing"
)

func TestDefaultPaddingFactory(t *testing.T) {
	p := DefaultPaddingFactory.Load()
	if p == nil {
		t.Fatal("DefaultPaddingFactory is nil")
	}
	if p.Stop != 8 {
		t.Fatalf("Stop = %d, want 8", p.Stop)
	}
	if got := p.GenerateRecordPayloadSizes(0); len(got) != 1 || got[0] != 30 {
		t.Fatalf("pkt 0 = %v, want [30]", got)
	}
	for i := 0; i < 100; i++ {
		got := p.GenerateRecordPayloadSizes(1)
		if len(got) != 1 || got[0] < 100 || got[0] > 400 {
			t.Fatalf("pkt 1 = %v, want single value in [100,400]", got)
		}
	}
	got2 := p.GenerateRecordPayloadSizes(2)
	if len(got2) != 9 {
		t.Fatalf("pkt 2 len = %d, want 9 (%v)", len(got2), got2)
	}
	if got2[1] != CheckMark || got2[3] != CheckMark || got2[5] != CheckMark || got2[7] != CheckMark {
		t.Fatalf("pkt 2 checkmarks wrong: %v", got2)
	}
	got3 := p.GenerateRecordPayloadSizes(3)
	if len(got3) != 2 || got3[0] != 9 || got3[1] < 500 || got3[1] > 1000 {
		t.Fatalf("pkt 3 = %v", got3)
	}
	if got8 := p.GenerateRecordPayloadSizes(8); len(got8) != 0 {
		t.Fatalf("pkt 8 = %v, want empty", got8)
	}
}

func TestNewPaddingFactoryInvalid(t *testing.T) {
	if p := NewPaddingFactory([]byte("")); p != nil {
		t.Fatal("expected nil for empty scheme")
	}
	if p := NewPaddingFactory([]byte("0=10-20")); p != nil {
		t.Fatal("expected nil for scheme missing stop")
	}
	if p := NewPaddingFactory([]byte("stop=abc")); p != nil {
		t.Fatal("expected nil for non-integer stop")
	}
}

func BenchmarkGenerateRecordPayloadSizes(b *testing.B) {
	p := DefaultPaddingFactory.Load()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for pkt := uint32(0); pkt < p.Stop; pkt++ {
			_ = p.GenerateRecordPayloadSizes(pkt)
		}
	}
}
