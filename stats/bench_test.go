package stats

import "testing"

func BenchmarkStreamStatsAddTxRx(b *testing.B) {
	r := NewRegistry()
	st := r.TraceStream("alice", 1, 1)
	defer r.UntraceStream(st)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		st.AddTx(16384)
		st.AddRx(16384)
	}
}
