package session

import (
	"io"
	"os"
	"sync"
	"time"
)

const (
	recvTier0 = 4 * 1024   // 4 KiB
	recvTier1 = 32 * 1024  // 32 KiB
	recvTier2 = 128 * 1024 // 128 KiB
	recvTier3 = 512 * 1024 // 512 KiB (max per-stream buffer)
)

var recvPools = [4]sync.Pool{
	{New: func() any { b := make([]byte, recvTier0); return &b }},
	{New: func() any { b := make([]byte, recvTier1); return &b }},
	{New: func() any { b := make([]byte, recvTier2); return &b }},
	{New: func() any { b := make([]byte, recvTier3); return &b }},
}

func tierForSize(need int) int {
	switch {
	case need <= recvTier0:
		return 0
	case need <= recvTier1:
		return 1
	case need <= recvTier2:
		return 2
	default:
		return 3
	}
}

func getRecvBuf(idx int) *[]byte {
	return recvPools[idx].Get().(*[]byte)
}

func putRecvBuf(bp *[]byte, idx int) {
	if bp == nil {
		return
	}
	recvPools[idx].Put(bp)
}

// recvBuffer is a bounded, adaptive, zero-alloc ring buffer replacing the
// synchronous io.Pipe on Stream's receive path. It uses sync.Cond (zero
// channel allocations) with integrated read-deadline support via time.AfterFunc.
type recvBuffer struct {
	mu           sync.Mutex
	readCond     sync.Cond
	writeCond    sync.Cond
	bufPtr       *[]byte
	buf          []byte
	bufTier      int
	peak         int // most bytes held since buf was taken from the pool
	nextTier     int // smallest tier to take next, see releaseIdleLocked
	r, w, n      int
	writeClosed  bool // remote sent cmdFIN or session closed (buffered bytes remain readable)
	readClosed   bool // local stream closed (discard any further writes, release buf)
	closeErr     error
	readWaiting  int
	writeWaiting int

	// Integrated read deadline (zero allocations unless SetReadDeadline is called)
	deadlineTimer   *time.Timer
	deadlineGen     uint64
	deadlineExpired bool
}

func (rb *recvBuffer) init() {
	rb.readCond.L = &rb.mu
	rb.writeCond.L = &rb.mu
}

func (rb *recvBuffer) setReadDeadline(t time.Time) {
	rb.mu.Lock()
	rb.deadlineGen++
	gen := rb.deadlineGen
	if rb.deadlineTimer != nil {
		rb.deadlineTimer.Stop()
		rb.deadlineTimer = nil
	}
	if t.IsZero() {
		rb.deadlineExpired = false
		rb.mu.Unlock()
		return
	}
	dur := time.Until(t)
	if dur <= 0 {
		rb.deadlineExpired = true
		if rb.readWaiting > 0 {
			rb.readCond.Broadcast()
		}
		rb.mu.Unlock()
		return
	}
	rb.deadlineExpired = false
	rb.deadlineTimer = time.AfterFunc(dur, func() {
		rb.mu.Lock()
		if rb.deadlineGen == gen {
			rb.deadlineExpired = true
			if rb.readWaiting > 0 {
				rb.readCond.Broadcast()
			}
		}
		rb.mu.Unlock()
	})
	rb.mu.Unlock()
}

func (rb *recvBuffer) releaseBufLocked() {
	if rb.bufPtr != nil {
		putRecvBuf(rb.bufPtr, rb.bufTier)
		rb.bufPtr = nil
		rb.buf = nil
		rb.r = 0
		rb.w = 0
		rb.n = 0
	}
}

// releaseIdleLocked returns the drained buffer before the reader blocks, so an
// idle stream holds no memory. The next buffer starts at the tier this one
// needed, because a bulk transfer drains often and regrowing copies every time.
func (rb *recvBuffer) releaseIdleLocked() {
	if rb.bufPtr == nil {
		return
	}
	rb.nextTier = tierForSize(rb.peak)
	rb.releaseBufLocked()
}

func (rb *recvBuffer) takeBufLocked(need int) {
	rb.bufTier = max(tierForSize(need), rb.nextTier)
	rb.bufPtr = getRecvBuf(rb.bufTier)
	rb.buf = *rb.bufPtr
	rb.r, rb.w, rb.n, rb.peak = 0, 0, 0, 0
}

func (rb *recvBuffer) stopTimerLocked() {
	rb.deadlineGen++
	if rb.deadlineTimer != nil {
		rb.deadlineTimer.Stop()
		rb.deadlineTimer = nil
	}
}

// growLocked grows rb.buf to a tier large enough for need bytes (capped at recvTier3).
func (rb *recvBuffer) growLocked(need int) {
	newTier := tierForSize(need)
	newPtr := getRecvBuf(newTier)
	newBuf := *newPtr
	if rb.n > 0 {
		first := len(rb.buf) - rb.r
		if first > rb.n {
			first = rb.n
		}
		copy(newBuf, rb.buf[rb.r:rb.r+first])
		if rb.n > first {
			copy(newBuf[first:], rb.buf[:rb.n-first])
		}
	}
	if rb.bufPtr != nil {
		putRecvBuf(rb.bufPtr, rb.bufTier)
	}
	rb.bufPtr = newPtr
	rb.buf = newBuf
	rb.bufTier = newTier
	rb.r = 0
	rb.w = rb.n
}

// Write appends data into the ring buffer, growing up to recvTier3 before
// applying backpressure. Returns io.ErrClosedPipe if the reader has closed.
func (rb *recvBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	written := 0
	rb.mu.Lock()
	for written < len(p) {
		if rb.readClosed || rb.writeClosed {
			rb.mu.Unlock()
			return written, io.ErrClosedPipe
		}
		rem := len(p) - written
		if rb.buf == nil {
			rb.takeBufLocked(rem)
		} else if len(rb.buf)-rb.n < rem && len(rb.buf) < recvTier3 {
			rb.growLocked(rb.n + rem)
		}

		space := len(rb.buf) - rb.n
		if space == 0 {
			rb.writeWaiting++
			rb.writeCond.Wait()
			rb.writeWaiting--
			continue
		}

		toCopy := rem
		if toCopy > space {
			toCopy = space
		}
		first := len(rb.buf) - rb.w
		if first > toCopy {
			first = toCopy
		}
		copy(rb.buf[rb.w:rb.w+first], p[written:written+first])
		if toCopy > first {
			copy(rb.buf[:toCopy-first], p[written+first:written+toCopy])
		}
		rb.w += toCopy
		if rb.w >= len(rb.buf) {
			rb.w -= len(rb.buf)
		}
		rb.n += toCopy
		rb.peak = max(rb.peak, rb.n)
		written += toCopy
		if rb.readWaiting > 0 {
			rb.readCond.Signal()
		}
	}
	rb.mu.Unlock()
	return written, nil
}

// Read reads up to len(p) bytes from the ring buffer.
func (rb *recvBuffer) Read(p []byte) (int, error) {
	rb.mu.Lock()
	for {
		if rb.deadlineExpired {
			rb.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		if rb.n > 0 {
			toRead := len(p)
			if toRead > rb.n {
				toRead = rb.n
			}
			first := len(rb.buf) - rb.r
			if first > toRead {
				first = toRead
			}
			copy(p[:first], rb.buf[rb.r:rb.r+first])
			if toRead > first {
				copy(p[first:toRead], rb.buf[:toRead-first])
			}
			rb.r += toRead
			if rb.r >= len(rb.buf) {
				rb.r -= len(rb.buf)
			}
			rb.n -= toRead
			if rb.n == 0 {
				rb.r = 0
				rb.w = 0
				if rb.writeClosed {
					rb.releaseBufLocked()
				}
			}
			if rb.writeWaiting > 0 {
				rb.writeCond.Signal()
			}
			rb.mu.Unlock()
			return toRead, nil
		}

		if rb.readClosed {
			err := rb.closeErr
			if err == nil {
				err = io.ErrClosedPipe
			}
			rb.mu.Unlock()
			return 0, err
		}
		if rb.writeClosed {
			rb.releaseBufLocked()
			err := rb.closeErr
			if err == nil {
				err = io.EOF
			}
			rb.mu.Unlock()
			return 0, err
		}

		rb.releaseIdleLocked()
		rb.readWaiting++
		rb.readCond.Wait()
		rb.readWaiting--
	}
}

// closeWrite marks the write side closed (e.g., remote cmdFIN or session close).
// Any already-buffered bytes remain readable until drained.
func (rb *recvBuffer) closeWrite(err error) {
	rb.mu.Lock()
	if !rb.writeClosed {
		rb.writeClosed = true
		if rb.closeErr == nil {
			rb.closeErr = err
		}
		if rb.n == 0 {
			rb.releaseBufLocked()
		}
		if rb.readWaiting > 0 {
			rb.readCond.Broadcast()
		}
		if rb.writeWaiting > 0 {
			rb.writeCond.Broadcast()
		}
	}
	rb.mu.Unlock()
}

// closeRead marks the read side closed (local Stream.Close), releasing buffered memory immediately.
func (rb *recvBuffer) closeRead(err error) {
	rb.mu.Lock()
	if !rb.readClosed {
		rb.readClosed = true
		if rb.closeErr == nil {
			rb.closeErr = err
		}
		rb.stopTimerLocked()
		rb.releaseBufLocked()
		if rb.readWaiting > 0 {
			rb.readCond.Broadcast()
		}
		if rb.writeWaiting > 0 {
			rb.writeCond.Broadcast()
		}
	}
	rb.mu.Unlock()
}
