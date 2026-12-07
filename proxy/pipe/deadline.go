package pipe

import (
	"sync"
	"sync/atomic"
	"time"
)

// PipeDeadline is an abstraction for handling timeouts.
type PipeDeadline struct {
	mu        sync.Mutex // Guards timer and cancel mutations
	timer     *time.Timer
	cancel    chan struct{}
	cancelPtr atomic.Pointer[chan struct{}]
	active    atomic.Bool
}

func MakePipeDeadline() PipeDeadline {
	return PipeDeadline{}
}

// HasDeadline reports whether a non-zero deadline is currently configured.
// Lock-free fast path so callers can skip channel selects when no deadline is set.
func (d *PipeDeadline) HasDeadline() bool {
	return d.active.Load()
}

// Set sets the point in time when the deadline will time out.
// A timeout event is signaled by closing the channel returned by waiter.
// Once a timeout has occurred, the deadline can be refreshed by specifying a
// t value in the future.
//
// A zero value for t prevents timeout.
func (d *PipeDeadline) Set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel // Wait for the timer callback to finish and close cancel
	}
	d.timer = nil

	closed := d.cancel != nil && isClosedChan(d.cancel)

	// Time is zero, then there is no deadline.
	if t.IsZero() {
		d.active.Store(false)
		if closed {
			ch := make(chan struct{})
			d.cancel = ch
			d.cancelPtr.Store(&ch)
		}
		return
	}

	// Time in the future, setup a timer to cancel in the future.
	if dur := time.Until(t); dur > 0 {
		if d.cancel == nil || closed {
			ch := make(chan struct{})
			d.cancel = ch
			d.cancelPtr.Store(&ch)
		}
		ch := d.cancel
		d.active.Store(true)
		d.timer = time.AfterFunc(dur, func() {
			close(ch)
		})
		return
	}

	// Time in the past, so close immediately.
	if d.cancel == nil {
		ch := make(chan struct{})
		close(ch)
		d.cancel = ch
		d.cancelPtr.Store(&ch)
	} else if !closed {
		close(d.cancel)
	}
	d.active.Store(true)
}

// Wait returns a channel that is closed when the deadline is exceeded.
func (d *PipeDeadline) Wait() chan struct{} {
	if p := d.cancelPtr.Load(); p != nil {
		return *p
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cancel == nil {
		ch := make(chan struct{})
		d.cancel = ch
		d.cancelPtr.Store(&ch)
	}
	return d.cancel
}

func isClosedChan(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}
