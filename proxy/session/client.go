package session

import (
	"anytls/proxy/padding"
	"anytls/util"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing/common/atomic"
	"github.com/sirupsen/logrus"
)

var clientDebugSessionPool = os.Getenv("CLIENT_DEBUG_SESSION_POOL") == "1"
var clientStreamCounter atomic.Uint64

type Client struct {
	die       context.Context
	dieCancel context.CancelFunc

	dialOut util.DialOutFunc

	sessionCounter atomic.Uint64

	// idleSessions is kept sorted ascending by Session.seq so popping the
	// newest session (highest seq) is O(1) with zero allocations.
	idleSessions    []*Session
	idleSessionLock sync.Mutex

	sessions     map[uint64]*Session
	sessionsLock sync.Mutex

	padding *atomic.TypedValue[*padding.PaddingFactory]

	idleSessionTimeout time.Duration
	minIdleSession     int
	disableReuse       bool
}

func NewClient(ctx context.Context, dialOut util.DialOutFunc,
	_padding *atomic.TypedValue[*padding.PaddingFactory], idleSessionCheckInterval, idleSessionTimeout time.Duration, minIdleSession int,
	disableReuse bool,
) *Client {
	c := &Client{
		sessions:           make(map[uint64]*Session),
		dialOut:            dialOut,
		padding:            _padding,
		idleSessionTimeout: idleSessionTimeout,
		minIdleSession:     minIdleSession,
		disableReuse:       disableReuse,
	}
	if idleSessionCheckInterval <= time.Second*5 {
		idleSessionCheckInterval = time.Second * 30
	}
	if c.idleSessionTimeout <= time.Second*5 {
		c.idleSessionTimeout = time.Second * 30
	}
	c.die, c.dieCancel = context.WithCancel(ctx)
	if !c.disableReuse {
		util.StartRoutine(c.die, idleSessionCheckInterval, c.idleCleanup)
	}
	return c
}

func (c *Client) CreateStream(ctx context.Context) (net.Conn, error) {
	select {
	case <-c.die.Done():
		return nil, io.ErrClosedPipe
	default:
	}

	var session *Session
	var stream *Stream
	var err error

	if !c.disableReuse {
		session = c.getIdleSession()
	}
	if session == nil {
		session, err = c.createSession(ctx)
		if session != nil && clientDebugSessionPool {
			logrus.Infoln("create session:", session.seq)
		}
	} else {
		if clientDebugSessionPool {
			logrus.Infoln("get session:", session.seq)
		}
	}
	if session == nil {
		return nil, fmt.Errorf("failed to create session: %w", err)
	}
	stream, err = session.OpenStream()
	if err != nil {
		session.Close()
		return nil, fmt.Errorf("failed to create stream: %w", err)
	}

	if clientDebugSessionPool {
		cn := clientStreamCounter.Add(1)
		s := c.sessionCounter.Load()
		logrus.Infoln("cumulative session:", s, "cumulative stream:", cn, "avg:", float64(cn)/float64(s))
	}

	return stream, nil
}

func (c *Client) onClientStreamClose(session *Session, stream *Stream) {
	if !session.IsClosed() {
		if c.disableReuse {
			session.Close()
			return
		}
		if clientDebugSessionPool {
			logrus.Infoln("put session:", session.seq, stream.id)
		}
		select {
		case <-c.die.Done():
			session.Close()
		default:
			c.putIdleSession(session)
		}
	} else if clientDebugSessionPool {
		logrus.Infoln("discard session stream:", session.seq, stream.id)
	}
}

func (c *Client) getIdleSession() (idle *Session) {
	c.idleSessionLock.Lock()
	if n := len(c.idleSessions); n > 0 {
		idle = c.idleSessions[n-1]
		c.idleSessions[n-1] = nil
		c.idleSessions = c.idleSessions[:n-1]
		idle.inIdlePool = false
	}
	c.idleSessionLock.Unlock()
	return
}

func (c *Client) putIdleSession(s *Session) {
	c.idleSessionLock.Lock()
	if !s.IsClosed() {
		s.idleSince = time.Now()
		if !s.inIdlePool {
			s.inIdlePool = true
			// Fast path: s.seq is almost always >= tail (newest session).
			n := len(c.idleSessions)
			if n == 0 || c.idleSessions[n-1].seq < s.seq {
				c.idleSessions = append(c.idleSessions, s)
			} else {
				c.idleSessions = append(c.idleSessions, nil)
				i := n - 1
				for i >= 0 && c.idleSessions[i].seq > s.seq {
					c.idleSessions[i+1] = c.idleSessions[i]
					i--
				}
				c.idleSessions[i+1] = s
			}
		}
	}
	c.idleSessionLock.Unlock()
}

func (c *Client) removeIdleSession(s *Session) {
	c.idleSessionLock.Lock()
	if s.inIdlePool {
		for i := len(c.idleSessions) - 1; i >= 0; i-- {
			if c.idleSessions[i] == s {
				copy(c.idleSessions[i:], c.idleSessions[i+1:])
				c.idleSessions[len(c.idleSessions)-1] = nil
				c.idleSessions = c.idleSessions[:len(c.idleSessions)-1]
				break
			}
		}
		s.inIdlePool = false
	}
	c.idleSessionLock.Unlock()
}

func (c *Client) createSession(ctx context.Context) (*Session, error) {
	underlying, err := c.dialOut(ctx)
	if err != nil {
		return nil, err
	}

	session := NewClientSession(underlying, c.padding)
	session.seq = c.sessionCounter.Add(1)
	session.onStreamClose = func(stream *Stream) {
		c.onClientStreamClose(session, stream)
	}
	session.dieHook = func() {
		if clientDebugSessionPool {
			logrus.Infoln("session died:", session.seq, session.streamId.Load(), session.pktCounter.Load())
		}

		if !c.disableReuse {
			c.removeIdleSession(session)
		}

		c.sessionsLock.Lock()
		delete(c.sessions, session.seq)
		c.sessionsLock.Unlock()
	}

	c.sessionsLock.Lock()
	c.sessions[session.seq] = session
	c.sessionsLock.Unlock()

	session.Run()
	return session, nil
}

func (c *Client) Close() error {
	c.dieCancel()

	c.sessionsLock.Lock()
	sessionToClose := make([]*Session, 0, len(c.sessions))
	for _, session := range c.sessions {
		sessionToClose = append(sessionToClose, session)
	}
	c.sessions = make(map[uint64]*Session)
	c.sessionsLock.Unlock()

	for _, session := range sessionToClose {
		session.Close()
	}

	return nil
}

func (c *Client) idleCleanup() {
	c.idleCleanupExpTime(time.Now().Add(-c.idleSessionTimeout))
}

func (c *Client) idleCleanupExpTime(expTime time.Time) {
	activeCount := 0
	var sessionToClose []*Session

	c.idleSessionLock.Lock()
	// Iterate from newest (end) to oldest (start), preserving newest sessions first.
	keep := c.idleSessions[:0]
	// First scan backwards to mark which sessions to keep vs close.
	// We collect kept sessions in reverse then reverse in-place, or mark via a second pass.
	// Since idleSessions is typically small, mark closed sessions nil in place and compact.
	for i := len(c.idleSessions) - 1; i >= 0; i-- {
		session := c.idleSessions[i]
		if clientDebugSessionPool {
			logrus.Debugln("check session:", session.seq, expTime, session.idleSince)
		}

		if !session.idleSince.Before(expTime) {
			activeCount++
			continue
		}

		if activeCount < c.minIdleSession {
			session.idleSince = time.Now()
			activeCount++
			continue
		}

		session.inIdlePool = false
		sessionToClose = append(sessionToClose, session)
		c.idleSessions[i] = nil
	}
	for _, s := range c.idleSessions {
		if s != nil {
			keep = append(keep, s)
		}
	}
	clear(c.idleSessions[len(keep):])
	c.idleSessions = keep
	c.idleSessionLock.Unlock()

	for _, session := range sessionToClose {
		if clientDebugSessionPool {
			logrus.Infoln("local cleanup session:", session.seq)
		}
		session.Close()
	}
}
