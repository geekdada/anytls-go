package session

import (
	"anytls/proxy/padding"
	"anytls/util"
	"crypto/md5"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"runtime/debug"
	"strconv"
	"sync"
	stdAtomic "sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/atomic"
	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
	"github.com/sirupsen/logrus"
)

var clientDebugPaddingScheme = os.Getenv("CLIENT_DEBUG_PADDING_SCHEME") == "1"

// maxServerStreams caps concurrently open streams per server session. The
// protocol has no flow control, so without a cap one authenticated client can
// open streams until the server runs out of memory.
const maxServerStreams = 1024

// maxFramePayload is the largest payload the 16-bit frame length can carry.
const maxFramePayload = math.MaxUint16

// synAckTimeout is how long a v2 client waits for SYNACK before it closes the
// session as stuck. It is a variable so tests can shorten it.
var synAckTimeout = 3 * time.Second

const (
	sessionReadBufSize = 64*1024 + headerOverHeadSize // fits any max uint16 frame + 7-byte header contiguously
	writeBufInitCap    = 64 * 1024
	writeBufPoolMaxCap = 512*1024 + 65536
	maxWriteBufSize    = 256 * 1024
)

var sessionReadBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, sessionReadBufSize)
		return &b
	},
}

var sessionWriteBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, writeBufInitCap)
		return &b
	},
}

// writeBufHeaderPool recycles the slice headers that carry write buffers in
// sessionWriteBufPool. Without it every putWriteBuf allocates a header.
var writeBufHeaderPool = sync.Pool{
	New: func() any { return new([]byte) },
}

func getWriteBuf() []byte {
	bp := sessionWriteBufPool.Get().(*[]byte)
	b := (*bp)[:0]
	*bp = nil
	writeBufHeaderPool.Put(bp)
	return b
}

func putWriteBuf(b []byte) {
	if b == nil || cap(b) < writeBufInitCap || cap(b) > writeBufPoolMaxCap {
		return
	}
	bp := writeBufHeaderPool.Get().(*[]byte)
	*bp = b[:0]
	sessionWriteBufPool.Put(bp)
}

// corkable is optionally implemented by a buffered TCP wrapper beneath tls.Conn.
type corkable interface {
	Cork()
	Flush() error
}

// Optional conn extensions implemented by limiter.WrapConn; asserted here to
// avoid importing the limiter package from session.
type connWriteRateWaiter interface {
	WaitWrite(n int) error
}

type connUnlimitedWriter interface {
	WriteUnlimited(b []byte) (int, error)
}

func findCorkable(c net.Conn) corkable {
	var cur any = c
	for cur != nil {
		if ck, ok := cur.(corkable); ok {
			return ck
		}
		if tc, ok := cur.(*tls.Conn); ok {
			cur = tc.NetConn()
			continue
		}
		if up, ok := cur.(common.WithUpstream); ok {
			cur = up.Upstream()
			continue
		}
		return nil
	}
	return nil
}

type Session struct {
	conn     net.Conn
	corkConn corkable

	// Write path: writeMu guards buffering/padding state and the async writeBuf.
	// connWriteMu serializes actual writes to s.conn (used by writeLoop and rare syncFlush).
	writeMu        sync.Mutex
	connWriteMu    sync.Mutex
	writeCond      sync.Cond
	writeSpaceCond sync.Cond
	writeBuf       []byte
	flushBuf       []byte
	writeHasCtrl   bool
	writeSleeping  bool
	writeWaiters   int
	writeLoopOn    bool
	writeErr       error

	streams    map[uint32]*Stream
	streamId   atomic.Uint32
	streamLock sync.RWMutex

	dieOnce sync.Once
	dieFlag stdAtomic.Bool
	die     chan struct{}
	dieHook func()

	synDoneLock sync.Mutex
	synTimer    *time.Timer
	synGen      uint64

	// pool
	seq        uint64
	idleSince  time.Time
	inIdlePool bool
	padding    *atomic.TypedValue[*padding.PaddingFactory]

	peerVersion stdAtomic.Uint32

	// client
	isClient      bool
	sendPadding   bool
	buffering     bool
	buffer        []byte
	padScratch    []byte
	pktCounter    atomic.Uint32
	onStreamClose func(*Stream)

	// server
	onNewStream func(stream *Stream)

	// Identity, when non-nil, receives Tx/Rx byte counts from the streams
	// that set Stream.CountIdentity. Set once by the server after
	// authentication; read lock-free from the data path.
	Identity TrafficCounter
}

// TrafficCounter is the subset of *stats.UserStat the session needs.
// Declared here to avoid an import cycle with the stats package.
type TrafficCounter interface {
	AddTx(int64)
	AddRx(int64)
}

func initSession(s *Session) {
	s.die = make(chan struct{})
	s.streams = make(map[uint32]*Stream)
	s.corkConn = findCorkable(s.conn)
	s.writeCond.L = &s.writeMu
	s.writeSpaceCond.L = &s.writeMu
}

func NewClientSession(conn net.Conn, _padding *atomic.TypedValue[*padding.PaddingFactory]) *Session {
	s := &Session{
		conn:        conn,
		isClient:    true,
		sendPadding: true,
		padding:     _padding,
	}
	initSession(s)
	return s
}

func NewServerSession(conn net.Conn, onNewStream func(stream *Stream), _padding *atomic.TypedValue[*padding.PaddingFactory]) *Session {
	s := &Session{
		conn:        conn,
		onNewStream: onNewStream,
		padding:     _padding,
	}
	initSession(s)
	return s
}

func (s *Session) Run() {
	if !s.isClient {
		s.recvLoop()
		return
	}

	settings := util.StringMap{
		"v":           "2",
		"client":      util.ProgramVersionName,
		"padding-md5": s.padding.Load().Md5,
	}
	f := newFrame(cmdSettings, 0)
	f.data = settings.ToBytes()
	s.writeMu.Lock()
	s.buffering = true
	s.writeMu.Unlock()
	s.writeControlFrame(f)

	go s.recvLoop()
}

// IsClosed does a fast lock-free check to see if we have shutdown.
func (s *Session) IsClosed() bool {
	return s.dieFlag.Load()
}

// Close is used to close the session and all streams.
func (s *Session) Close() error {
	var once bool
	s.dieOnce.Do(func() {
		s.dieFlag.Store(true)
		_ = s.conn.SetDeadline(time.Now())
		close(s.die)
		once = true
	})
	if once {
		s.synDoneLock.Lock()
		s.synGen++
		if s.synTimer != nil {
			s.synTimer.Stop()
		}
		s.synDoneLock.Unlock()

		s.writeMu.Lock()
		s.writeCond.Broadcast()
		s.writeSpaceCond.Broadcast()
		s.writeMu.Unlock()

		if s.dieHook != nil {
			s.dieHook()
			s.dieHook = nil
		}
		s.streamLock.Lock()
		for _, stream := range s.streams {
			stream.closeSessionClosed()
		}
		s.streams = make(map[uint32]*Stream)
		s.streamLock.Unlock()
		return s.conn.Close()
	}
	return io.ErrClosedPipe
}

// OpenStream is used to create a new stream for CLIENT
func (s *Session) OpenStream() (*Stream, error) {
	if s.IsClosed() {
		return nil, io.ErrClosedPipe
	}

	sid := s.streamId.Add(1)
	stream := newStream(sid, s)

	// Register stream BEFORE sending cmdSYN so an ultra-fast cmdSYNACK/cmdPSH
	// from the peer is never missed.
	s.streamLock.Lock()
	if s.dieFlag.Load() {
		s.streamLock.Unlock()
		return nil, io.ErrClosedPipe
	}
	s.streams[sid] = stream
	s.streamLock.Unlock()

	if sid >= 2 && s.peerVersion.Load() >= 2 {
		s.armSynTimer()
	}

	if _, err := s.writeControlFrame(newFrame(cmdSYN, sid)); err != nil {
		s.streamLock.Lock()
		delete(s.streams, sid)
		s.streamLock.Unlock()
		return nil, err
	}

	s.writeMu.Lock()
	s.buffering = false // proxy Write its SocksAddr to flush the buffer
	s.writeMu.Unlock()

	if s.dieFlag.Load() {
		return nil, io.ErrClosedPipe
	}
	return stream, nil
}

func (s *Session) armSynTimer() {
	s.synDoneLock.Lock()
	s.synGen++
	gen := s.synGen
	if s.synTimer != nil {
		s.synTimer.Stop()
	}
	// The callback captures gen, so every arm needs a new timer. A reused timer
	// would compare against the first generation and never fire again.
	s.synTimer = time.AfterFunc(synAckTimeout, func() {
		s.synDoneLock.Lock()
		match := s.synGen == gen
		s.synDoneLock.Unlock()
		if match {
			s.Close()
		}
	})
	s.synDoneLock.Unlock()
}

func (s *Session) disarmSynTimer() {
	s.synDoneLock.Lock()
	s.synGen++
	if s.synTimer != nil {
		s.synTimer.Stop()
	}
	s.synDoneLock.Unlock()
}

func (s *Session) recvLoop() error {
	defer func() {
		if r := recover(); r != nil {
			logrus.Errorln("[BUG]", r, string(debug.Stack()))
		}
	}()
	defer s.Close()

	// Unwrap sing's CachedConn once so the hot loop reads directly from tls.Conn
	// (only when s.conn itself is a CachedReader, never bypassing limiter.WrapConn).
	var readConn io.Reader = s.conn
	bp := sessionReadBufPool.Get().(*[]byte)
	readBuf := *bp
	defer func() {
		if bp != nil {
			sessionReadBufPool.Put(bp)
		}
	}()

	var r, w int
	if cr, ok := s.conn.(N.CachedReader); ok {
		if cached := cr.ReadCached(); cached != nil {
			if !cached.IsEmpty() {
				if cached.Len() <= len(readBuf) {
					w = copy(readBuf, cached.Bytes())
				} else {
					readBuf = append([]byte(nil), cached.Bytes()...)
					w = len(readBuf)
				}
			}
			cached.Release()
		}
		if up, ok := s.conn.(common.WithUpstream); ok {
			if uc, ok := up.Upstream().(net.Conn); ok {
				readConn = uc
			}
		}
	}

	ensure := func(need int) error {
		if w-r >= need {
			return nil
		}
		if len(readBuf)-r < need {
			rem := w - r
			if rem > 0 {
				copy(readBuf, readBuf[r:w])
			}
			r = 0
			w = rem
			if len(readBuf) < need {
				grown := make([]byte, need)
				copy(grown, readBuf[:w])
				readBuf = grown
			}
		}
		for w-r < need {
			n, err := readConn.Read(readBuf[w:])
			if n > 0 {
				w += n
			}
			if err != nil {
				if w-r >= need {
					return nil
				}
				return err
			}
		}
		return nil
	}

	// waitData blocks for the next bytes with only a header-sized buffer, so an
	// idle session does not hold a pooled one. Call it only when readBuf is
	// drained.
	idleBuf := make([]byte, headerOverHeadSize)
	waitData := func() error {
		sessionReadBufPool.Put(bp)
		bp = nil // a panic in Read must not return the buffer twice
		n, err := readConn.Read(idleBuf)
		bp = sessionReadBufPool.Get().(*[]byte)
		readBuf = *bp
		r, w = 0, copy(readBuf, idleBuf[:n])
		if n == headerOverHeadSize {
			return nil
		}
		return err
	}

	var receivedSettingsFromClient bool
	var lastSID uint32
	var lastStream *Stream

	for {
		if s.dieFlag.Load() {
			return io.ErrClosedPipe
		}
		if r == w {
			if err := waitData(); err != nil {
				return err
			}
		}
		if w-r < headerOverHeadSize {
			if err := ensure(headerOverHeadSize); err != nil {
				return err
			}
		}
		cmd := readBuf[r]
		sid := binary.BigEndian.Uint32(readBuf[r+1:])
		length := int(binary.BigEndian.Uint16(readBuf[r+5:]))
		r += headerOverHeadSize

		switch cmd {
		case cmdPSH:
			if length > 0 {
				if w-r < length {
					if err := ensure(length); err != nil {
						return err
					}
				}
				payload := readBuf[r : r+length]
				r += length

				var stream *Stream
				if sid == lastSID && lastStream != nil {
					stream = lastStream
				} else {
					s.streamLock.RLock()
					stream = s.streams[sid]
					s.streamLock.RUnlock()
					if stream != nil {
						lastSID = sid
						lastStream = stream
					}
				}
				if stream != nil {
					_, _ = stream.rb.Write(payload)
				}
			}
		case cmdSYN: // should be server only
			if !s.isClient && !receivedSettingsFromClient {
				f := newFrame(cmdAlert, 0)
				f.data = []byte("client did not send its settings")
				s.writeControlFrameSync(f)
				return nil
			}
			if !s.acceptStream(sid) {
				if err := s.refuseStream(sid); err != nil {
					return err
				}
			}
		case cmdSYNACK: // should be client only
			s.disarmSynTimer()
			if length > 0 {
				if w-r < length {
					if err := ensure(length); err != nil {
						return err
					}
				}
				msg := string(readBuf[r : r+length])
				r += length
				s.streamLock.RLock()
				stream, ok := s.streams[sid]
				s.streamLock.RUnlock()
				if ok {
					stream.closeWithError(fmt.Errorf("remote: %s", msg))
				}
			}
		case cmdFIN:
			if sid == lastSID {
				lastStream = nil
			}
			s.streamLock.Lock()
			stream, ok := s.streams[sid]
			delete(s.streams, sid)
			s.streamLock.Unlock()
			if ok {
				stream.closeLocally()
			}
		case cmdWaste:
			if length > 0 {
				if w-r < length {
					if err := ensure(length); err != nil {
						return err
					}
				}
				r += length
			}
		case cmdSettings:
			if length > 0 {
				if w-r < length {
					if err := ensure(length); err != nil {
						return err
					}
				}
				payload := readBuf[r : r+length]
				r += length
				if !s.isClient {
					receivedSettingsFromClient = true
					m := util.StringMapFromBytes(payload)
					paddingF := s.padding.Load()
					if m["padding-md5"] != paddingF.Md5 {
						f := newFrame(cmdUpdatePaddingScheme, 0)
						f.data = paddingF.RawScheme
						if _, err := s.writeControlFrame(f); err != nil {
							return err
						}
					}
					// check client's version
					if v, err := strconv.Atoi(m["v"]); err == nil && v >= 2 {
						s.peerVersion.Store(uint32(v))
						// send cmdServerSettings
						f := newFrame(cmdServerSettings, 0)
						f.data = util.StringMap{
							"v": "2",
						}.ToBytes()
						if _, err := s.writeControlFrame(f); err != nil {
							return err
						}
					}
				}
			}
		case cmdAlert:
			if length > 0 {
				if w-r < length {
					if err := ensure(length); err != nil {
						return err
					}
				}
				if s.isClient {
					logrus.Errorln("[Alert from server]", string(readBuf[r:r+length]))
				}
				r += length
				return nil
			}
		case cmdUpdatePaddingScheme:
			if length > 0 {
				if w-r < length {
					if err := ensure(length); err != nil {
						return err
					}
				}
				// `rawScheme` must own its copy since readBuf is reused.
				rawScheme := make([]byte, length)
				copy(rawScheme, readBuf[r:r+length])
				r += length
				if s.isClient && !clientDebugPaddingScheme {
					if padding.UpdatePaddingScheme(rawScheme) {
						logrus.Infof("[Update padding succeed] %x\n", md5.Sum(rawScheme))
					} else {
						logrus.Warnf("[Update padding failed] %x\n", md5.Sum(rawScheme))
					}
				}
			}
		case cmdHeartRequest:
			if _, err := s.writeControlFrame(newFrame(cmdHeartResponse, sid)); err != nil {
				return err
			}
		case cmdHeartResponse:
			// Active keepalive checking is not implemented yet
		case cmdServerSettings:
			if length > 0 {
				if w-r < length {
					if err := ensure(length); err != nil {
						return err
					}
				}
				payload := readBuf[r : r+length]
				r += length
				if s.isClient {
					m := util.StringMapFromBytes(payload)
					if v, err := strconv.Atoi(m["v"]); err == nil && v >= 0 {
						s.peerVersion.Store(uint32(v))
					}
				}
			}
		default:
			// Unknown command (cannot carry data per spec)
		}
	}
}

// acceptStream registers a stream for a SYN and starts its handler. It returns
// false when the session already has maxServerStreams open streams. A SYN for
// a stream that is already open is ignored.
func (s *Session) acceptStream(sid uint32) bool {
	s.streamLock.Lock()
	defer s.streamLock.Unlock()
	if _, ok := s.streams[sid]; ok {
		return true
	}
	if !s.isClient && len(s.streams) >= maxServerStreams {
		return false
	}
	stream := newStream(sid, s)
	s.streams[sid] = stream
	go dispatchNewStream(s.onNewStream, stream)
	return true
}

// refuseStream tells the client a stream was not opened. A v2 client waits for
// SYNACK and closes the whole session if none arrives, so it gets a SYNACK
// carrying an error. A v1 client gets a FIN.
func (s *Session) refuseStream(sid uint32) error {
	f := newFrame(cmdFIN, sid)
	if s.peerVersion.Load() >= 2 {
		f = newFrame(cmdSYNACK, sid)
		f.data = []byte("too many streams")
	}
	_, err := s.writeControlFrame(f)
	return err
}

func dispatchNewStream(onNewStream func(*Stream), stream *Stream) {
	if onNewStream != nil {
		onNewStream(stream)
	} else {
		stream.Close()
	}
}

func (s *Session) streamClosed(sid uint32) error {
	if s.IsClosed() {
		return io.ErrClosedPipe
	}
	_, err := s.writeControlFrame(newFrame(cmdFIN, sid))
	s.streamLock.Lock()
	delete(s.streams, sid)
	s.streamLock.Unlock()
	return err
}

func appendFrame(dst []byte, cmd byte, sid uint32, data []byte) []byte {
	if len(data) <= maxFramePayload {
		var hdr [headerOverHeadSize]byte
		hdr[0] = cmd
		binary.BigEndian.PutUint32(hdr[1:5], sid)
		binary.BigEndian.PutUint16(hdr[5:7], uint16(len(data)))
		dst = append(dst, hdr[:]...)
		dst = append(dst, data...)
		return dst
	}
	for len(data) > 0 {
		chunk := len(data)
		if chunk > maxFramePayload {
			chunk = maxFramePayload
		}
		var hdr [headerOverHeadSize]byte
		hdr[0] = cmd
		binary.BigEndian.PutUint32(hdr[1:5], sid)
		binary.BigEndian.PutUint16(hdr[5:7], uint16(chunk))
		dst = append(dst, hdr[:]...)
		dst = append(dst, data[:chunk]...)
		data = data[chunk:]
	}
	return dst
}

func (s *Session) writeDataFrame(sid uint32, data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	if err := s.enqueueFrame(cmdPSH, sid, data, false, false); err != nil {
		return 0, err
	}
	return len(data), nil
}

// writeDataBuffer writes a *buf.Buffer owned by the caller, leveraging its
// 7-byte FrontHeadroom when available to avoid extra copies on the padding path.
func (s *Session) writeDataBuffer(sid uint32, buffer *buf.Buffer) (int, error) {
	dataLen := buffer.Len()
	if dataLen == 0 {
		return 0, nil
	}
	if buffer.Start() >= headerOverHeadSize && dataLen <= maxFramePayload {
		hdr := buffer.ExtendHeader(headerOverHeadSize)
		hdr[0] = cmdPSH
		binary.BigEndian.PutUint32(hdr[1:5], sid)
		binary.BigEndian.PutUint16(hdr[5:7], uint16(dataLen))
		if err := s.enqueueRawFrame(buffer.Bytes(), false, false); err != nil {
			return 0, err
		}
		return dataLen, nil
	}
	return s.writeDataFrame(sid, buffer.Bytes())
}

func (s *Session) writeControlFrame(frame frame) (int, error) {
	if err := s.enqueueFrame(frame.cmd, frame.sid, frame.data, true, false); err != nil {
		s.Close()
		return 0, err
	}
	return len(frame.data), nil
}

func (s *Session) writeControlFrameSync(frame frame) (int, error) {
	if err := s.enqueueFrame(frame.cmd, frame.sid, frame.data, true, true); err != nil {
		s.Close()
		return 0, err
	}
	return len(frame.data), nil
}

func (s *Session) enqueueFrame(cmd byte, sid uint32, data []byte, isCtrl, syncFlush bool) error {
	s.writeMu.Lock()
	if s.writeErr != nil {
		err := s.writeErr
		s.writeMu.Unlock()
		return err
	}
	if s.dieFlag.Load() {
		s.writeMu.Unlock()
		return io.ErrClosedPipe
	}

	// Padding / initial buffering phase (client packets 1..stop-1): synchronous
	// exact packet boundaries required by the protocol spec.
	if s.buffering || len(s.buffer) > 0 || s.sendPadding {
		s.padScratch = appendFrame(s.padScratch[:0], cmd, sid, data)
		err := s.writePaddingLocked(s.padScratch, isCtrl)
		if err != nil && s.writeErr == nil {
			s.writeErr = err
		}
		s.writeMu.Unlock()
		return err
	}

	if syncFlush {
		// Rare path (e.g. cmdAlert immediately prior to Close): drain any queued
		// bytes plus this frame directly under connWriteMu.
		s.writeBuf = appendFrame(s.writeBuf, cmd, sid, data)
		batch := s.writeBuf
		s.writeBuf = nil
		s.writeHasCtrl = false
		s.writeMu.Unlock()

		err := s.writeBatchToConn(batch, true)
		putWriteBuf(batch)
		return err
	}

	// Fast async coalescing path (all server traffic + all client traffic past stop).
	for len(s.writeBuf) >= maxWriteBufSize && !s.dieFlag.Load() && s.writeErr == nil {
		s.writeWaiters++
		s.writeSpaceCond.Wait()
		s.writeWaiters--
	}
	if s.writeErr != nil {
		err := s.writeErr
		s.writeMu.Unlock()
		return err
	}
	if s.dieFlag.Load() {
		s.writeMu.Unlock()
		return io.ErrClosedPipe
	}

	if s.writeBuf == nil {
		s.writeBuf = getWriteBuf()
	}
	wasEmpty := len(s.writeBuf) == 0
	s.writeBuf = appendFrame(s.writeBuf, cmd, sid, data)
	if isCtrl {
		s.writeHasCtrl = true
	}
	if !s.writeLoopOn {
		s.writeLoopOn = true
		go s.writeLoop()
	} else if wasEmpty && s.writeSleeping {
		s.writeSleeping = false
		s.writeCond.Signal()
	}
	s.writeMu.Unlock()
	return nil
}

func (s *Session) enqueueRawFrame(encodedFrame []byte, isCtrl, syncFlush bool) error {
	s.writeMu.Lock()
	if s.writeErr != nil {
		err := s.writeErr
		s.writeMu.Unlock()
		return err
	}
	if s.dieFlag.Load() {
		s.writeMu.Unlock()
		return io.ErrClosedPipe
	}

	if s.buffering || len(s.buffer) > 0 || s.sendPadding {
		err := s.writePaddingLocked(encodedFrame, isCtrl)
		if err != nil && s.writeErr == nil {
			s.writeErr = err
		}
		s.writeMu.Unlock()
		return err
	}

	for len(s.writeBuf) >= maxWriteBufSize && !s.dieFlag.Load() && s.writeErr == nil {
		s.writeWaiters++
		s.writeSpaceCond.Wait()
		s.writeWaiters--
	}
	if s.writeErr != nil {
		err := s.writeErr
		s.writeMu.Unlock()
		return err
	}
	if s.dieFlag.Load() {
		s.writeMu.Unlock()
		return io.ErrClosedPipe
	}

	if s.writeBuf == nil {
		s.writeBuf = getWriteBuf()
	}
	wasEmpty := len(s.writeBuf) == 0
	s.writeBuf = append(s.writeBuf, encodedFrame...)
	if isCtrl {
		s.writeHasCtrl = true
	}
	if !s.writeLoopOn {
		s.writeLoopOn = true
		go s.writeLoop()
	} else if wasEmpty && s.writeSleeping {
		s.writeSleeping = false
		s.writeCond.Signal()
	}
	s.writeMu.Unlock()
	return nil
}

// releaseWriteBufsLocked returns both write buffers to the pool. The caller
// holds writeMu, and no queued bytes may be left to send.
func (s *Session) releaseWriteBufsLocked() {
	putWriteBuf(s.flushBuf)
	s.flushBuf = nil
	putWriteBuf(s.writeBuf)
	s.writeBuf = nil
}

func (s *Session) writeLoop() {
	defer func() {
		if r := recover(); r != nil {
			logrus.Errorln("[BUG]", r, string(debug.Stack()))
		}
		s.writeMu.Lock()
		s.releaseWriteBufsLocked()
		s.writeMu.Unlock()
	}()

	for {
		s.writeMu.Lock()
		for len(s.writeBuf) == 0 && !s.dieFlag.Load() {
			s.releaseWriteBufsLocked()
			s.writeSleeping = true
			s.writeCond.Wait()
		}
		s.writeSleeping = false
		if len(s.writeBuf) == 0 && s.dieFlag.Load() {
			s.writeMu.Unlock()
			return
		}

		batch := s.writeBuf
		s.writeBuf = s.flushBuf // nil makes the next enqueue take a pooled buffer
		s.flushBuf = nil
		hasCtrl := s.writeHasCtrl
		s.writeHasCtrl = false
		if s.writeWaiters > 0 {
			s.writeSpaceCond.Broadcast()
		}
		s.writeMu.Unlock()

		if err := s.writeBatchToConn(batch, hasCtrl); err != nil {
			s.writeMu.Lock()
			if s.writeErr == nil {
				s.writeErr = err
			}
			s.flushBuf = batch[:0]
			s.writeMu.Unlock()
			s.Close()
			return
		}

		s.writeMu.Lock()
		s.flushBuf = batch[:0]
		s.writeMu.Unlock()
	}
}

func (s *Session) writeBatchToConn(batch []byte, hasCtrl bool) error {
	// If the underlying conn is bandwidth-limited, wait for tokens BEFORE
	// arming the 5-second control write deadline so throttling never trips
	// the stuck-peer timeout.
	bypassLimit := false
	if waiter, ok := s.conn.(connWriteRateWaiter); ok {
		if err := waiter.WaitWrite(len(batch)); err != nil {
			return err
		}
		bypassLimit = true
	}

	s.connWriteMu.Lock()
	defer s.connWriteMu.Unlock()

	if hasCtrl {
		_ = s.conn.SetWriteDeadline(time.Now().Add(time.Second * 5))
		defer s.conn.SetWriteDeadline(time.Time{})
	}

	writeFn := s.conn.Write
	if bypassLimit {
		if w, ok := s.conn.(connUnlimitedWriter); ok {
			writeFn = w.WriteUnlimited
		}
	}

	if s.corkConn != nil && len(batch) > 16384 {
		s.corkConn.Cork()
		_, err := writeFn(batch)
		flushErr := s.corkConn.Flush()
		if err == nil {
			err = flushErr
		}
		return err
	}
	_, err := writeFn(batch)
	return err
}

// writePaddingLocked executes the exact protocol padding/splitting rules while
// s.writeMu is held (only active for client packets 1..stop-1).
func (s *Session) writePaddingLocked(b []byte, isCtrl bool) error {
	if s.buffering {
		s.buffer = append(s.buffer, b...)
		return nil
	}
	if len(s.buffer) > 0 {
		s.buffer = append(s.buffer, b...)
		b = s.buffer
		s.buffer = nil
	}

	bypassLimit := false
	if isCtrl {
		if waiter, ok := s.conn.(connWriteRateWaiter); ok {
			if err := waiter.WaitWrite(len(b)); err != nil {
				return err
			}
			bypassLimit = true
		}
	}

	s.connWriteMu.Lock()
	defer s.connWriteMu.Unlock()

	if isCtrl {
		_ = s.conn.SetWriteDeadline(time.Now().Add(time.Second * 5))
		defer s.conn.SetWriteDeadline(time.Time{})
	}

	writeFn := s.conn.Write
	if bypassLimit {
		if w, ok := s.conn.(connUnlimitedWriter); ok {
			writeFn = w.WriteUnlimited
		}
	}

	if s.sendPadding {
		pkt := s.pktCounter.Add(1)
		paddingF := s.padding.Load()
		if pkt < paddingF.Stop {
			var sizeArr [16]int
			pktSizes := paddingF.AppendRecordPayloadSizes(sizeArr[:0], pkt)
			var wasteBuf []byte
			for _, l := range pktSizes {
				remainPayloadLen := len(b)
				if l == padding.CheckMark {
					if remainPayloadLen == 0 {
						break
					}
					continue
				}
				if remainPayloadLen > l { // this packet is all payload
					if _, err := writeFn(b[:l]); err != nil {
						return err
					}
					b = b[l:]
				} else if remainPayloadLen > 0 { // payload + optional cmdWaste padding
					paddingLen := l - remainPayloadLen - headerOverHeadSize
					if paddingLen > 0 {
						need := remainPayloadLen + headerOverHeadSize + paddingLen
						if cap(wasteBuf) < need {
							wasteBuf = make([]byte, need)
						} else {
							wasteBuf = wasteBuf[:need]
						}
						copy(wasteBuf, b)
						wasteBuf[remainPayloadLen] = cmdWaste
						binary.BigEndian.PutUint32(wasteBuf[remainPayloadLen+1:remainPayloadLen+5], 0)
						binary.BigEndian.PutUint16(wasteBuf[remainPayloadLen+5:remainPayloadLen+7], uint16(paddingLen))
						clear(wasteBuf[remainPayloadLen+headerOverHeadSize:])
						if _, err := writeFn(wasteBuf); err != nil {
							return err
						}
					} else {
						if _, err := writeFn(b); err != nil {
							return err
						}
					}
					b = nil
				} else { // all padding
					need := headerOverHeadSize + l
					if cap(wasteBuf) < need {
						wasteBuf = make([]byte, need)
					} else {
						wasteBuf = wasteBuf[:need]
					}
					wasteBuf[0] = cmdWaste
					binary.BigEndian.PutUint32(wasteBuf[1:5], 0)
					binary.BigEndian.PutUint16(wasteBuf[5:7], uint16(l))
					clear(wasteBuf[headerOverHeadSize:])
					if _, err := writeFn(wasteBuf); err != nil {
						return err
					}
					b = nil
				}
			}
			if len(b) == 0 {
				return nil
			}
			_, err := writeFn(b)
			return err
		}
		s.sendPadding = false
		s.padScratch = nil
	}

	_, err := writeFn(b)
	return err
}
