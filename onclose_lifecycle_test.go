package anytls

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anytls/sing-anytls/padding"
	"github.com/anytls/sing-anytls/session"
	satomic "github.com/sagernet/sing/common/atomic"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type countingCloseConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *countingCloseConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

func (c *countingCloseConn) Upstream() any {
	return c.Conn
}

type blockingCloseConn struct {
	net.Conn
	closes       atomic.Int32
	closeStarted chan struct{}
	releaseClose chan struct{}
	closeDone    atomic.Bool
}

func (c *blockingCloseConn) Close() error {
	if c.closes.Add(1) == 1 {
		close(c.closeStarted)
		<-c.releaseClose
	}
	err := c.Conn.Close()
	c.closeDone.Store(true)
	return err
}

func (c *blockingCloseConn) Upstream() any {
	return c.Conn
}

func encodeRawFrame(cmd byte, sid uint32, payload []byte) []byte {
	b := make([]byte, 7+len(payload))
	b[0] = cmd
	binary.BigEndian.PutUint32(b[1:5], sid)
	binary.BigEndian.PutUint16(b[5:7], uint16(len(payload)))
	copy(b[7:], payload)
	return b
}

func waitErrCh(t *testing.T, ch <-chan error, desc string) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", desc)
		return nil
	}
}

func waitSignal(t *testing.T, ch <-chan struct{}, desc string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", desc)
	}
}

func requirePeerClosedNotTimeout(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err, "stream must be closed by peer")
	require.NotErrorIs(t, err, os.ErrDeadlineExceeded, "must not pass via read timeout")
	var netErr net.Error
	if errors.As(err, &netErr) {
		require.False(t, netErr.Timeout(), "must not pass via net.Error timeout: %v", err)
	}
	require.True(t, errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe), "unexpected close error: %v", err)
}

func newTestTCPPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	clientConn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	serverConn, err := ln.Accept()
	if err != nil {
		clientConn.Close()
	}
	require.NoError(t, err)
	return clientConn, serverConn
}

func writeTestHandshake(t *testing.T, conn net.Conn, password string) {
	t.Helper()
	sum := sha256.Sum256([]byte(password))
	header := make([]byte, 34)
	copy(header[:32], sum[:])
	binary.BigEndian.PutUint16(header[32:34], 0)
	_, err := conn.Write(header)
	require.NoError(t, err)
}

func writeRawFrame(t *testing.T, w io.Writer, cmd byte, sid uint32, payload []byte) {
	t.Helper()
	buf := make([]byte, 7+len(payload))
	buf[0] = cmd
	binary.BigEndian.PutUint32(buf[1:5], sid)
	binary.BigEndian.PutUint16(buf[5:7], uint16(len(payload)))
	copy(buf[7:], payload)
	_, err := w.Write(buf)
	require.NoError(t, err)
}

func TestSessionOnCloseLifecycle(t *testing.T) {
	t.Run("zero-streams", func(t *testing.T) {
		service, err := NewService(ServiceConfig{
			PaddingScheme: padding.DefaultPaddingScheme,
			Users:         []User{{Name: "u", Password: "pw"}},
			Logger:        logger.NOP(),
			Handler: serviceTestHandler(func(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
				t.Error("unexpected stream")
			}),
		})
		require.NoError(t, err)
		clientRaw, serverRaw := newTestTCPPair(t)
		counted := &countingCloseConn{Conn: serverRaw}
		var onCloseCount atomic.Int32
		onCloseErrCh := make(chan error, 1)
		done := make(chan error, 1)
		go func() {
			done <- service.NewConnection(context.Background(), counted, M.ParseSocksaddr("127.0.0.1:10000"), func(err error) {
				if onCloseCount.Add(1) == 1 {
					onCloseErrCh <- err
				}
			})
		}()
		writeTestHandshake(t, clientRaw, "pw")
		require.NoError(t, clientRaw.Close())
		require.NoError(t, waitErrCh(t, done, "zero-streams NewConnection"))
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCount.Load())
		require.NoError(t, waitErrCh(t, onCloseErrCh, "zero-streams onCloseErr"))
	})

	t.Run("nil-onClose-no-panic", func(t *testing.T) {
		service, err := NewService(ServiceConfig{
			PaddingScheme: padding.DefaultPaddingScheme,
			Users:         []User{{Name: "u", Password: "pw"}},
			Logger:        logger.NOP(),
			Handler:       serviceTestHandler(func(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {}),
		})
		require.NoError(t, err)
		clientRaw, serverRaw := newTestTCPPair(t)
		counted := &countingCloseConn{Conn: serverRaw}
		done := make(chan error, 1)
		go func() {
			done <- service.NewConnection(context.Background(), counted, M.ParseSocksaddr("127.0.0.1:10000"), nil)
		}()
		writeTestHandshake(t, clientRaw, "pw")
		require.NoError(t, clientRaw.Close())
		require.NoError(t, <-done)
		require.Equal(t, int32(1), counted.closes.Load())
	})

	t.Run("two-sequential-streams-single-session-onClose", func(t *testing.T) {
		streamOnClose := make(chan N.CloseHandlerFunc, 2)
		service, err := NewService(ServiceConfig{
			PaddingScheme: padding.DefaultPaddingScheme,
			Users:         []User{{Name: "u", Password: "pw"}},
			Logger:        logger.NOP(),
			Handler: serviceTestHandler(func(_ context.Context, conn net.Conn, _, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
				_, _ = io.WriteString(conn, "ok")
				_ = conn.Close()
				if onClose != nil {
					onClose(nil)
				}
				streamOnClose <- onClose
			}),
		})
		require.NoError(t, err)
		clientRaw, serverRaw := newTestTCPPair(t)
		counted := &countingCloseConn{Conn: serverRaw}
		var onCloseCount atomic.Int32
		done := make(chan error, 1)
		go func() {
			done <- service.NewConnection(context.Background(), counted, M.ParseSocksaddr("127.0.0.1:10000"), func(err error) {
				onCloseCount.Add(1)
			})
		}()
		writeTestHandshake(t, clientRaw, "pw")
		var padFactory satomic.TypedValue[*padding.PaddingFactory]
		require.True(t, padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &padFactory))
		clientSess := session.NewClientSession(clientRaw, &padFactory, logger.NOP())
		clientSess.Run()

		for range 2 {
			s, openErr := clientSess.OpenStream()
			require.NoError(t, openErr)
			require.NoError(t, M.SocksaddrSerializer.WriteAddrPort(s, M.ParseSocksaddr("example.com:443")))
			got := make([]byte, 2)
			_, readErr := io.ReadFull(s, got)
			require.NoError(t, readErr)
			require.Equal(t, "ok", string(got))
			_ = s.Close()
			select {
			case gotCB := <-streamOnClose:
				require.Nil(t, gotCB, "logical stream handler must receive nil onClose")
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for stream completion")
			}
			require.Zero(t, onCloseCount.Load(), "session onClose must not fire before session closes")
		}
		require.NoError(t, clientSess.Close())
		require.NoError(t, <-done)
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCount.Load())
	})

	t.Run("two-concurrent-streams", func(t *testing.T) {
		firstEntered := make(chan struct{})
		releaseFirst := make(chan struct{})
		firstFinished := make(chan struct{})
		secondReady := make(chan struct{})
		var nonNilStreamOnClose atomic.Int32
		service, err := NewService(ServiceConfig{
			PaddingScheme: padding.DefaultPaddingScheme,
			Users:         []User{{Name: "u", Password: "pw"}},
			Logger:        logger.NOP(),
			Handler: serviceTestHandler(func(_ context.Context, conn net.Conn, _, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
				if onClose != nil {
					nonNilStreamOnClose.Add(1)
				}
				switch destination.Fqdn {
				case "s1.example":
					close(firstEntered)
					<-releaseFirst
					_, _ = io.WriteString(conn, "s1")
					_ = conn.Close()
					close(firstFinished)
				case "s2.example":
					close(secondReady)
					_, _ = io.WriteString(conn, "s2")
					_ = conn.Close()
				default:
					_ = conn.Close()
				}
			}),
		})
		require.NoError(t, err)
		clientRaw, serverRaw := newTestTCPPair(t)
		counted := &countingCloseConn{Conn: serverRaw}
		var onCloseCount atomic.Int32
		done := make(chan error, 1)
		go func() {
			done <- service.NewConnection(context.Background(), counted, M.ParseSocksaddr("127.0.0.1:10000"), func(error) {
				onCloseCount.Add(1)
			})
		}()
		writeTestHandshake(t, clientRaw, "pw")
		var padFactory satomic.TypedValue[*padding.PaddingFactory]
		require.True(t, padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &padFactory))
		clientSess := session.NewClientSession(clientRaw, &padFactory, logger.NOP())
		clientSess.Run()

		s1, err := clientSess.OpenStream()
		require.NoError(t, err)
		require.NoError(t, s1.SetReadDeadline(time.Now().Add(5*time.Second)))
		require.NoError(t, M.SocksaddrSerializer.WriteAddrPort(s1, M.ParseSocksaddr("s1.example:443")))
		waitSignal(t, firstEntered, "first stream handler entry")

		s2, err := clientSess.OpenStream()
		require.NoError(t, err)
		require.NoError(t, s2.SetReadDeadline(time.Now().Add(5*time.Second)))
		require.NoError(t, M.SocksaddrSerializer.WriteAddrPort(s2, M.ParseSocksaddr("s2.example:443")))
		waitSignal(t, secondReady, "second stream handler entry")
		data2 := make([]byte, 2)
		_, err = io.ReadFull(s2, data2)
		require.NoError(t, err)
		require.Equal(t, "s2", string(data2))
		_ = s2.Close()
		require.Zero(t, onCloseCount.Load())

		close(releaseFirst)
		data1 := make([]byte, 2)
		_, err = io.ReadFull(s1, data1)
		require.NoError(t, err)
		require.Equal(t, "s1", string(data1))
		_ = s1.Close()
		waitSignal(t, firstFinished, "first stream completion")
		require.Zero(t, onCloseCount.Load())

		require.NoError(t, clientSess.Close())
		require.NoError(t, waitErrCh(t, done, "two-concurrent-streams NewConnection"))
		require.Zero(t, nonNilStreamOnClose.Load())
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCount.Load())
	})

	t.Run("readaddrport-failure-closes-stream-and-keeps-session-alive", func(t *testing.T) {
		streamHandled := make(chan N.CloseHandlerFunc, 1)
		service, err := NewService(ServiceConfig{
			PaddingScheme: padding.DefaultPaddingScheme,
			Users:         []User{{Name: "u", Password: "pw"}},
			Logger:        logger.NOP(),
			Handler: serviceTestHandler(func(_ context.Context, conn net.Conn, _, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
				_, _ = io.WriteString(conn, "alive")
				_ = conn.Close()
				streamHandled <- onClose
			}),
		})
		require.NoError(t, err)
		clientRaw, serverRaw := newTestTCPPair(t)
		counted := &countingCloseConn{Conn: serverRaw}
		var onCloseCount atomic.Int32
		done := make(chan error, 1)
		go func() {
			done <- service.NewConnection(context.Background(), counted, M.ParseSocksaddr("127.0.0.1:10000"), func(error) {
				onCloseCount.Add(1)
			})
		}()
		writeTestHandshake(t, clientRaw, "pw")
		var padFactory satomic.TypedValue[*padding.PaddingFactory]
		require.True(t, padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &padFactory))
		clientSess := session.NewClientSession(clientRaw, &padFactory, logger.NOP())
		clientSess.Run()

		// Stream 1 sends invalid address type byte (0xff) plus trailing unconsumed payload
		// and a second PSH; server must actively close stream 1 (FIN, not timeout), exit any
		// blocked pipeW.Write, and keep the session alive without firing session onClose.
		bad, err := clientSess.OpenStream()
		require.NoError(t, err)
		require.NoError(t, bad.SetReadDeadline(time.Now().Add(5*time.Second)))
		_, err = bad.Write([]byte{0xff, 't', 'r', 'a', 'i', 'l'})
		require.NoError(t, err)
		_, _ = bad.Write([]byte("extra-psh-payload"))
		_, err = bad.Read(make([]byte, 1))
		requirePeerClosedNotTimeout(t, err)
		_ = bad.Close()
		require.Zero(t, onCloseCount.Load())

		// Stream 2 opens and immediately FINs without sending addr; session stays alive.
		aborted, err := clientSess.OpenStream()
		require.NoError(t, err)
		require.NoError(t, aborted.Close())

		// Stream 3 succeeds on the same session.
		good, err := clientSess.OpenStream()
		require.NoError(t, err)
		require.NoError(t, M.SocksaddrSerializer.WriteAddrPort(good, M.ParseSocksaddr("example.com:443")))
		data := make([]byte, 5)
		_, err = io.ReadFull(good, data)
		require.NoError(t, err)
		require.Equal(t, "alive", string(data))
		_ = good.Close()
		require.Nil(t, <-streamHandled)
		require.Zero(t, onCloseCount.Load())

		require.NoError(t, clientSess.Close())
		require.NoError(t, <-done)
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCount.Load())
	})

	t.Run("nil-recvloop-returns-do-not-panic", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			write func(t *testing.T, w io.Writer)
		}{
			{
				name: "syn-before-settings",
				write: func(t *testing.T, w io.Writer) {
					// cmdSYN (1) without prior cmdSettings (4) triggers cmdAlert and returns nil.
					writeRawFrame(t, w, 1, 1, nil)
				},
			},
			{
				name: "cmd-alert",
				write: func(t *testing.T, w io.Writer) {
					// cmdAlert (5) with non-empty message returns nil from recvLoop.
					writeRawFrame(t, w, 5, 0, []byte("bye"))
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				service, err := NewService(ServiceConfig{
					PaddingScheme: padding.DefaultPaddingScheme,
					Users:         []User{{Name: "u", Password: "pw"}},
					Logger:        logger.NOP(),
					Handler: serviceTestHandler(func(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
						t.Error("unexpected stream")
					}),
				})
				require.NoError(t, err)
				clientRaw, serverRaw := newTestTCPPair(t)
				defer clientRaw.Close()
				counted := &countingCloseConn{Conn: serverRaw}
				var onCloseCount atomic.Int32
				onCloseErrCh := make(chan error, 1)
				done := make(chan error, 1)
				go func() {
					done <- service.NewConnection(context.Background(), counted, M.ParseSocksaddr("127.0.0.1:10000"), func(err error) {
						if onCloseCount.Add(1) == 1 {
							onCloseErrCh <- err
						}
					})
				}()
				writeTestHandshake(t, clientRaw, "pw")
				tc.write(t, clientRaw)
				require.NoError(t, waitErrCh(t, done, tc.name+" NewConnection"))
				require.Equal(t, int32(1), counted.closes.Load())
				require.Equal(t, int32(1), onCloseCount.Load())
				require.NoError(t, waitErrCh(t, onCloseErrCh, tc.name+" onCloseErr"))
			})
		}
	})

	t.Run("truncated-frame-propagates-error-to-onClose", func(t *testing.T) {
		service, err := NewService(ServiceConfig{
			PaddingScheme: padding.DefaultPaddingScheme,
			Users:         []User{{Name: "u", Password: "pw"}},
			Logger:        logger.NOP(),
			Handler:       serviceTestHandler(func(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {}),
		})
		require.NoError(t, err)
		clientRaw, serverRaw := newTestTCPPair(t)
		counted := &countingCloseConn{Conn: serverRaw}
		var onCloseCount atomic.Int32
		onCloseErrCh := make(chan error, 1)
		done := make(chan error, 1)
		go func() {
			done <- service.NewConnection(context.Background(), counted, M.ParseSocksaddr("127.0.0.1:10000"), func(err error) {
				if onCloseCount.Add(1) == 1 {
					onCloseErrCh <- err
				}
			})
		}()
		writeTestHandshake(t, clientRaw, "pw")
		// Send 3 bytes of a 7-byte header and close -> io.ErrUnexpectedEOF
		_, err = clientRaw.Write([]byte{0x04, 0x00, 0x00})
		require.NoError(t, err)
		require.NoError(t, clientRaw.Close())
		require.NoError(t, waitErrCh(t, done, "truncated-frame NewConnection"))
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCount.Load())
		require.ErrorIs(t, waitErrCh(t, onCloseErrCh, "truncated-frame onCloseErr"), io.ErrUnexpectedEOF)
	})

	t.Run("fallback-handoff-and-rejection-ownership", func(t *testing.T) {
		// Enabled fallback receives original onClose; NewConnection does not call onClose or close conn.
		var fbOnCloseCalls atomic.Int32
		fbReceivedOnClose := make(chan bool, 1)
		service, err := NewService(ServiceConfig{
			PaddingScheme: padding.DefaultPaddingScheme,
			Users:         []User{{Name: "u", Password: "pw"}},
			Logger:        logger.NOP(),
			Handler: serviceTestHandler(func(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
				t.Error("unexpected auth")
			}),
			FallbackHandler: serviceTestHandler(func(_ context.Context, conn net.Conn, _, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
				_ = conn.Close()
				if onClose != nil {
					onClose(nil)
				}
				fbReceivedOnClose <- onClose != nil
			}),
		})
		require.NoError(t, err)
		clientRaw, serverRaw := newTestTCPPair(t)
		defer clientRaw.Close()
		counted := &countingCloseConn{Conn: serverRaw}
		done := make(chan error, 1)
		go func() {
			done <- service.NewConnection(context.Background(), counted, M.ParseSocksaddr("127.0.0.1:10000"), func(error) {
				fbOnCloseCalls.Add(1)
			})
		}()
		_, err = clientRaw.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
		require.NoError(t, err)
		require.NoError(t, <-done)
		require.True(t, <-fbReceivedOnClose)
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), fbOnCloseCalls.Load())

		// Disabled fallback returns error without calling conn.Close or onClose.
		noFBService, err := NewService(ServiceConfig{
			PaddingScheme: padding.DefaultPaddingScheme,
			Users:         []User{{Name: "u", Password: "pw"}},
			Logger:        logger.NOP(),
			Handler:       serviceTestHandler(func(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {}),
		})
		require.NoError(t, err)
		clientRaw2, serverRaw2 := newTestTCPPair(t)
		counted2 := &countingCloseConn{Conn: serverRaw2}
		var noFBOnClose atomic.Int32
		type rejectResult struct {
			err               error
			closesBeforeOuter int32
			callsBeforeOuter  int32
		}
		done2 := make(chan rejectResult, 1)
		go func() {
			onClose := func(error) { noFBOnClose.Add(1) }
			err := noFBService.NewConnection(context.Background(), counted2, M.ParseSocksaddr("127.0.0.1:10000"), onClose)
			res := rejectResult{
				err:               err,
				closesBeforeOuter: counted2.closes.Load(),
				callsBeforeOuter:  noFBOnClose.Load(),
			}
			if err != nil {
				N.CloseOnHandshakeFailure(counted2, onClose, err)
			}
			done2 <- res
		}()
		_, err = clientRaw2.Write([]byte("bad"))
		require.NoError(t, err)
		require.NoError(t, clientRaw2.Close())
		res2 := <-done2
		require.Error(t, res2.err)
		require.Zero(t, res2.closesBeforeOuter)
		require.Zero(t, res2.callsBeforeOuter)
		require.Equal(t, int32(1), counted2.closes.Load())
		require.Equal(t, int32(1), noFBOnClose.Load())
	})

	t.Run("concurrent-close-waits-for-underlying-close-before-onClose", func(t *testing.T) {
		var padFactory satomic.TypedValue[*padding.PaddingFactory]
		require.True(t, padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &padFactory))
		clientRaw, serverRaw := newTestTCPPair(t)
		defer clientRaw.Close()
		blocker := &blockingCloseConn{
			Conn:         serverRaw,
			closeStarted: make(chan struct{}),
			releaseClose: make(chan struct{}),
		}
		serverSess := session.NewServerSession(blocker, nil, &padFactory, logger.NOP())

		var wg sync.WaitGroup
		wg.Add(1)
		runDone := make(chan error, 1)
		go func() {
			defer wg.Done()
			runDone <- serverSess.RunServer()
		}()

		// Trigger a concurrent external Close() while recvLoop is blocked reading.
		closeDone := make(chan error, 1)
		go func() {
			closeDone <- serverSess.Close()
		}()

		select {
		case <-blocker.closeStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for underlying Close() to start")
		}

		// RunServer MUST NOT return while the first Close() is still closing the underlying conn.
		select {
		case err := <-runDone:
			t.Fatalf("RunServer returned prematurely before underlying Close finished (err=%v, closeDone=%v)", err, blocker.closeDone.Load())
		case <-time.After(50 * time.Millisecond):
		}

		close(blocker.releaseClose)
		err := waitErrCh(t, runDone, "RunServer")
		require.True(t, blocker.closeDone.Load(), "underlying Close must have completed before RunServer returned")
		require.True(t, errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) || errors.Is(err, os.ErrDeadlineExceeded), "unexpected RunServer error: %v", err)
		_ = waitErrCh(t, closeDone, "external Close")
		wg.Wait()
		require.Equal(t, int32(1), blocker.closes.Load())
	})

	t.Run("syn-after-concurrent-close-does-not-spawn-stream", func(t *testing.T) {
		var padFactory satomic.TypedValue[*padding.PaddingFactory]
		require.True(t, padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &padFactory))

		settingsFrame := encodeRawFrame(4, 0, []byte("v=2\n"))
		synFrame := encodeRawFrame(1, 1, nil)

		var serverSess *session.Session
		spawnedCh := make(chan struct{}, 1)
		var readStep atomic.Int32
		stepConn := &synAfterCloseConn{
			frames: [][]byte{settingsFrame[:7], settingsFrame[7:], synFrame},
			step:   &readStep,
			onSYN: func() {
				_ = serverSess.Close()
			},
		}
		serverSess = session.NewServerSession(stepConn, func(stream *session.Stream) {
			select {
			case spawnedCh <- struct{}{}:
			default:
			}
			_ = stream.Close()
		}, &padFactory, logger.NOP())

		done := make(chan error, 1)
		go func() {
			done <- serverSess.RunServer()
		}()
		err := waitErrCh(t, done, "syn-after-close RunServer")
		require.ErrorIs(t, err, io.ErrClosedPipe)
		select {
		case <-spawnedCh:
			t.Fatal("must not spawn onNewStream after session closed")
		case <-time.After(30 * time.Millisecond):
		}
	})

	t.Run("concurrent-stream-write-and-session-close-race", func(t *testing.T) {
		writerStarted := make(chan struct{})
		writerDone := make(chan struct{})
		service, err := NewService(ServiceConfig{
			PaddingScheme: padding.DefaultPaddingScheme,
			Users:         []User{{Name: "u", Password: "pw"}},
			Logger:        logger.NOP(),
			Handler: serviceTestHandler(func(_ context.Context, conn net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
				close(writerStarted)
				defer close(writerDone)
				payload := make([]byte, 1024)
				for range 200 {
					if _, wErr := conn.Write(payload); wErr != nil {
						return
					}
				}
				_ = conn.Close()
			}),
		})
		require.NoError(t, err)
		clientRaw, serverRaw := newTestTCPPair(t)
		counted := &countingCloseConn{Conn: serverRaw}
		var onCloseCount atomic.Int32
		done := make(chan error, 1)
		go func() {
			done <- service.NewConnection(context.Background(), counted, M.ParseSocksaddr("127.0.0.1:10000"), func(error) {
				onCloseCount.Add(1)
			})
		}()
		writeTestHandshake(t, clientRaw, "pw")
		var padFactory satomic.TypedValue[*padding.PaddingFactory]
		require.True(t, padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &padFactory))
		clientSess := session.NewClientSession(clientRaw, &padFactory, logger.NOP())
		clientSess.Run()

		s, err := clientSess.OpenStream()
		require.NoError(t, err)
		require.NoError(t, M.SocksaddrSerializer.WriteAddrPort(s, M.ParseSocksaddr("race.example:443")))
		waitSignal(t, writerStarted, "server writer start")
		// Concurrently close the session while server stream Write() is actively running.
		require.NoError(t, clientSess.Close())
		waitSignal(t, writerDone, "server writer exit")
		require.NoError(t, waitErrCh(t, done, "race NewConnection"))
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCount.Load())
	})

	t.Run("concurrent-openstream-and-server-settings-race", func(t *testing.T) {
		var handled atomic.Int32
		allHandled := make(chan struct{})
		service, err := NewService(ServiceConfig{
			PaddingScheme: padding.DefaultPaddingScheme,
			Users:         []User{{Name: "u", Password: "pw"}},
			Logger:        logger.NOP(),
			Handler: serviceTestHandler(func(_ context.Context, conn net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
				_ = conn.Close()
				if handled.Add(1) == 3 {
					close(allHandled)
				}
			}),
		})
		require.NoError(t, err)
		clientRaw, serverRaw := newTestTCPPair(t)
		counted := &countingCloseConn{Conn: serverRaw}
		done := make(chan error, 1)
		go func() {
			done <- service.NewConnection(context.Background(), counted, M.ParseSocksaddr("127.0.0.1:10000"), nil)
		}()
		writeTestHandshake(t, clientRaw, "pw")
		var padFactory satomic.TypedValue[*padding.PaddingFactory]
		require.True(t, padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &padFactory))
		clientSess := session.NewClientSession(clientRaw, &padFactory, logger.NOP())
		clientSess.Run()

		// Rapidly open 3 streams back-to-back while server concurrently sends cmdServerSettings (v=2).
		for range 3 {
			s, openErr := clientSess.OpenStream()
			require.NoError(t, openErr)
			require.NoError(t, M.SocksaddrSerializer.WriteAddrPort(s, M.ParseSocksaddr("peer.example:443")))
			_ = s.Close()
		}
		waitSignal(t, allHandled, "three streams handled")
		require.NoError(t, clientSess.Close())
		require.NoError(t, waitErrCh(t, done, "peerVersion race NewConnection"))
		require.Equal(t, int32(1), counted.closes.Load())
	})
}

type synAfterCloseConn struct {
	frames [][]byte
	step   *atomic.Int32
	onSYN  func()
}

func (c *synAfterCloseConn) Read(p []byte) (int, error) {
	idx := int(c.step.Add(1)) - 1
	if idx >= len(c.frames) {
		return 0, io.EOF
	}
	if idx == len(c.frames)-1 && c.onSYN != nil {
		c.onSYN()
	}
	return copy(p, c.frames[idx]), nil
}

func (c *synAfterCloseConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *synAfterCloseConn) Close() error                { return nil }
func (c *synAfterCloseConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}
func (c *synAfterCloseConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2}
}
func (c *synAfterCloseConn) SetDeadline(time.Time) error      { return nil }
func (c *synAfterCloseConn) SetReadDeadline(time.Time) error  { return nil }
func (c *synAfterCloseConn) SetWriteDeadline(time.Time) error { return nil }
