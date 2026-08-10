package masque

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/httputils"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/quic-go/quicvarint"
	"github.com/metacubex/sing/common/buf"
	E "github.com/metacubex/sing/common/exceptions"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/network"
)

// udpContextID is the context ID carrying UDP payloads (RFC 9298, section 5).
// Other context IDs negotiate alternative encodings, which we do not support,
// so their datagrams are dropped.
const udpContextID uint64 = 0

// handleConnectUDP proxies a CONNECT-UDP request (RFC 9298) as a UDP session
// towards the single target encoded in the request path.
func (s *Service) handleConnectUDP(ctx context.Context, writer http.ResponseWriter, request *http.Request) {
	destination, err := parseConnectUDPTarget(request.URL)
	if err != nil {
		writer.WriteHeader(http.StatusBadRequest)
		s.logger.ErrorContext(ctx, E.Cause(err, "parse CONNECT-UDP request from ", request.RemoteAddr))
		return
	}
	if err = checkCapsuleProtocol(request); err != nil {
		writer.WriteHeader(http.StatusBadRequest)
		s.logger.ErrorContext(ctx, E.Cause(err, "CONNECT-UDP request from ", request.RemoteAddr))
		return
	}
	s.logger.DebugContext(ctx, "CONNECT-UDP to ", destination, " from ", request.RemoteAddr)

	conn := &udpProxyConn{ctx: ctx, destination: destination}
	conn.deadline.closeFn = func() { _ = conn.Close() }
	httputils.SetAddrFromRequest(&conn.NetAddr, request)

	writer.Header().Set(CapsuleProtocolHeader, capsuleProtocolHeaderValue)
	if isHTTP3(writer) {
		writer.WriteHeader(http.StatusOK)
		conn.stream = writer.(http3.HTTPStreamer).HTTPStream()
	} else {
		flusher, isFlusher := writer.(http.Flusher)
		if !isFlusher {
			writer.WriteHeader(http.StatusInternalServerError)
			s.logger.ErrorContext(ctx, E.New("CONNECT-UDP requires a flushable response writer"))
			return
		}
		writer.WriteHeader(http.StatusOK)
		flusher.Flush()
		conn.stream = newServerCapsuleStream(writer, flusher, request.Body)
	}
	defer conn.Close()

	// NewPacketConnection blocks until the session ends, which keeps the HTTP
	// handler (and with it the stream) alive for the lifetime of the session.
	_ = s.handler.NewPacketConnection(ctx, conn, M.Metadata{
		Protocol:    "masque",
		Source:      M.ParseSocksaddr(request.RemoteAddr),
		Destination: destination,
	})
}

// parseConnectUDPTarget extracts the target of the default CONNECT-UDP URI
// template: /.well-known/masque/udp/{target_host}/{target_port}/
func parseConnectUDPTarget(u *url.URL) (M.Socksaddr, error) {
	path := u.EscapedPath()
	if !strings.HasPrefix(path, ConnectUDPPath) {
		return M.Socksaddr{}, E.New("unexpected CONNECT-UDP path: ", path)
	}
	// the template ends with a slash, so the remainder splits into
	// {target_host}, {target_port} and a trailing empty segment
	segments := strings.Split(strings.TrimPrefix(path, ConnectUDPPath), "/")
	if len(segments) != 3 || segments[2] != "" {
		return M.Socksaddr{}, E.New("unexpected CONNECT-UDP path: ", path)
	}
	host, err := url.PathUnescape(segments[0])
	if err != nil || host == "" {
		return M.Socksaddr{}, E.New("invalid target_host in path: ", path)
	}
	rawPort, err := url.PathUnescape(segments[1])
	if err != nil {
		return M.Socksaddr{}, E.New("invalid target_port in path: ", path)
	}
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || port == 0 {
		return M.Socksaddr{}, E.New("invalid target_port in path: ", path)
	}
	return M.ParseSocksaddrHostPort(host, uint16(port)), nil
}

var (
	_ network.PacketConn    = (*udpProxyConn)(nil)
	_ network.FrontHeadroom = (*udpProxyConn)(nil)
)

// udpProxyConn exposes the HTTP Datagrams of one CONNECT-UDP session as a
// packet conn bound to the target encoded in the request path.
type udpProxyConn struct {
	ctx         context.Context
	stream      datagramStream
	destination M.Socksaddr
	httputils.NetAddr

	closeOnce sync.Once
	closeErr  error
	deadline  streamDeadline
}

// FrontHeadroom reserves room for the context ID prefix, so that WritePacket
// can prepend it without copying the payload.
func (c *udpProxyConn) FrontHeadroom() int {
	return int(quicvarint.Len(udpContextID))
}

func (c *udpProxyConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	for {
		data, err := c.stream.ReceiveDatagram(c.ctx)
		if err != nil {
			return M.Socksaddr{}, err
		}
		contextID, n, err := quicvarint.Parse(data)
		if err != nil || contextID != udpContextID {
			continue // malformed or an unsupported context, drop it
		}
		if _, err = buffer.Write(data[n:]); err != nil {
			return M.Socksaddr{}, err
		}
		return c.destination, nil
	}
}

func (c *udpProxyConn) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	defer buffer.Release()
	contextIDLen := int(quicvarint.Len(udpContextID))
	if buffer.Start() >= contextIDLen {
		header := buffer.ExtendHeader(contextIDLen)
		quicvarint.Append(header[:0], udpContextID)
		return c.stream.SendDatagram(buffer.Bytes())
	}
	data := make([]byte, 0, contextIDLen+buffer.Len())
	data = quicvarint.Append(data, udpContextID)
	data = append(data, buffer.Bytes()...)
	return c.stream.SendDatagram(data)
}

func (c *udpProxyConn) Close() error {
	c.closeOnce.Do(func() {
		c.deadline.stop()
		c.closeErr = c.stream.Close()
	})
	return c.closeErr
}

func (c *udpProxyConn) SetDeadline(t time.Time) error      { return c.deadline.set(t) }
func (c *udpProxyConn) SetReadDeadline(t time.Time) error  { return c.deadline.set(t) }
func (c *udpProxyConn) SetWriteDeadline(t time.Time) error { return c.deadline.set(t) }
