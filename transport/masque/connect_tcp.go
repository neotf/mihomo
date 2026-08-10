package masque

import (
	"context"
	"fmt"
	"io"
	"net"

	"github.com/metacubex/mihomo/common/httputils"
	N "github.com/metacubex/mihomo/common/net"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go/http3"
	E "github.com/metacubex/sing/common/exceptions"
	M "github.com/metacubex/sing/common/metadata"
)

// handleConnect proxies a classic CONNECT request (RFC 9110, section 9.3.6) as
// a TCP stream. The target is carried in the request authority.
func (s *Service) handleConnect(ctx context.Context, writer http.ResponseWriter, request *http.Request) {
	destination := M.ParseSocksaddr(request.Host).Unwrap()
	if destination.Port == 0 {
		writer.WriteHeader(http.StatusBadRequest)
		s.logger.ErrorContext(ctx, E.New("CONNECT to ", request.Host, " without a port"))
		return
	}
	s.logger.DebugContext(ctx, "CONNECT to ", destination, " from ", request.RemoteAddr)

	metadata := M.Metadata{
		Protocol:    "masque",
		Source:      M.ParseSocksaddr(request.RemoteAddr),
		Destination: destination,
	}

	switch {
	case request.ProtoMajor == 1:
		conn, err := hijackConn(writer)
		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
			s.logger.ErrorContext(ctx, E.Cause(err, "hijack HTTP/1.1 CONNECT from ", request.RemoteAddr))
			return
		}
		if _, err = fmt.Fprintf(conn, "HTTP/1.1 %03d Connection established\r\n\r\n", http.StatusOK); err != nil {
			_ = conn.Close()
			s.logger.ErrorContext(ctx, E.Cause(err, "write CONNECT response to ", request.RemoteAddr))
			return
		}
		_ = s.handler.NewConnection(ctx, conn, metadata)
	case isHTTP3(writer):
		writer.WriteHeader(http.StatusOK)
		conn := &h3StreamConn{Stream: writer.(http3.HTTPStreamer).HTTPStream()}
		httputils.SetAddrFromRequest(&conn.NetAddr, request)
		_ = s.handler.NewConnection(ctx, conn, metadata)
	default:
		flusher, _ := writer.(http.Flusher)
		writer.WriteHeader(http.StatusOK)
		if flusher != nil {
			flusher.Flush()
		}
		conn := newServerStreamConn(writer, flusher, request.Body)
		httputils.SetAddrFromRequest(&conn.NetAddr, request)
		wrapper := &h2ConnWrapper{ExtendedConn: N.NewDeadlineConn(conn)}
		_ = s.handler.NewConnection(ctx, wrapper, metadata)
		wrapper.CloseWrapper()
	}
}

// isHTTP3 reports whether the response writer belongs to the HTTP/3 server, in
// which case the underlying stream can be taken over directly.
func isHTTP3(writer http.ResponseWriter) bool {
	_, ok := writer.(http3.HTTPStreamer)
	return ok
}

// hijackConn takes over the HTTP/1.1 connection, preserving any bytes the
// server already read into its buffer.
func hijackConn(writer http.ResponseWriter) (net.Conn, error) {
	hijacker, ok := writer.(http.Hijacker)
	if !ok {
		return nil, E.New("connection is not hijackable")
	}
	conn, readWriter, err := hijacker.Hijack()
	if err != nil {
		return nil, err
	}
	if buffered := readWriter.Reader.Buffered(); buffered > 0 {
		cached := make([]byte, buffered)
		if _, err = io.ReadFull(readWriter.Reader, cached); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return N.NewCachedConn(conn, cached), nil
	}
	return conn, nil
}
