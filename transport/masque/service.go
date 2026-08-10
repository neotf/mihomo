package masque

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/metacubex/mihomo/component/auth"
	tuicCommon "github.com/metacubex/mihomo/transport/tuic/common"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/sing/common"
	singAuth "github.com/metacubex/sing/common/auth"
	E "github.com/metacubex/sing/common/exceptions"
	"github.com/metacubex/sing/common/logger"
	"github.com/metacubex/sing/common/network"
	"github.com/metacubex/tls"
)

const (
	// ConnectUDPPath is the path of the default CONNECT-UDP URI template
	// defined by RFC 9298, section 2:
	//   https://example.org/.well-known/masque/udp/{target_host}/{target_port}/
	ConnectUDPPath = "/.well-known/masque/udp/"

	// ConnectIPPath is the path of the default CONNECT-IP URI template
	// defined by RFC 9484, section 3:
	//   https://example.org/.well-known/masque/ip/{target}/{ipproto}/
	ConnectIPPath = "/.well-known/masque/ip/"

	// ProtocolConnectUDP and ProtocolConnectIP are the values of the :protocol
	// pseudo header selecting a proxying mode on an extended CONNECT request.
	ProtocolConnectUDP = "connect-udp"
	ProtocolConnectIP  = "connect-ip"

	// CapsuleProtocolHeader is required on CONNECT-UDP and CONNECT-IP requests
	// that carry capsules (RFC 9297, section 3.4).
	CapsuleProtocolHeader = "Capsule-Protocol"

	// cfConnectProtoHeader carries the proxying mode in Cloudflare's
	// non-standard MASQUE flavor, which uses a classic CONNECT instead of the
	// extended CONNECT with a :protocol pseudo header.
	cfConnectProtoHeader = "Cf-Connect-Proto"
	cfConnectIPProto     = "cf-connect-ip"
)

const (
	DefaultSessionTimeout          = 30 * time.Second
	DefaultQuicMaxIdleTimeout      = 60 * time.Second
	DefaultQuicStreamReceiveWindow = 131072 // Chrome's default
)

type Handler interface {
	network.TCPConnectionHandler
	network.UDPConnectionHandler
}

type ServiceOptions struct {
	Ctx                   context.Context
	Logger                logger.ContextLogger
	Handler               Handler
	AuthStore             auth.AuthStore
	QUICCongestionControl string
	QUICCwnd              int
	QUICBBRProfile        string
}

type Service struct {
	ctx                   context.Context
	logger                logger.ContextLogger
	handler               Handler
	authStore             auth.AuthStore
	quicCongestionControl string
	quicCwnd              int
	quicBBRProfile        string
	httpServer            *http.Server
	h3Server              *http3.Server
	tcpListener           net.Listener
	tlsListener           net.Listener
	udpConn               net.PacketConn
}

func NewService(options ServiceOptions) *Service {
	return &Service{
		ctx:                   options.Ctx,
		logger:                options.Logger,
		handler:               options.Handler,
		authStore:             options.AuthStore,
		quicCongestionControl: options.QUICCongestionControl,
		quicCwnd:              options.QUICCwnd,
		quicBBRProfile:        options.QUICBBRProfile,
	}
}

// Start serves MASQUE over HTTP/1.1 and HTTP/2 on tcpListener and over HTTP/3
// on udpConn. Either listener may be nil.
func (s *Service) Start(tcpListener net.Listener, udpConn net.PacketConn, tlsConfig *tls.Config) error {
	if tcpListener != nil {
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetHTTP2(true)
		// Enable HTTP/2 support unconditionally on the server.
		//
		// Note that this usage is limited to our own net/http fork
		// The standard library also needs to mask the tls.Conn type for the conn returned by the Listener.
		// see: https://github.com/golang/go/issues/79293#issuecomment-4426393534
		protocols.SetUnencryptedHTTP2(true)
		s.httpServer = &http.Server{
			Handler:     s,
			IdleTimeout: DefaultSessionTimeout,
			BaseContext: func(net.Listener) context.Context {
				return s.ctx
			},
			Protocols: protocols,
		}
		listener := tcpListener
		s.tcpListener = tcpListener
		if tlsConfig != nil {
			tcpTLSConfig := tlsConfig.Clone()
			if len(tcpTLSConfig.NextProtos) == 0 {
				// standard MASQUE clients pick HTTP/2 through ALPN
				tcpTLSConfig.NextProtos = []string{"h2", "http/1.1"}
			}
			listener = tls.NewListener(listener, tcpTLSConfig)
			s.tlsListener = listener
		}
		go func() {
			sErr := s.httpServer.Serve(listener)
			if sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
				s.logger.ErrorContext(s.ctx, "HTTP server close: ", sErr)
			}
		}()
	}
	if udpConn != nil {
		err := s.configHTTP3Server(tlsConfig, udpConn)
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) configHTTP3Server(tlsConfig *tls.Config, udpConn net.PacketConn) error {
	if tlsConfig == nil {
		return errors.New("masque: HTTP/3 requires a TLS config")
	}
	tlsConfig = http3.ConfigureTLSConfig(tlsConfig)
	quicListener, err := quic.ListenEarly(udpConn, tlsConfig, &quic.Config{
		Versions:           []quic.Version{quic.Version1},
		MaxIdleTimeout:     DefaultQuicMaxIdleTimeout,
		MaxIncomingStreams: 1 << 60,
		Allow0RTT:          true,
		// CONNECT-UDP and CONNECT-IP map HTTP Datagrams onto QUIC datagrams
		EnableDatagrams: true,
	})
	if err != nil {
		return err
	}
	h3Server := &http3.Server{
		Handler:         s,
		IdleTimeout:     DefaultSessionTimeout,
		EnableDatagrams: true,
		ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
			tuicCommon.SetCongestionController(conn, s.quicCongestionControl, s.quicCwnd, s.quicBBRProfile)
			return ctx
		},
	}
	s.h3Server = h3Server
	s.udpConn = udpConn
	go func() {
		sErr := h3Server.ServeListener(quicListener)
		if sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			s.logger.ErrorContext(s.ctx, "HTTP3 server close: ", sErr)
		}
	}()
	return nil
}

func (s *Service) Close() error {
	var shutdownErr error
	if s.httpServer != nil {
		const shutdownTimeout = 5 * time.Second
		ctx, cancel := context.WithTimeout(s.ctx, shutdownTimeout)
		shutdownErr = s.httpServer.Shutdown(ctx)
		cancel()
		if errors.Is(shutdownErr, http.ErrServerClosed) {
			shutdownErr = nil
		}
	}
	closeErr := common.Close(
		common.PtrOrNil(s.httpServer),
		s.tlsListener,
		s.tcpListener,
		common.PtrOrNil(s.h3Server),
		s.udpConn,
	)
	return E.Errors(shutdownErr, closeErr)
}

func (s *Service) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	ctx := request.Context()
	username, authorized := s.authenticate(request)
	if !authorized {
		writer.Header().Set("Proxy-Authenticate", `Basic realm="masque"`)
		writer.WriteHeader(http.StatusProxyAuthRequired)
		s.logger.ErrorContext(ctx, E.New("authorization failed from ", request.RemoteAddr))
		return
	}
	if username != "" {
		ctx = singAuth.ContextWithUser(ctx, username)
	}
	if request.Method != http.MethodConnect {
		writer.WriteHeader(http.StatusMethodNotAllowed)
		s.logger.DebugContext(ctx, "unexpected HTTP method ", request.Method, " from ", request.RemoteAddr)
		return
	}

	switch protocol := requestProtocol(request); protocol {
	case "":
		// Cloudflare's flavor requests CONNECT-IP without the :protocol pseudo
		// header, so it is only distinguishable by this request header.
		if strings.EqualFold(request.Header.Get(cfConnectProtoHeader), cfConnectIPProto) {
			s.handleConnectIP(ctx, writer, request)
			return
		}
		s.handleConnect(ctx, writer, request)
	case ProtocolConnectUDP:
		s.handleConnectUDP(ctx, writer, request)
	case ProtocolConnectIP:
		s.handleConnectIP(ctx, writer, request)
	default:
		writer.WriteHeader(http.StatusNotImplemented)
		s.logger.DebugContext(ctx, "unsupported CONNECT protocol ", protocol, " from ", request.RemoteAddr)
	}
}

// authenticate verifies the Proxy-Authorization header. An empty username is
// returned when the listener runs without authentication.
func (s *Service) authenticate(request *http.Request) (username string, authorized bool) {
	if s.authStore == nil {
		return "", true
	}
	authenticator := s.authStore.Authenticator()
	if authenticator == nil { // authentication disabled
		return "", true
	}
	username, password, found := parseBasicAuth(request.Header.Get("Proxy-Authorization"))
	if !found || !authenticator.Verify(username, password) {
		return "", false
	}
	return username, true
}

// requestProtocol returns the :protocol pseudo header of an extended CONNECT
// request (RFC 8441 for HTTP/2, RFC 9220 for HTTP/3), or an empty string for a
// classic CONNECT.
//
// The two HTTP stacks surface it differently: the HTTP/2 server copies it into
// the header map, while the HTTP/3 server puts it into Request.Proto.
func requestProtocol(request *http.Request) string {
	if protocol := request.Header.Get(":protocol"); protocol != "" {
		return protocol
	}
	switch request.Proto {
	case "HTTP/1.0", "HTTP/1.1", "HTTP/2.0", "HTTP/3.0":
		return ""
	default:
		return request.Proto
	}
}

// parseBasicAuth parses an HTTP Basic Authentication string.
// "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==" returns ("Aladdin", "open sesame", true).
func parseBasicAuth(auth string) (username, password string, ok bool) {
	const prefix = "Basic "
	// Case insensitive prefix match. See Issue 22736.
	if len(auth) < len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return "", "", false
	}
	c, err := base64.StdEncoding.DecodeString(auth[len(prefix):])
	if err != nil {
		return "", "", false
	}
	username, password, ok = strings.Cut(string(c), ":")
	if !ok {
		return "", "", false
	}
	return username, password, true
}

// BuildBasicAuth builds the Proxy-Authorization header value for a MASQUE client.
func BuildBasicAuth(username, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
}
