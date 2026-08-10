package masque

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/auth"
	"github.com/metacubex/mihomo/component/ca"
	authStore "github.com/metacubex/mihomo/listener/auth"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/http"
	"github.com/metacubex/http/http2"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/sing/common/buf"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/network"
	"github.com/metacubex/tls"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testUser     = "test"
	testPassword = "test-password"
)

// echoHandler echoes everything back and records the destination it was asked
// to reach.
type echoHandler struct {
	tcpDestination chan M.Socksaddr
	udpDestination chan M.Socksaddr
}

func newEchoHandler() *echoHandler {
	return &echoHandler{
		tcpDestination: make(chan M.Socksaddr, 4),
		udpDestination: make(chan M.Socksaddr, 4),
	}
}

func (h *echoHandler) NewConnection(_ context.Context, conn net.Conn, metadata M.Metadata) error {
	h.tcpDestination <- metadata.Destination
	defer conn.Close()
	_, err := io.Copy(conn, conn)
	return err
}

func (h *echoHandler) NewPacketConnection(_ context.Context, conn network.PacketConn, metadata M.Metadata) error {
	h.udpDestination <- metadata.Destination
	defer conn.Close()
	for {
		buffer := buf.NewSize(2048)
		destination, err := conn.ReadPacket(buffer)
		if err != nil {
			buffer.Release()
			return err
		}
		if err = conn.WritePacket(buffer, destination); err != nil {
			return err
		}
	}
}

type testService struct {
	tcpAddr   string
	udpAddr   string
	handler   *echoHandler
	clientTLS *tls.Config
}

func startTestService(t *testing.T) *testService {
	t.Helper()

	certificate, privateKey, fingerprint, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	require.NoError(t, err)
	keyPair, err := tls.X509KeyPair([]byte(certificate), []byte(privateKey))
	require.NoError(t, err)
	clientTLS, err := ca.GetTLSConfig(ca.Option{Fingerprint: fingerprint})
	require.NoError(t, err)

	tcpListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	handler := newEchoHandler()
	service := NewService(ServiceOptions{
		Ctx:     context.Background(),
		Logger:  log.SingLogger,
		Handler: handler,
		AuthStore: authStore.NewAuthStore(auth.NewAuthenticator([]auth.AuthUser{
			{User: testUser, Pass: testPassword},
		})),
	})
	err = service.Start(tcpListener, udpConn, &tls.Config{Certificates: []tls.Certificate{keyPair}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = service.Close() })

	return &testService{
		tcpAddr:   tcpListener.Addr().String(),
		udpAddr:   udpConn.LocalAddr().String(),
		handler:   handler,
		clientTLS: clientTLS,
	}
}

func (s *testService) tlsDial(t *testing.T, alpn string) *tls.Conn {
	t.Helper()
	tlsConfig := s.clientTLS.Clone()
	tlsConfig.NextProtos = []string{alpn}
	conn, err := net.Dial("tcp", s.tcpAddr)
	require.NoError(t, err)
	tlsConn := tls.Client(conn, tlsConfig)
	if err = tlsConn.HandshakeContext(context.Background()); err != nil {
		_ = conn.Close()
		require.NoError(t, err)
	}
	require.Equal(t, alpn, tlsConn.ConnectionState().NegotiatedProtocol)
	t.Cleanup(func() { _ = tlsConn.Close() })
	return tlsConn
}

func (s *testService) h3ClientConn(t *testing.T) *http3.ClientConn {
	t.Helper()
	tlsConfig := s.clientTLS.Clone()
	tlsConfig.NextProtos = []string{http3.NextProtoH3}
	quicConn, err := quic.DialAddrEarly(context.Background(), s.udpAddr, tlsConfig, &quic.Config{
		EnableDatagrams: true,
	})
	require.NoError(t, err)
	transport := &http3.Transport{EnableDatagrams: true}
	t.Cleanup(func() { _ = transport.Close() })
	return transport.NewClientConn(quicConn)
}

// h2Request opens a full duplex HTTP/2 request against the proxy. The returned
// writer feeds the request body and the response body is the read side.
func (s *testService) h2Request(t *testing.T, url, host, protocol string, authorize bool) (*io.PipeWriter, *http.Response, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	reader, writer := io.Pipe()
	request, err := http.NewRequestWithContext(ctx, http.MethodConnect, url, reader)
	require.NoError(t, err)
	request.Host = host
	request.ContentLength = -1
	if protocol != "" {
		request.Header.Set(":protocol", protocol)
		request.Header.Set(CapsuleProtocolHeader, capsuleProtocolHeaderValue)
	}
	if authorize {
		request.Header.Set("Proxy-Authorization", BuildBasicAuth(testUser, testPassword))
	}
	response, err := s.h2ClientConn(t).RoundTrip(request)
	if err != nil {
		cancel()
		require.NoError(t, err)
	}
	require.Equal(t, 2, response.ProtoMajor, "request must be carried over HTTP/2")
	return writer, response, cancel
}

// h2ClientConn returns an HTTP/2 connection to the proxy.
//
// Requests go straight to the http2 package: extended CONNECT carries the
// :protocol pseudo header in Request.Header, and both http.Transport and
// http.ClientConn reject that as an invalid header field name.
func (s *testService) h2ClientConn(t *testing.T) *http2.ClientConn {
	t.Helper()
	transport := &http2.Transport{}
	clientConn, err := transport.NewClientConn(s.tlsDial(t, "h2"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = clientConn.Close() })
	return clientConn
}

func (s *testService) h3Request(t *testing.T, url, host, protocol string, authorize bool) (*http3.RequestStream, *http.Response) {
	t.Helper()
	clientConn := s.h3ClientConn(t)
	select {
	case <-clientConn.ReceivedSettings():
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for HTTP/3 settings")
	}
	stream, err := clientConn.OpenRequestStream(context.Background())
	require.NoError(t, err)
	request, err := http.NewRequest(http.MethodConnect, url, nil)
	require.NoError(t, err)
	request.Host = host
	request.Proto = protocol // the HTTP/3 client takes :protocol from Request.Proto
	if protocol != "" {
		request.Header.Set(CapsuleProtocolHeader, capsuleProtocolHeaderValue)
	}
	if authorize {
		request.Header.Set("Proxy-Authorization", BuildBasicAuth(testUser, testPassword))
	}
	require.NoError(t, stream.SendRequestHeader(request))
	response, err := stream.ReadResponse()
	require.NoError(t, err)
	return stream, response
}

func testEcho(t *testing.T, writer io.Writer, reader io.Reader) {
	t.Helper()
	payload := []byte("hello masque")
	_, err := writer.Write(payload)
	require.NoError(t, err)
	echo := make([]byte, len(payload))
	_, err = io.ReadFull(reader, echo)
	require.NoError(t, err)
	assert.Equal(t, payload, echo)
}

func testDatagramEcho(t *testing.T, stream datagramStream) {
	t.Helper()
	payload := []byte("hello datagram")
	require.NoError(t, stream.SendDatagram(append([]byte{0}, payload...)))
	received, err := stream.ReceiveDatagram(context.Background())
	require.NoError(t, err)
	require.NotEmpty(t, received)
	assert.Equal(t, byte(0), received[0], "context ID must be zero")
	assert.Equal(t, payload, received[1:])
}

func TestServiceConnectHTTP1(t *testing.T) {
	service := startTestService(t)

	conn := service.tlsDial(t, "http/1.1")

	_, err := fmt.Fprintf(conn, "CONNECT 1.2.3.4:80 HTTP/1.1\r\nHost: 1.2.3.4:80\r\nProxy-Authorization: %s\r\n\r\n",
		BuildBasicAuth(testUser, testPassword))
	require.NoError(t, err)

	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)

	assert.Equal(t, "1.2.3.4:80", (<-service.handler.tcpDestination).String())
	testEcho(t, conn, conn)
}

func TestServiceConnectHTTP2(t *testing.T) {
	service := startTestService(t)
	writer, response, cancel := service.h2Request(t, "https://1.2.3.4:80", "1.2.3.4:80", "", true)
	defer cancel()
	defer response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)

	assert.Equal(t, "1.2.3.4:80", (<-service.handler.tcpDestination).String())
	testEcho(t, writer, response.Body)
}

func TestServiceConnectHTTP3(t *testing.T) {
	service := startTestService(t)
	stream, response := service.h3Request(t, "https://1.2.3.4:80", "1.2.3.4:80", "", true)
	defer stream.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)

	assert.Equal(t, "1.2.3.4:80", (<-service.handler.tcpDestination).String())
	testEcho(t, stream, stream)
}

func TestServiceConnectUDPHTTP2(t *testing.T) {
	service := startTestService(t)
	url := "https://proxy.example" + ConnectUDPPath + "1.2.3.4/5678/"
	writer, response, cancel := service.h2Request(t, url, "proxy.example", ProtocolConnectUDP, true)
	defer cancel()
	require.Equal(t, http.StatusOK, response.StatusCode)
	assert.Equal(t, capsuleProtocolHeaderValue, response.Header.Get(CapsuleProtocolHeader))

	stream := newClientCapsuleStream(writer, response.Body, cancel)
	defer stream.Close()

	assert.Equal(t, "1.2.3.4:5678", (<-service.handler.udpDestination).String())
	testDatagramEcho(t, stream)
}

func TestServiceConnectUDPHTTP3(t *testing.T) {
	service := startTestService(t)
	url := "https://proxy.example" + ConnectUDPPath + "1.2.3.4/5678/"
	stream, response := service.h3Request(t, url, "proxy.example", ProtocolConnectUDP, true)
	defer stream.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
	assert.Equal(t, capsuleProtocolHeaderValue, response.Header.Get(CapsuleProtocolHeader))

	assert.Equal(t, "1.2.3.4:5678", (<-service.handler.udpDestination).String())
	testDatagramEcho(t, stream)
}

func TestServiceConnectUDPBadTarget(t *testing.T) {
	service := startTestService(t)
	url := "https://proxy.example" + ConnectUDPPath + "1.2.3.4/not-a-port/"
	_, response, cancel := service.h2Request(t, url, "proxy.example", ProtocolConnectUDP, true)
	defer cancel()
	defer response.Body.Close()
	assert.Equal(t, http.StatusBadRequest, response.StatusCode)
}

// CONNECT-IP is recognized but not implemented yet, see connect_ip.go.
func TestServiceConnectIPNotImplemented(t *testing.T) {
	service := startTestService(t)
	url := "https://proxy.example" + ConnectIPPath + "*/*/"

	t.Run("HTTP2", func(t *testing.T) {
		_, response, cancel := service.h2Request(t, url, "proxy.example", ProtocolConnectIP, true)
		defer cancel()
		defer response.Body.Close()
		assert.Equal(t, http.StatusNotImplemented, response.StatusCode)
	})
	t.Run("HTTP3", func(t *testing.T) {
		stream, response := service.h3Request(t, url, "proxy.example", ProtocolConnectIP, true)
		defer stream.Close()
		assert.Equal(t, http.StatusNotImplemented, response.StatusCode)
	})
	t.Run("Cloudflare", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		reader, _ := io.Pipe()
		request, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://proxy.example", reader)
		require.NoError(t, err)
		request.Host = "proxy.example"
		request.ContentLength = -1
		request.Header.Set(cfConnectProtoHeader, cfConnectIPProto)
		request.Header.Set("Proxy-Authorization", BuildBasicAuth(testUser, testPassword))
		response, err := service.h2ClientConn(t).RoundTrip(request)
		require.NoError(t, err)
		defer response.Body.Close()
		assert.Equal(t, http.StatusNotImplemented, response.StatusCode)
	})
}

func TestServiceUnauthorized(t *testing.T) {
	service := startTestService(t)

	t.Run("Missing", func(t *testing.T) {
		_, response, cancel := service.h2Request(t, "https://1.2.3.4:80", "1.2.3.4:80", "", false)
		defer cancel()
		defer response.Body.Close()
		assert.Equal(t, http.StatusProxyAuthRequired, response.StatusCode)
	})
	t.Run("Wrong", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		reader, _ := io.Pipe()
		request, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://1.2.3.4:80", reader)
		require.NoError(t, err)
		request.Host = "1.2.3.4:80"
		request.ContentLength = -1
		request.Header.Set("Proxy-Authorization", BuildBasicAuth(testUser, "wrong"))
		response, err := service.h2ClientConn(t).RoundTrip(request)
		require.NoError(t, err)
		defer response.Body.Close()
		assert.Equal(t, http.StatusProxyAuthRequired, response.StatusCode)
	})
}

func TestRequestProtocol(t *testing.T) {
	h2Request := &http.Request{Proto: "HTTP/2.0", Header: http.Header{}}
	assert.Equal(t, "", requestProtocol(h2Request))
	h2Request.Header.Set(":protocol", ProtocolConnectUDP)
	assert.Equal(t, ProtocolConnectUDP, requestProtocol(h2Request))

	// the HTTP/3 server reports the :protocol pseudo header in Request.Proto
	h3Request := &http.Request{Proto: "HTTP/3.0", Header: http.Header{}}
	assert.Equal(t, "", requestProtocol(h3Request))
	h3Request.Proto = ProtocolConnectIP
	assert.Equal(t, ProtocolConnectIP, requestProtocol(h3Request))
}

func TestParseConnectUDPTarget(t *testing.T) {
	for _, testCase := range []struct {
		path     string
		expected string
	}{
		{ConnectUDPPath + "1.2.3.4/53/", "1.2.3.4:53"},
		{ConnectUDPPath + "example.com/443/", "example.com:443"},
		{ConnectUDPPath + "2001%3Adb8%3A%3A1/53/", "[2001:db8::1]:53"},
	} {
		request, err := http.NewRequest(http.MethodConnect, "https://proxy.example"+testCase.path, nil)
		require.NoError(t, err)
		destination, err := parseConnectUDPTarget(request.URL)
		require.NoError(t, err, testCase.path)
		assert.Equal(t, testCase.expected, destination.String())
	}

	for _, path := range []string{
		"/wrong/prefix/",
		ConnectUDPPath + "1.2.3.4/53",     // missing trailing slash
		ConnectUDPPath + "1.2.3.4/0/",     // port zero
		ConnectUDPPath + "1.2.3.4/70000/", // port out of range
		ConnectUDPPath + "/53/",           // empty host
	} {
		request, err := http.NewRequest(http.MethodConnect, "https://proxy.example"+path, nil)
		require.NoError(t, err)
		_, err = parseConnectUDPTarget(request.URL)
		assert.Error(t, err, path)
	}
}
