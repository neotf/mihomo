package inbound_test

import (
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/stretchr/testify/assert"
)

// The MASQUE listener is exercised end to end through its plain CONNECT mode,
// which an ordinary HTTPS proxy client speaks. The CONNECT-UDP and CONNECT-IP
// modes need a MASQUE client, so they are covered against the service directly
// in transport/masque.
func testInboundMasque(t *testing.T, inboundOptions inbound.MasqueOption, outboundOptions outbound.HttpOption) {
	t.Parallel()
	inboundOptions.BaseOption = inbound.BaseOption{
		NameStr: "masque_inbound",
		Listen:  "127.0.0.1",
		Port:    "0",
	}
	inboundOptions.Users = inbound.AuthUsers{{Username: "test", Password: userUUID}}
	in, err := inbound.NewMasque(&inboundOptions)
	if !assert.NoError(t, err) {
		return
	}

	tunnel := NewHttpTestTunnel()
	defer tunnel.Close()

	err = in.Listen(tunnel)
	if !assert.NoError(t, err) {
		return
	}
	defer in.Close()

	addrPort, err := netip.ParseAddrPort(in.Address())
	if !assert.NoError(t, err) {
		return
	}

	outboundOptions.Name = "masque_outbound"
	outboundOptions.Server = addrPort.Addr().String()
	outboundOptions.Port = int(addrPort.Port())
	outboundOptions.UserName = "test"
	outboundOptions.Password = userUUID
	outboundOptions.TLS = true
	outboundOptions.DialerForAPI = tunnel.NewDialer()

	out, err := outbound.NewHttp(outboundOptions)
	if !assert.NoError(t, err) {
		return
	}
	defer out.Close()

	tunnel.DoTest(t, out)
}

func TestInboundMasque_TLS(t *testing.T) {
	inboundOptions := inbound.MasqueOption{
		Certificate: tlsCertificate,
		PrivateKey:  tlsPrivateKey,
	}
	outboundOptions := outbound.HttpOption{
		Fingerprint: tlsFingerprint,
	}
	testInboundMasque(t, inboundOptions, outboundOptions)

	t.Run("mTLS", func(t *testing.T) {
		inboundOptions := inboundOptions
		outboundOptions := outboundOptions
		inboundOptions.ClientAuthCert = tlsAuthCertificate
		outboundOptions.Certificate = tlsAuthCertificate
		outboundOptions.PrivateKey = tlsAuthPrivateKey
		testInboundMasque(t, inboundOptions, outboundOptions)
	})
}

func TestInboundMasque_MissingCertificate(t *testing.T) {
	options := inbound.MasqueOption{
		BaseOption: inbound.BaseOption{NameStr: "masque_inbound", Listen: "127.0.0.1", Port: "0"},
	}
	in, err := inbound.NewMasque(&options)
	if !assert.NoError(t, err) {
		return
	}
	tunnel := NewHttpTestTunnel()
	defer tunnel.Close()
	assert.Error(t, in.Listen(tunnel))
}
