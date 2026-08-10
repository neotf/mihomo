package masque

import (
	_ "unsafe" // for go:linkname

	_ "github.com/metacubex/http"       // for go:linkname
	_ "github.com/metacubex/http/http2" // for go:linkname
)

// disableExtendedConnectProtocol aliases the unexported switch of the same name
// in github.com/metacubex/http/http2.
//
// CONNECT-UDP (RFC 9298) and CONNECT-IP (RFC 9484) ride on extended CONNECT
// (RFC 8441) when carried over HTTP/2, and a server may only accept those
// requests after announcing SETTINGS_ENABLE_CONNECT_PROTOCOL. Go turned that
// announcement off by default (golang/go#71128) and left only the
// GODEBUG=http2xconnect=1 escape hatch, read once at package init, so there is
// no per-server API to turn it back on.
//
// Without it the HTTP/2 half of the MASQUE listener could serve plain CONNECT
// and nothing else: every standards-compliant client — including the HTTP/2
// fallback of Apple's network relays — would fail to proxy UDP, reporting
// "extended connect not supported by peer".
//
// Flipping it is process wide. Every other HTTP/2 server in mihomo starts
// announcing the setting too, which makes browsers bootstrap WebSockets with
// extended CONNECT instead of an HTTP/1.1 Upgrade. The RESTful API behind
// external-controller-tls does speak HTTP/2 and implements only the HTTP/1.1
// Upgrade handshake, so browser dashboards talking to it over TLS lose their
// live traffic/logs/connections streams, with no fallback.
//
//go:linkname disableExtendedConnectProtocol github.com/metacubex/http/http2.disableExtendedConnectProtocol
var disableExtendedConnectProtocol bool

// bundledDisableExtendedConnectProtocol aliases the same switch in the copy of
// the HTTP/2 implementation bundled into net/http itself. http.Server serves
// HTTP/2 from that copy, not from the http2 package, so both have to be set.
//
//go:linkname bundledDisableExtendedConnectProtocol github.com/metacubex/http.http2disableExtendedConnectProtocol
var bundledDisableExtendedConnectProtocol bool

func init() {
	// package init runs before any server accepts a connection, so these writes
	// never race with the HTTP/2 servers reading them
	disableExtendedConnectProtocol = false
	bundledDisableExtendedConnectProtocol = false
}
