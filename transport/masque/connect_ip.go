package masque

// CONNECT-IP (RFC 9484) is recognized but not yet proxied.
//
// Landing it needs three pieces that are deliberately out of scope for now:
//
//   - the server side of the tunnel, which github.com/metacubex/connect-ip-go
//     already provides: connectip.ParseRequest + (&connectip.Proxy{}).Proxy(w, r)
//     hands back a *connectip.Conn with AssignAddresses, AdvertiseRoute,
//     ReadPacket and WritePacket;
//   - an address pool handing every client its own prefix, advertised with
//     ADDRESS_ASSIGN, plus the routes advertised with ROUTE_ADVERTISEMENT;
//   - an IP stack turning the raw packets back into flows for the tunnel. The
//     sing-tun Tun interface is just io.ReadWriter + Close, so a virtual device
//     backed by the connectip.Conn can be passed to tun.NewStack("gvisor", ...)
//     with the sing listener handler. That path needs the with_gvisor build tag.
//
// Until then both the standard and the Cloudflare flavor are answered with 501
// so that clients fail fast with a clear reason instead of hanging.

import (
	"context"
	"net/url"
	"strings"

	"github.com/metacubex/http"
	E "github.com/metacubex/sing/common/exceptions"
)

// ConnectIPTarget is the target of a CONNECT-IP request. A wildcard target and
// a wildcard protocol are encoded as "*" in the URI template.
type ConnectIPTarget struct {
	Target     string
	IPProto    string
	Cloudflare bool
}

func (s *Service) handleConnectIP(ctx context.Context, writer http.ResponseWriter, request *http.Request) {
	target, err := parseConnectIPTarget(request)
	if err != nil {
		writer.WriteHeader(http.StatusBadRequest)
		s.logger.ErrorContext(ctx, E.Cause(err, "parse CONNECT-IP request from ", request.RemoteAddr))
		return
	}
	if err = checkCapsuleProtocol(request); err != nil {
		writer.WriteHeader(http.StatusBadRequest)
		s.logger.ErrorContext(ctx, E.Cause(err, "CONNECT-IP request from ", request.RemoteAddr))
		return
	}
	writer.WriteHeader(http.StatusNotImplemented)
	flavor := "CONNECT-IP"
	if target.Cloudflare {
		flavor = "CONNECT-IP (Cloudflare flavor)"
	}
	s.logger.WarnContext(ctx, "rejected ", flavor, " request for target ", target.Target,
		" from ", request.RemoteAddr, ": IP tunneling is not implemented yet")
}

// parseConnectIPTarget extracts the target of the default CONNECT-IP URI
// template: /.well-known/masque/ip/{target}/{ipproto}/
//
// Cloudflare's flavor uses a classic CONNECT without a path, so only the
// request header identifies it.
func parseConnectIPTarget(request *http.Request) (ConnectIPTarget, error) {
	if strings.EqualFold(request.Header.Get(cfConnectProtoHeader), cfConnectIPProto) {
		return ConnectIPTarget{Target: "*", IPProto: "*", Cloudflare: true}, nil
	}
	path := request.URL.EscapedPath()
	if !strings.HasPrefix(path, ConnectIPPath) {
		return ConnectIPTarget{}, E.New("unexpected CONNECT-IP path: ", path)
	}
	// the template ends with a slash, so the remainder splits into
	// {target}, {ipproto} and a trailing empty segment
	segments := strings.Split(strings.TrimPrefix(path, ConnectIPPath), "/")
	if len(segments) != 3 || segments[2] != "" {
		return ConnectIPTarget{}, E.New("unexpected CONNECT-IP path: ", path)
	}
	target, err := url.PathUnescape(segments[0])
	if err != nil || target == "" {
		return ConnectIPTarget{}, E.New("invalid target in path: ", path)
	}
	ipproto, err := url.PathUnescape(segments[1])
	if err != nil || ipproto == "" {
		return ConnectIPTarget{}, E.New("invalid ipproto in path: ", path)
	}
	return ConnectIPTarget{Target: target, IPProto: ipproto}, nil
}
