package inbound

import (
	"strings"

	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/masque"
	"github.com/metacubex/mihomo/log"
)

type MasqueOption struct {
	BaseOption
	Users                AuthUsers `inbound:"users,omitempty"`
	Certificate          string    `inbound:"certificate"`
	PrivateKey           string    `inbound:"private-key"`
	ClientAuthType       string    `inbound:"client-auth-type,omitempty"`
	ClientAuthCert       string    `inbound:"client-auth-cert,omitempty"`
	EchKey               string    `inbound:"ech-key,omitempty"`
	Network              []string  `inbound:"network,omitempty"`
	CongestionController string    `inbound:"congestion-controller,omitempty"`
	CWND                 int       `inbound:"cwnd,omitempty"`
	BBRProfile           string    `inbound:"bbr-profile,omitempty"`
}

func (o MasqueOption) Equal(config C.InboundConfig) bool {
	return optionToString(o) == optionToString(config)
}

type Masque struct {
	*Base
	config *MasqueOption
	l      *masque.Listener
	ms     LC.MasqueServer
}

func NewMasque(options *MasqueOption) (*Masque, error) {
	base, err := NewBase(&options.BaseOption)
	if err != nil {
		return nil, err
	}
	return &Masque{
		Base:   base,
		config: options,
		ms: LC.MasqueServer{
			Enable:               true,
			Listen:               base.RawAddress(),
			AuthStore:            options.Users.GetAuthStore(),
			Certificate:          options.Certificate,
			PrivateKey:           options.PrivateKey,
			ClientAuthType:       options.ClientAuthType,
			ClientAuthCert:       options.ClientAuthCert,
			EchKey:               options.EchKey,
			Network:              options.Network,
			CongestionController: options.CongestionController,
			CWND:                 options.CWND,
			BBRProfile:           options.BBRProfile,
		},
	}, nil
}

// Config implements constant.InboundListener
func (m *Masque) Config() C.InboundConfig {
	return m.config
}

// Address implements constant.InboundListener
func (m *Masque) Address() string {
	var addrList []string
	if m.l != nil {
		for _, addr := range m.l.AddrList() {
			addrList = append(addrList, addr.String())
		}
	}
	return strings.Join(addrList, ",")
}

// Listen implements constant.InboundListener
func (m *Masque) Listen(tunnel C.Tunnel) error {
	var err error
	m.l, err = masque.New(m.ms, m.ListenConfig(), tunnel, m.Additions()...)
	if err != nil {
		return err
	}
	log.Infoln("Masque[%s] proxy listening at: %s", m.Name(), m.Address())
	return nil
}

// Close implements constant.InboundListener
func (m *Masque) Close() error {
	return m.l.Close()
}

var _ C.InboundListener = (*Masque)(nil)
