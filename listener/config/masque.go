package config

import (
	"encoding/json"

	"github.com/metacubex/mihomo/component/auth"
)

type MasqueServer struct {
	Enable               bool     `yaml:"enable" json:"enable"`
	Listen               string   `yaml:"listen" json:"listen"`
	Certificate          string   `yaml:"certificate" json:"certificate"`
	PrivateKey           string   `yaml:"private-key" json:"private-key"`
	ClientAuthType       string   `yaml:"client-auth-type" json:"client-auth-type,omitempty"`
	ClientAuthCert       string   `yaml:"client-auth-cert" json:"client-auth-cert,omitempty"`
	EchKey               string   `yaml:"ech-key" json:"ech-key,omitempty"`
	Network              []string `yaml:"network" json:"network,omitempty"`
	CongestionController string   `yaml:"congestion-controller" json:"congestion-controller,omitempty"`
	CWND                 int      `yaml:"cwnd" json:"cwnd,omitempty"`
	BBRProfile           string   `yaml:"bbr-profile" json:"bbr-profile,omitempty"`

	AuthStore auth.AuthStore `yaml:"-" json:"-"`
}

func (m MasqueServer) String() string {
	b, _ := json.Marshal(m)
	return string(b)
}
