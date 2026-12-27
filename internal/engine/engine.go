package engine

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/KOBRIjK/proxychecker/internal/node"
)

type Tunnel struct {
	Tag         string
	DialContext func(context.Context, string, string) (net.Conn, error)
}

type Engine interface {
	Protocol() string
	Start(n node.Node) (Tunnel, func(), error)
}

var ErrUnsupportedProtocol = errors.New("unsupported protocol")

func (p *Pool) Find(n node.Node) (Engine, error) {
	if n.Protocol != "vless" {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedProtocol, n.Protocol)
	}
	return p, nil
}
