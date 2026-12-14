package gateway

import "exit.host/pilot/internal/doh"

type Resolve = doh.Resolve

var errDNS = doh.ErrDNS
var resolvePair = doh.Pair

func NewResolver() Resolve { return doh.New(nil) }
