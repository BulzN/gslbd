//go:build !linux

package dnsserver

import "net"

// Only Linux spreads packets across SO_REUSEPORT sockets. Elsewhere (dev
// machines) one socket is drained by several goroutines.
const reusePort = false

var listenConfig net.ListenConfig
