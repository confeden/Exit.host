//go:build linux

package gateway

import (
	"net"
	"syscall"
	"testing"
	"time"
)

func TestAcceptedTCPHasNoRadioKeepalive(t *testing.T) {
	l, err := listenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	d := net.Dialer{Timeout: time.Second, KeepAlive: -1}
	client, err := d.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	fd, err := server.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var enabled int
	var optionError error
	if err = fd.Control(func(s uintptr) {
		enabled, optionError = syscall.GetsockoptInt(int(s), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE)
	}); err != nil || optionError != nil || enabled != 0 {
		t.Fatalf("unexpected SO_KEEPALIVE=%d (control=%v option=%v)", enabled, err, optionError)
	}
}
