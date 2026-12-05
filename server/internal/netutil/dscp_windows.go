//go:build windows

package netutil

import (
	"errors"
	"net"

	"golang.org/x/sys/windows"
)

const ipv6TClass = 39 // IPV6_TCLASS on Windows

// SetDSCP sets IP_TOS (and IPV6_TCLASS for dual-stack/IPv6 sockets) to tos (e.g. 0xB8).
func SetDSCP(conn *net.UDPConn, tos int) error {
	if conn == nil {
		return errors.New("nil UDPConn")
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		e4 := windows.SetsockoptInt(h, windows.IPPROTO_IP, windows.IP_TOS, tos)
		e6 := windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6TClass, tos)
		if e4 != nil && e6 != nil {
			sockErr = e4
		}
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return sockErr
}
