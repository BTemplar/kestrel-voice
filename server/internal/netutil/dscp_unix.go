//go:build !windows

package netutil

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

// SetDSCP sets IP_TOS and IPV6_TCLASS to tos (e.g. 0xB8).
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
		e4 := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, tos)
		e6 := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS, tos)
		if e4 != nil && e6 != nil {
			sockErr = e4
		}
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return sockErr
}
