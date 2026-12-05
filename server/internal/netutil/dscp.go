package netutil

import (
	"net"

	"kvp-server/internal/proto"
)

// ListenUDPWithDSCP opens a UDP PacketConn and sets IP_TOS / IPV6_TCLASS to DSCP 0xB8 (EF).
func ListenUDPWithDSCP(addr string) (*net.UDPConn, error) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, net.InvalidAddrError("expected *net.UDPConn")
	}
	_ = SetDSCP(conn, proto.DSCPTOSByte)
	return conn, nil
}
