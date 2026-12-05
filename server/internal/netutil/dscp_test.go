package netutil

import (
	"testing"

	"kvp-server/internal/proto"
)

func TestListenUDPWithDSCP(t *testing.T) {
	conn, err := ListenUDPWithDSCP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenUDPWithDSCP: %v", err)
	}
	defer conn.Close()

	if err := SetDSCP(conn, proto.DSCPTOSByte); err != nil {
		t.Logf("SetDSCP returned non-fatal OS notice: %v", err)
	}
}
