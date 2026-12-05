package proto

import (
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

var (
	ErrBadInviteURL   = errors.New("kvp: invalid kvp:// invite link")
	ErrBadRecoveryKey = errors.New("kvp: invalid recovery key")
)

type ParsedInviteLink struct {
	Host            string
	Port            uint16
	ServerPubKey    [32]byte
	ServerPubKeyB64 string
	InviteCode      string
}

// FormatInviteURL formats kvp://<host>:<port>?pk=<base64url>[&inv=<code>].
func FormatInviteURL(host string, port uint16, sPub [32]byte, inviteCode string) string {
	if port == 0 {
		port = DefaultPort
	}
	pk := base64.RawURLEncoding.EncodeToString(sPub[:])
	hostPort := net.JoinHostPort(host, strconv.Itoa(int(port)))
	u := fmt.Sprintf("kvp://%s?pk=%s", hostPort, pk)
	if inviteCode != "" {
		u += "&inv=" + url.QueryEscape(inviteCode)
	}
	return u
}

// ParseInviteURL parses a kvp:// link per docs/protocol.md §8.1 (no legacy vc:// support).
func ParseInviteURL(raw string) (*ParsedInviteLink, error) {
	idx := strings.Index(raw, "://")
	if idx <= 0 || !strings.EqualFold(raw[:idx], "kvp") {
		return nil, ErrBadInviteURL
	}
	u, err := url.Parse("kvp://" + raw[idx+3:])
	if err != nil || u.Host == "" {
		return nil, ErrBadInviteURL
	}

	host := u.Hostname()
	if host == "" {
		return nil, ErrBadInviteURL
	}
	port := DefaultPort
	if portStr := u.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, ErrBadInviteURL
		}
		port = uint16(p)
	}

	q := u.Query()
	pkStr := q.Get("pk")
	if pkStr == "" {
		return nil, ErrBadInviteURL
	}
	pkBytes, err := base64.RawURLEncoding.DecodeString(pkStr)
	if err != nil || len(pkBytes) != 32 {
		return nil, ErrBadInviteURL
	}
	var pk [32]byte
	copy(pk[:], pkBytes)

	return &ParsedInviteLink{
		Host:            host,
		Port:            port,
		ServerPubKey:    pk,
		ServerPubKeyB64: pkStr,
		InviteCode:      q.Get("inv"),
	}, nil
}

// EncodeRecoveryKey encodes a 32-byte Ed25519 seed into the 56-char hyphenated Base32 recovery key.
func EncodeRecoveryKey(seed [32]byte) string {
	chk := blake2b256(nil, []byte("KVP-RECOVERY-v1"), seed[:])
	var buf [35]byte
	copy(buf[:32], seed[:])
	copy(buf[32:35], chk[:3])

	raw := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf[:])
	var parts [14]string
	for i := 0; i < 14; i++ {
		parts[i] = raw[i*4 : (i+1)*4]
	}
	return strings.Join(parts[:], "-")
}

// DecodeRecoveryKey validates and decodes a recovery key back into a 32-byte Ed25519 seed.
func DecodeRecoveryKey(rk string) ([32]byte, error) {
	var seed [32]byte
	cleaned := strings.ToUpper(strings.NewReplacer("-", "", " ", "", "\t", "", "\n", "", "\r", "").Replace(rk))
	if len(cleaned) != 56 {
		return seed, ErrBadRecoveryKey
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleaned)
	if err != nil || len(raw) != 35 {
		return seed, ErrBadRecoveryKey
	}
	copy(seed[:], raw[:32])
	chk := blake2b256(nil, []byte("KVP-RECOVERY-v1"), seed[:])
	if subtle.ConstantTimeCompare(raw[32:35], chk[:3]) != 1 {
		return [32]byte{}, ErrBadRecoveryKey
	}
	return seed, nil
}
