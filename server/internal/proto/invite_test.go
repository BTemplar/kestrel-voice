package proto

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestInviteURLSchemeStrictKVP(t *testing.T) {
	var sPub [32]byte
	for i := range sPub {
		sPub[i] = byte(i + 1)
	}
	pkB64 := base64.RawURLEncoding.EncodeToString(sPub[:])

	formatted := FormatInviteURL("voice.kestrel.local", 42069, sPub, "KVP-ABCD-1234-EFGH")
	if !strings.HasPrefix(formatted, "kvp://voice.kestrel.local:42069?") {
		t.Fatalf("expected kvp:// prefix, got %q", formatted)
	}

	parsed, err := ParseInviteURL(formatted)
	if err != nil {
		t.Fatalf("ParseInviteURL(%q): %v", formatted, err)
	}
	if parsed.Host != "voice.kestrel.local" || parsed.Port != 42069 || parsed.ServerPubKey != sPub || parsed.InviteCode != "KVP-ABCD-1234-EFGH" {
		t.Fatalf("unexpected parsed invite: %+v", parsed)
	}

	// Case-insensitive scheme is allowed per docs/protocol.md §8.1.
	upperURL := "KVP://[::1]:42069?pk=" + pkB64 + "&inv=KVP-0001"
	parsedUpper, err := ParseInviteURL(upperURL)
	if err != nil {
		t.Fatalf("ParseInviteURL(%q): %v", upperURL, err)
	}
	if parsedUpper.Host != "::1" || parsedUpper.Port != 42069 || parsedUpper.InviteCode != "KVP-0001" {
		t.Fatalf("unexpected parsed IPv6 invite: %+v", parsedUpper)
	}

	// Legacy vc:// scheme and any non-kvp scheme must be rejected (no backward compatibility).
	rejected := []string{
		"vc://voice.kestrel.local:42069?pk=" + pkB64 + "&inv=KVP-ABCD",
		"VC://voice.kestrel.local:42069?pk=" + pkB64,
		"udp://voice.kestrel.local:42069?pk=" + pkB64,
		"http://voice.kestrel.local:42069?pk=" + pkB64,
		"voice.kestrel.local:42069?pk=" + pkB64,
	}
	for _, raw := range rejected {
		if _, err := ParseInviteURL(raw); !errors.Is(err, ErrBadInviteURL) {
			t.Fatalf("expected ErrBadInviteURL for %q, got %v", raw, err)
		}
	}
}
