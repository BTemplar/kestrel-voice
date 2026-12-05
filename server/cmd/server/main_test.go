package main

import (
	"path/filepath"
	"testing"

	"kvp-server/internal/server"
)

func TestResolvePublicHost(t *testing.T) {
	tests := []struct {
		name     string
		flagHost string
		envHost  string
		want     string
	}{
		{name: "default local", want: "127.0.0.1"},
		{name: "env overrides default", envHost: "voice.example.com", want: "voice.example.com"},
		{name: "flag overrides env", flagHost: "203.0.113.42", envHost: "voice.example.com", want: "203.0.113.42"},
		{name: "ipv6 brackets trimmed", flagHost: " [::1] ", want: "::1"},
		{name: "whitespace falls back", flagHost: "   ", envHost: "  ", want: "127.0.0.1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolvePublicHost(tc.flagHost, tc.envHost); got != tc.want {
				t.Fatalf("resolvePublicHost(%q, %q) = %q, want %q", tc.flagHost, tc.envHost, got, tc.want)
			}
		})
	}
}

func TestResolveDefaultDataPath(t *testing.T) {
	if got := resolveDefaultDataPath("", "kvp_server.db"); got != "kvp_server.db" {
		t.Fatalf("expected kvp_server.db, got %q", got)
	}
	want := filepath.Join("/var/lib/kvp", "kvp_server.db")
	if got := resolveDefaultDataPath(" /var/lib/kvp ", "kvp_server.db"); got != want {
		t.Fatalf("resolveDefaultDataPath = %q, want %q", got, want)
	}
}

func TestResolveInviteFilePath(t *testing.T) {
	if got := resolveInviteFilePath(":memory:"); got != "" {
		t.Fatalf("expected empty path for :memory:, got %q", got)
	}
	if got := resolveInviteFilePath("file::memory:?cache=shared"); got != "" {
		t.Fatalf("expected empty path for file::memory:, got %q", got)
	}
	db := filepath.Join("data", "kvp_server.db")
	want := filepath.Join("data", server.FirstAdminInviteFilename)
	if got := resolveInviteFilePath(db); got != want {
		t.Fatalf("resolveInviteFilePath(%q) = %q, want %q", db, got, want)
	}
}
