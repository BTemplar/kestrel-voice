package server

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"kvp-server/internal/proto"
	"kvp-server/internal/store"
)

const (
	DefaultFirstAdminInviteTTLSeconds uint32 = 7 * 24 * 3600
	FirstAdminInviteFilename                 = "first_admin_invite.txt"
)

type FirstAdminInviteOptions struct {
	PublicHost     string
	PublicPort     uint16
	StaticPub      [32]byte
	InviteFilePath string
	TTLSeconds     uint32
	NowUnix        int64
	Out            io.Writer
}

type FirstAdminInviteResult struct {
	Created  bool
	HasAdmin bool
	Invite   *store.Invite
	URL      string
	FilePath string
}

func (s *Server) PublicHost() string {
	return NormalizePublicHost(s.cfg.PublicHost)
}

func (s *Server) PublicPort() uint16 {
	return s.cfg.PublicPort
}

// NormalizePublicHost trims whitespace and optional IPv6 brackets, defaulting to 127.0.0.1.
func NormalizePublicHost(host string) string {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSpace(h)
	if h == "" {
		return "127.0.0.1"
	}
	return h
}

// EnsureFirstAdminInvite checks whether the server has no registered users and no active unused Admin invites.
// If so, it creates a single-use Admin invite (default 7 days TTL), writes the kvp:// URL to InviteFilePath
// with mode 0600, and prints a prominent banner to Out.
// If an Admin user is already registered in the users table, it removes InviteFilePath (if present) and
// does not generate or overwrite any invite.
func EnsureFirstAdminInvite(st *store.Store, opts FirstAdminInviteOptions) (*FirstAdminInviteResult, error) {
	if st == nil {
		return nil, errors.New("store is nil")
	}
	nowUnix := opts.NowUnix
	if nowUnix == 0 {
		nowUnix = time.Now().Unix()
	}
	ttl := opts.TTLSeconds
	if ttl == 0 {
		ttl = DefaultFirstAdminInviteTTLSeconds
	}

	inv, created, hasAdmin, err := st.EnsureFirstAdminInvite(ttl, nowUnix)
	if err != nil {
		return nil, err
	}

	if hasAdmin {
		if opts.InviteFilePath != "" {
			if err := os.Remove(opts.InviteFilePath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("remove %s: %w", opts.InviteFilePath, err)
			}
		}
		return &FirstAdminInviteResult{
			Created:  false,
			HasAdmin: true,
		}, nil
	}

	if !created {
		return &FirstAdminInviteResult{
			Created:  false,
			HasAdmin: false,
		}, nil
	}

	host := NormalizePublicHost(opts.PublicHost)
	port := opts.PublicPort
	if port == 0 {
		port = proto.DefaultPort
	}
	inviteURL := proto.FormatInviteURL(host, port, opts.StaticPub, inv.Code)

	if opts.InviteFilePath != "" {
		if err := os.WriteFile(opts.InviteFilePath, []byte(inviteURL+"\n"), 0o600); err != nil {
			return nil, fmt.Errorf("write %s: %w", opts.InviteFilePath, err)
		}
		_ = os.Chmod(opts.InviteFilePath, 0o600)
	}

	if opts.Out != nil {
		expiresAt := time.Unix(inv.ExpiresAt, 0).UTC().Format(time.RFC3339)
		_, _ = fmt.Fprintf(opts.Out,
			"\n========================================================================\n"+
				"KESTREL VOICE FIRST-RUN ADMIN INVITE (single-use, expires %s)\n",
			expiresAt,
		)
		if opts.InviteFilePath != "" {
			_, _ = fmt.Fprintf(opts.Out, "Saved to: %s\n", opts.InviteFilePath)
		}
		_, _ = fmt.Fprintf(opts.Out,
			"Invite URL:\n  %s\n"+
				"========================================================================\n\n",
			inviteURL,
		)
	}

	return &FirstAdminInviteResult{
		Created:  true,
		HasAdmin: false,
		Invite:   inv,
		URL:      inviteURL,
		FilePath: opts.InviteFilePath,
	}, nil
}
