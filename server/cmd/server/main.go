package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"kvp-server/internal/proto"
	"kvp-server/internal/server"
	"kvp-server/internal/store"
)

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBoolOrDefault(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func resolvePublicHost(flagHost, envHost string) string {
	if h := strings.TrimSpace(flagHost); h != "" {
		return server.NormalizePublicHost(h)
	}
	if h := strings.TrimSpace(envHost); h != "" {
		return server.NormalizePublicHost(h)
	}
	return "127.0.0.1"
}

func resolveDefaultDataPath(dataDir, filename string) string {
	if d := strings.TrimSpace(dataDir); d != "" {
		return filepath.Join(d, filename)
	}
	return filename
}

func resolveInviteFilePath(dbPath string) string {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" || trimmed == ":memory:" || strings.HasPrefix(trimmed, "file::memory:") {
		return ""
	}
	if strings.HasPrefix(trimmed, "file:") {
		trimmed = strings.TrimPrefix(trimmed, "file:")
		if idx := strings.IndexByte(trimmed, '?'); idx >= 0 {
			trimmed = trimmed[:idx]
		}
		if trimmed == "" || trimmed == ":memory:" {
			return ""
		}
	}
	return filepath.Join(filepath.Dir(trimmed), server.FirstAdminInviteFilename)
}

func main() {
	defaultPublicHost := resolvePublicHost("", os.Getenv("KVP_PUBLIC_HOST"))
	defaultListenAddr := envOrDefault("KVP_LISTEN_ADDR", fmt.Sprintf(":%d", proto.DefaultPort))
	defaultDataDir := os.Getenv("KVP_DATA_DIR")
	defaultDBPath := resolveDefaultDataPath(defaultDataDir, "kvp_server.db")
	defaultKeyPath := resolveDefaultDataPath(defaultDataDir, "kvp_server.key.json")
	defaultAuthMode := envOrDefault("KVP_AUTH_MODE", server.AuthInviteOnly)
	defaultHeaderMasking := envBoolOrDefault("KVP_ENABLE_HEADER_MASKING", false)

	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Kestrel Voice Server — Kestrel Voice Protocol (KVP) UDP Server\n\nUsage:\n")
		flag.PrintDefaults()
	}

	var (
		listenAddr          = flag.String("listen", defaultListenAddr, "UDP listen address for Kestrel Voice Protocol (env: KVP_LISTEN_ADDR)")
		dbPath              = flag.String("db", defaultDBPath, "SQLite WAL database path (default dir env: KVP_DATA_DIR)")
		keyPath             = flag.String("key", defaultKeyPath, "Path to server static X25519 keypair file (default dir env: KVP_DATA_DIR)")
		authMode            = flag.String("auth-mode", defaultAuthMode, "Auth mode: invite_only | password | open (env: KVP_AUTH_MODE)")
		password            = flag.String("password", "", "Server password (when -auth-mode=password)")
		publicHost          = flag.String("public-host", defaultPublicHost, "Public hostname/IP for kvp:// invite URLs (env: KVP_PUBLIC_HOST)")
		publicPort          = flag.Uint("public-port", 0, "Public UDP port for kvp:// invite URLs (0 = infer from -listen)")
		enableHeaderMasking = flag.Bool("enable-header-masking", defaultHeaderMasking, "Enable 2-byte header masking (default false, env: KVP_ENABLE_HEADER_MASKING)")
		disableCookie       = flag.Bool("disable-cookie", false, "Disable stateless CookieChallenge anti-DDoS")

		genKey       = flag.Bool("gen-key", false, "Generate a new static X25519 keypair at -key and exit")
		createInvite = flag.Bool("create-invite", false, "Create an invite link kvp:// in -db and exit")
		inviteRole   = flag.String("role", "Member", "Role name or ID for -create-invite (Admin|Moderator|Member|Guest)")
		inviteUses   = flag.Uint("max-uses", 1, "Max uses for -create-invite (0 = unlimited)")
		inviteTTL    = flag.Uint("ttl", 86400, "TTL in seconds for -create-invite (0 = never expires)")
		inviteCode   = flag.String("invite-code", "", "Optional explicit invite code")
	)
	flag.Parse()

	// Allow optional positional aliases: `gen-key` / `create-invite`.
	if flag.NArg() > 0 {
		switch strings.ToLower(flag.Arg(0)) {
		case "gen-key", "keygen":
			*genKey = true
		case "create-invite", "invite":
			*createInvite = true
		}
	}

	resolvedHost := resolvePublicHost(*publicHost, os.Getenv("KVP_PUBLIC_HOST"))

	resolvedPort := uint16(*publicPort)
	if resolvedPort == 0 {
		if _, pStr, err := net.SplitHostPort(*listenAddr); err == nil {
			if p, err := strconv.Atoi(pStr); err == nil && p > 0 && p <= 65535 {
				resolvedPort = uint16(p)
			}
		}
	}

	if *genKey {
		kf, _, _, err := server.GenerateAndSaveKeyFile(*keyPath)
		if err != nil {
			log.Fatalf("generate keypair: %v", err)
		}
		fmt.Printf("Saved keypair to %s\n", *keyPath)
		fmt.Printf("S_pub (hex):       %s\n", kf.PublicKeyHex)
		fmt.Printf("S_pub (base64url): %s\n", kf.PublicKeyBase64URL)
		return
	}

	sPriv, sPub, generated, err := server.LoadOrGenerateKeyFile(*keyPath)
	if err != nil {
		log.Fatalf("load/generate keypair %s: %v", *keyPath, err)
	}
	if generated {
		log.Printf("Generated new static X25519 keypair at %s (pk=%s)", *keyPath, base64.RawURLEncoding.EncodeToString(sPub[:]))
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		log.Fatalf("open sqlite store: %v", err)
	}
	defer func() { _ = st.Close() }()

	if *createInvite {
		var role *store.Role
		if id, err := strconv.ParseUint(*inviteRole, 10, 32); err == nil {
			role, err = st.GetRoleByID(uint32(id))
			if err != nil {
				log.Fatalf("lookup role id %d: %v", id, err)
			}
		} else {
			role, err = st.GetRoleByName(*inviteRole)
			if err != nil {
				log.Fatalf("lookup role %q: %v", *inviteRole, err)
			}
		}
		inv, err := st.CreateInvite(role.ID, nil, uint32(*inviteUses), uint32(*inviteTTL), *inviteCode, time.Now().Unix())
		if err != nil {
			log.Fatalf("create invite: %v", err)
		}
		invitePort := resolvedPort
		if invitePort == 0 {
			invitePort = proto.DefaultPort
		}
		url := proto.FormatInviteURL(resolvedHost, invitePort, sPub, inv.Code)
		fmt.Println(url)
		return
	}

	srv, err := server.New(server.Config{
		ListenAddr:             *listenAddr,
		PublicHost:             resolvedHost,
		PublicPort:             resolvedPort,
		AuthMode:               *authMode,
		ServerPassword:         *password,
		StaticPriv:             sPriv,
		StaticPub:              sPub,
		EnableHeaderMasking:    *enableHeaderMasking,
		DisableCookieChallenge: *disableCookie,
	}, st)
	if err != nil {
		log.Fatalf("init server: %v", err)
	}
	defer func() { _ = srv.Close() }()

	bootstrapRes, err := server.EnsureFirstAdminInvite(st, server.FirstAdminInviteOptions{
		PublicHost:     srv.PublicHost(),
		PublicPort:     srv.PublicPort(),
		StaticPub:      sPub,
		InviteFilePath: resolveInviteFilePath(*dbPath),
		Out:            os.Stdout,
	})
	if err != nil {
		log.Fatalf("first-run admin invite bootstrap: %v", err)
	}
	if bootstrapRes.Created {
		log.Printf("First-run Admin invite generated (code=%s, saved_to=%s)", bootstrapRes.Invite.Code, bootstrapRes.FilePath)
	}

	log.Printf("Kestrel Voice Server (Kestrel Voice Protocol / KVP) listening on %s (auth=%s, header_masking=%v, pk=%s, pk_hex=%s)",
		srv.AddrPort().String(),
		*authMode,
		*enableHeaderMasking,
		base64.RawURLEncoding.EncodeToString(sPub[:]),
		hex.EncodeToString(sPub[:]),
	)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := srv.Serve(ctx); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
