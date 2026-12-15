# Kestrel Voice — Kestrel Voice Protocol (KVP)

**English** | [Русский](README.ru.md)

[![Version](https://img.shields.io/badge/version-1.3.1-blue.svg)](#)
[![Protocol](https://img.shields.io/badge/protocol-KVP%20v1.1.0%20(UDP)-0ea5e9.svg)](docs/protocol.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Low-latency gaming voice chat built on the custom **Kestrel Voice Protocol (KVP)** over a single UDP port — featuring a `Noise_IK`-style **1-RTT cryptographic handshake**, **zero-decrypt server media relay**, **client-side radio DSP effects**, and a dark-themed **Qt6 Widgets** desktop client with Russian & English localization.

---

## Key Features

### Protocol & Security (`KVP v1.1.0`)
* **Single-port UDP transport** (default `42069/udp`), strict **1200-byte** max datagram MTU to prevent IP fragmentation, and **DSCP `0xB8` (`EF` — Expedited Forwarding)** QoS tagging.
* **1-RTT cryptographic handshake:** server static X25519 keypair + client Ed25519 identity (32-byte seed) + ephemeral X25519 ECDH, BLAKE2b-256 key schedule, and **RFC 8439 IETF ChaCha20-Poly1305** AEAD encryption.
* **Stateless anti-DDoS protection:** optional `CookieChallenge` (`0x03`) validation before session allocation.
* **Zero-decrypt media relay:** the server inspects only unencrypted routing headers (`SessionID`, `VoiceSeq`, `Flags`) and forwards encrypted Opus frames with **0 heap allocations per packet** (`sync.Pool`).
* **Seamless roaming, ARQ & room chat:** `RoamPing`/`RoamPong` address migration (`< 100 ms`), reliable windowed `Control` ARQ channel (window size 32) with `ROOM_REKEY` epoch rotation on kick/room deletion, and room-isolated text chat + structured system events (`CMD_CHAT_MESSAGE` `0x0D`) with token-bucket rate limiting.
* **Optional header masking:** 2-byte header obfuscation (`enable_header_masking`) keyed by `KVP-HDR-MASK-v1`.

### Audio & DSP Pipeline
* **48 kHz mono `float32`**, 20 ms frames (960 samples).
* **Real-time safe audio I/O:** `miniaudio` callbacks communicate strictly via lock-free SPSC `RingBuffer`s (no locks, heap allocations, or syscalls on RT threads).
* **Always-clean capture encoding:** RNNoise noise suppression (two 10 ms / 480-sample passes) + Opus encoding (`Normal`, `OpusFEC`, and `Piggyback` anti-loss modes).
* **Receiver-side Radio DSP (`RadioDspEffect`):** applied after Opus decoding and before mixing, supporting `Clean`, `TacticalVHF`, `CivilianCB`, and `Intercom` presets with `FollowSender` / `ForceAlwaysOn` / `ForceAlwaysOff` policies.

### Server & Desktop Client
* **Go Server (`kvp-server`):** Go 1.26 (`CGO_ENABLED=0` static binary), pure-Go SQLite WAL storage (`modernc.org/sqlite`), `invite_only` / `password` / `open` auth modes, RBAC roles (`Admin`, `Moderator`, `Member`, `Guest`), permanent & temporary rooms, and nickname ownership (up to 5 claimed nicknames per Ed25519 key).
* **Qt6 Desktop Client (`Kestrel Voice v1.3.1`):** decoupled C++20 `kvp_core` (zero Qt dependencies) + Qt6 Widgets dark UI, bilingual `EN`/`RU` localization, collapsible room text chat with localized system events, speaking & chat toast overlay, identity wizard & Recovery Key export/import, `kvp://` invite link parser, system tray (`minimizeToTrayOnClose`), and global Push-to-Talk / Mute hotkeys (WinAPI / X11).

---

## Repository Structure

```text
.
├── client/                  # C++20 core (kvp_core) & Qt6 Widgets UI (kvp_client)
│   ├── src/core/            # Engine facade, Ed25519 identity, kvp:// link parser
│   ├── src/net/             # UDP socket, KVP crypto, 1-RTT session, Control ARQ
│   ├── src/audio/           # miniaudio, lock-free RingBuffer, RNNoise, Opus, Radio DSP, Mixer
│   ├── src/ui/              # Qt6 Widgets UI, QSS dark theme, RU/EN localization, overlay
│   ├── src/input/           # Global hotkeys (WinAPI / X11)
│   ├── src/mock/            # MockVoiceCoreEngine for UI-only builds (-DKVP_USE_MOCK_CORE=ON)
│   ├── resources/           # Icons, tray assets, dark.qss, Win32 kvp.rc
│   └── tests/core/          # Catch2 unit tests (crypto vectors, audio DSP, chat, regression)
├── server/                  # Go server (module kvp-server)
│   ├── cmd/server/          # CLI entrypoint & flags
│   └── internal/            # proto, crypto, arq, media relay, rooms, SQLite store, DSCP
├── docs/                    # Protocol specification (protocol.md, protocol.ru.md)
├── proto/                   # Canonical protocol constants (kvp_constants.json)
├── scripts/                 # Cross-language test vector generator (gen_vectors.go)
├── tests/
│   ├── vectors.json         # Byte-exact Go <-> C++ crypto & packet test vectors
│   ├── e2e/                 # Full Go + C++ end-to-end & chaos-proxy test suite
│   └── load/                # Headless C++ bot (kvp_bot), probe & load benchmark script
└── deploy/                  # Dockerfile, docker-compose.yml, Windows portable packager
```

---

## Quick Start

### 1. Prebuilt Binaries (Windows)
Ready-to-use release archives are published on the **GitHub Releases** page:
* `kvp-client-win64-portable.zip` — portable Windows x64 GUI client (`kvp_client.exe` + `lib/` runtime).
* `kvp-server-windows-amd64.exe` — standalone zero-CGO Windows x64 server binary.

### 2. Running the Server via Docker Compose

```bash
docker compose -f deploy/docker-compose.yml up -d --build
```

Key environment variables in `deploy/docker-compose.yml`:
* `KVP_PUBLIC_HOST` — public hostname/IP embedded in generated `kvp://` invite links (default `127.0.0.1`).
* `KVP_UDP_PORT` — UDP port to expose (default `42069`).
* `KVP_AUTH_MODE` — `invite_only` (default), `password`, or `open`.
* `KVP_ENABLE_HEADER_MASKING` — `false` (default) or `true`.

On the very first start with an empty database in `invite_only` mode, the server prints a one-time **Admin invite link** (`kvp://<host>:<port>?pk=...&inv=...`) to stdout and writes it to `first_admin_invite.txt` next to the database.

### 3. Building & Running the Server from Source

Requires **Go 1.23+** (toolchain will use Go 1.26 per `server/go.mod`).

```bash
# Run tests with race detector
go -C server test -race -count=1 ./...

# Verify 0 allocs/op on the UDP voice relay hot path
go -C server test -bench=BenchmarkVoiceRelay -benchmem ./internal/media

# Build standalone binary (no CGO required)
CGO_ENABLED=0 go -C server build -trimpath -ldflags="-s -w" -o ../build-release/kvp-server ./cmd/server
```

Useful server CLI flags:

```bash
# Generate a static X25519 server keypair
./kvp-server -gen-key -key kvp_server.key.json

# Generate an additional invite link
./kvp-server -create-invite -db kvp_server.db -key kvp_server.key.json -public-host voice.example.com -role Member -max-uses 5 -ttl 86400

# Run server in invite_only mode
./kvp-server -listen :42069 -db kvp_server.db -key kvp_server.key.json -public-host voice.example.com -auth-mode invite_only
```

### 4. Building the C++20 Client & Core

Dependencies are managed via **vcpkg** (`libsodium`, `opus`, `rnnoise` via local overlay in `client/vcpkg-overlays/`, `catch2`) plus system **Qt6 Widgets**.

```bash
cmake -S client -B build-release -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE=/path/to/vcpkg/scripts/buildsystems/vcpkg.cmake \
  -DKVP_USE_MOCK_CORE=OFF

cmake --build build-release --target kvp_core kvp_core_tests kvp_client --parallel
ctest --test-dir build-release --output-on-failure
```

To build a standalone Windows portable ZIP (`deploy/out/kvp-client-win64-portable.zip`, < 25 MB):

```powershell
powershell -ExecutionPolicy Bypass -File deploy/package_windows.ps1 -QtBinDir "C:\Qt\6.8.3\msvc2022_64\bin"
```

### 5. Running End-to-End & Load Tests

Build the server, `kvp_client`, and load tools (`-DKVP_BUILD_LOAD_TOOLS=ON`), then run the E2E suite (covers first-run bootstrap, `kvp://` invites, Recovery Key, `SessionReplaced`, 10-bot chaos proxy with 15% loss & 60 ms jitter, roaming `< 100 ms`, kick + `ROOM_REKEY`, and header masking):

```bash
go -C tests/e2e test -v -count=1 ./...
```

---

## Documentation

* [Protocol Specification (EN)](docs/protocol.md)
* [Спецификация протокола KVP (RU)](docs/protocol.ru.md)
* [Canonical Constants JSON](proto/kvp_constants.json)

## Author & License

Created by **BTemplar**.  
Distributed under the [MIT License](LICENSE).
