# Kestrel Voice Protocol (KVP) — Protocol Specification

**English** | [Русский](protocol.ru.md)

This document specifies the wire packet formats, cryptography, reliable control transport (ARQ), media pipeline, and `kvp://` URI format of the **Kestrel Voice Protocol (KVP)**.

---

## 1. Core Invariants

1. **Byte Order:** all multi-byte integers (`uint16`, `uint32`, `int32`, `uint64`) are strictly **Big-Endian**.
2. **Single UDP Port & MTU Cap:** all traffic (`Handshake`, `Control`, `RoamPing/Pong`, `Voice`, `KeepAlive`) shares a single UDP port (default `42069`). Maximum datagram size is **1200 bytes** to avoid IP fragmentation.
3. **DSCP / IP_TOS:** client and server UDP sockets set `0xB8` (`EF` — Expedited Forwarding).
4. **Ed25519 Compatibility (Go ↔ libsodium):**
   - A client's private identity key is stored and transferred strictly as a **32-byte seed** (`C_seed`).
   - Go: `priv := ed25519.NewKeyFromSeed(seed)` → `pub := priv.Public().(ed25519.PublicKey)`, `ed25519.Sign(priv, msg)`.
   - C++ (`libsodium`): `crypto_sign_seed_keypair(pk, sk, seed)` → `crypto_sign_detached(sig, nullptr, msg, msg_len, sk)`.
5. **AEAD Encryption:** **RFC 8439 IETF ChaCha20-Poly1305** (32-byte key, **12-byte nonce**, **16-byte Poly1305 tag**; specifically the `*_ietf_*` variant).
6. **Hashing & KDF:** **BLAKE2b** without salt or personalization (`BLAKE2b-256` and `BLAKE2b-512`, keyed or unkeyed).
7. **X25519 Key Exchange:** RFC 7748. An all-zero shared secret MUST be rejected.

### 1.1. Protocol Identifiers & Domain Labels

* **Protocol & Version:** **Kestrel Voice Protocol (KVP) v1.1.0** (`ProtoVersion = 0x01` on wire; `protocol_version = "1.1.0"` in [kvp_constants.json](../proto/kvp_constants.json) and `protocol_semver = "1.1.0"` in [vectors.json](../tests/vectors.json)).
* **Client Version Policy:** Desktop client / UI follows `MAJOR.MINOR.PATCH` (`v1.3.1`, with the patch digit reserved for bugfixes).
* **URI Scheme:** `kvp://` (case-insensitive; see [Section 8](#8-kvp-uri-and-recovery-key-formats)).
* **Cryptographic Domain Labels:** `KVP-HDR-MASK-v1`, `KVP-INIT-v1`, `KVP-AUTH-v1`, `KVP-COOKIE-v1`, `KVP-SESSION-v1`, `KVP-KEYS-v1`, `KVP-RECOVERY-v1` (see [kvp_constants.json](../proto/kvp_constants.json) and reference test vectors [vectors.json](../tests/vectors.json)).

---

## 2. Packet Types & Header Masking

The first byte of every KVP UDP datagram is `Type` (before masking), and the second byte is `Flags`.

| `Type` | Name | Direction | Purpose |
| :--- | :--- | :--- | :--- |
| `0x01` | `ClientHello` | C → S | Initiates the 1-RTT handshake (with or without `Cookie`) |
| `0x03` | `CookieChallenge` | S → C | Stateless anti-DDoS challenge carrying a 32-byte `Cookie` |
| `0x04` | `ServerHello` | S → C | Completes the 1-RTT handshake, assigns `SessionID` and initial `RoomKey` |
| `0x10` | `Control` | C ↔ S | Reliable ARQ control channel (32-packet window) |
| `0x11` | `RoamPing` | C → S | RTT probe and UDP source address migration |
| `0x12` | `RoamPong` | S → C | `RoamPing` acknowledgment and timestamp echo |
| `0x20` | `Voice` | C ↔ S | Encrypted Opus voice frame (zero-decrypt server relay) |
| `0x30` | `KeepAlive` | C ↔ S | NAT keep-alive (5 s interval, 30 s ghost timeout) |

### 2.1. Header Masking (`enable_header_masking`)

Header masking (`enable_header_masking`) is disabled (`false`) by default.
When `enable_header_masking == true`, the **first 2 bytes** (`Type`, `Flags`) of every KVP packet (each valid packet is `>= 38` bytes) are obfuscated:

1. Server masking key (derived once from the server's static X25519 public key `S_pub`):
   $$k_{\text{mask}} = \text{BLAKE2b-256}(\text{key}=\varnothing,\ \text{msg}=\texttt{"KVP-HDR-MASK-v1"} \parallel S_{\text{pub}})$$
2. For a packet of length $L \ge 34$ bytes, take `packet[2 : min(L, 34)]` (the 32 bytes immediately following `[0..1]`, containing varying `E_c_pub` / `WireSeq` / `VoiceSeq` / ciphertext):
   $$\text{mask} = \text{BLAKE2b-256}(\text{key}=k_{\text{mask}},\ \text{msg}=\text{packet}[2 : \min(L, 34)])$$
3. XOR the first two bytes:
   - `packet[0] ^= mask[0]`
   - `packet[1] ^= mask[1]`
4. **Receiver Handling:** when `enable_header_masking == true`, the receiver first unmasks `packet[0..1]` via XOR before reading `Type`/`Flags` and verifying AEAD (AAD is always computed over the **unmasked** header).

---

## 3. Cryptographic 1-RTT Handshake (`Noise_IK`-style)

### 3.1. Keys
* **Server:** static X25519 keypair `(S_priv, S_pub)` (32 bytes). Clients obtain `S_pub` from the `kvp://...?pk=...` link. The server also holds a random 32-byte `cookie_secret` for stateless cookies.
* **Client:** persistent Ed25519 keypair `(C_sign_priv, C_sign_pub)` derived from a 32-byte seed `C_seed`. For each connection attempt, the client generates a fresh ephemeral X25519 keypair `(E_c_priv, E_c_pub)`.

### 3.2. Initial Key Derivation (`k_init`)
$$\text{dh}_{es} = \text{X25519}(E_{c,\text{priv}}, S_{\text{pub}}) = \text{X25519}(S_{\text{priv}}, E_{c,\text{pub}})$$
$$k_{\text{init}} = \text{BLAKE2b-256}(\text{key}=\text{dh}_{es},\ \text{msg}=\texttt{"KVP-INIT-v1"} \parallel E_{c,\text{pub}} \parallel S_{\text{pub}})$$

Nonce for `ClientHello` (12 bytes):
`[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]` (`Type=0x01`, `Seq=1`).

### 3.3. `ClientHello` Format (`Type = 0x01`)

**Plaintext Header / AAD (68 bytes):**

| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `Type` | `0x01` |
| `1` | 1 | `Flags` | `bit 0`: `HasCookie` (`0` = initial attempt, `1` = retry with Cookie); bits `1..7 = 0` |
| `2` | 1 | `ProtoVersion` | `0x01` |
| `3` | 1 | `Reserved` | `0x00` |
| `4..35` | 32 | `E_c_pub` | Client ephemeral X25519 public key |
| `36..67` | 32 | `Cookie` | 32 zero bytes if `HasCookie=0`; otherwise the 32-byte `Cookie` from `CookieChallenge` |

**Encrypted `ClientHelloInner` (key `k_init`, nonce above, AAD = bytes `0..67`):**

| Field | Size | Description |
| :--- | :--- | :--- |
| `ClientSignPub` | 32 | Client Ed25519 public key (`C_sign_pub`) |
| `ClientTimestampMs` | 8 | Unix time in milliseconds (`uint64` BE); server checks `\|now - ts\| <= 60000` ms |
| `ClientNonce` | 16 | Client random bytes |
| `AuthMode` | 1 | `0x00` = open / returning registered user, `0x01` = invite code, `0x02` = server password |
| `NicknameLen` | 1 | Nickname length (`1..32`) |
| `Nickname` | `NicknameLen` | UTF-8 client nickname |
| `AuthSecretLen` | 1 | Secret length (`0..128`) |
| `AuthSecret` | `AuthSecretLen` | Invite code (`inv`) or server password (empty when `AuthMode=0x00`) |
| `Signature` | 64 | Client Ed25519 signature over the transcript |

**Signed Transcript for `Signature`:**
$$\text{transcript}_{\text{auth}} = \texttt{"KVP-AUTH-v1"} \parallel S_{\text{pub}} \parallel E_{c,\text{pub}} \parallel \text{ClientTimestampMs}_{\text{BE}}(8) \parallel \text{ClientNonce}(16) \parallel \text{AuthMode}(1) \parallel \text{NicknameLen}(1) \parallel \text{Nickname} \parallel \text{AuthSecretLen}(1) \parallel \text{AuthSecret}$$

Total wire size: `68 (AAD) + len(ClientHelloInner) + 16 (Poly1305 tag)`.

### 3.4. `CookieChallenge` Format (`Type = 0x03`)

When anti-DDoS protection is enabled, upon receiving an initial `ClientHello` without `HasCookie`, the server **allocates no session state** and responds with an exact **68-byte** stateless packet:

| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `Type` | `0x03` |
| `1` | 1 | `Flags` | `0x00` |
| `2` | 1 | `ProtoVersion` | `0x01` |
| `3` | 1 | `Reserved` | `0x00` |
| `4..35` | 32 | `EchoE_c_pub` | Copy of `E_c_pub` from `ClientHello` |
| `36..67` | 32 | `Cookie` | `ServerTimestampSec_BE(8B) \|\| Tag(24B)` |

**`Cookie` Calculation:**
$$\text{Tag}_{24} = \text{BLAKE2b-256}(\text{key}=\text{cookie\_secret},\ \text{msg}=\texttt{"KVP-COOKIE-v1"} \parallel \text{IPBytes} \parallel \text{Port}_{\text{BE}}(2) \parallel \text{ServerTimestampSec}_{\text{BE}}(8) \parallel E_{c,\text{pub}})[0:24]$$
where `IPBytes` is 4 bytes for IPv4 (including unmapped IPv4-mapped IPv6) or 16 bytes for IPv6.
When verifying the retried `ClientHello`, the server checks `now_sec - ts <= 30` and compares `Tag_24` in constant time.

### 3.5. Session Key Derivation (`k_c2s`, `k_s2c`) & `ServerHello` Format (`Type = 0x04`)

After validating `ClientHello` (Ed25519 signature, timestamp, `invite_only`/`password`/`open` auth, ban status, nickname uniqueness and 5-nickname limit per identity), the server:
1. Allocates `SessionID` (`uint32` > 0; `0` on handshake rejection).
2. Generates a fresh ephemeral X25519 keypair `(E_s_priv, E_s_pub)`.
3. Derives session keys:
   $$\text{dh}_{ee} = \text{X25519}(E_{s,\text{priv}}, E_{c,\text{pub}}) = \text{X25519}(E_{c,\text{priv}}, E_{s,\text{pub}})$$
   $$\text{master\_secret} = \text{BLAKE2b-256}(\text{key}=\text{dh}_{ee},\ \text{msg}=\texttt{"KVP-SESSION-v1"} \parallel \text{dh}_{es} \parallel E_{c,\text{pub}} \parallel E_{s,\text{pub}} \parallel S_{\text{pub}} \parallel C_{\text{sign\_pub}})$$
   $$\text{keys}_{64} = \text{BLAKE2b-512}(\text{key}=\text{master\_secret},\ \text{msg}=\texttt{"KVP-KEYS-v1"} \parallel \text{SessionID}_{\text{BE}}(4))$$
   $$k_{c2s} = \text{keys}_{64}[0:32], \qquad k_{s2c} = \text{keys}_{64}[32:64]$$

**Plaintext Header / AAD of `ServerHello` (72 bytes):**

| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `Type` | `0x04` |
| `1` | 1 | `Flags` | `bit 0`: `Accepted` (`1` = accepted, `0` = rejected with error code) |
| `2` | 1 | `ProtoVersion` | `0x01` |
| `3` | 1 | `Reserved` | `0x00` |
| `4..7` | 4 | `SessionID` | Server-assigned `uint32` BE (`0` when `Accepted=0`) |
| `8..39` | 32 | `E_s_pub` | Server ephemeral X25519 public key |
| `40..71` | 32 | `EchoE_c_pub` | Echo of client `E_c_pub` |

**Encrypted `ServerHelloInner` (key `k_s2c`, nonce `[0x04, 0,0,0, 0..0 (8B)]`, AAD = bytes `0..71`):**

| Field | Size | Description |
| :--- | :--- | :--- |
| `StatusCode` | 2 (`uint16` BE) | `0` (`None`) on success; otherwise an `ErrorCode` value (Section 5.3) |
| `SelfUserID` | 4 (`uint32` BE) | Persistent user ID (`0` on rejection) |
| `SelfPermissions` | 8 (`uint64` BE) | Permission bitmask |
| `AssignedRoomID` | 4 (`uint32` BE) | Initial room ID (typically `1` = `Lobby`) |
| `KeyEpoch` | 4 (`uint32` BE) | Initial room key epoch (`>= 1`) |
| `RoomKey` | 32 | Initial `ChaCha20-Poly1305` key for `AssignedRoomID` |
| `ServerTimeMs` | 8 (`uint64` BE) | Server Unix time in milliseconds |
| `ReasonLen` | 1 (`uint8`) | Error reason string length (`0` on success) |
| `ReasonUTF8` | `ReasonLen` | UTF-8 error reason string |

> **1-RTT Completion:** the client receives `SessionID`, `k_c2s`, `k_s2c`, `SelfUserID`, `SelfPermissions`, `AssignedRoomID`, `KeyEpoch`, and `RoomKey` in a single response packet. Immediately afterward, the server sends the room and user lists over `Control` (`CMD_ROOM_LIST`, `CMD_USER_LIST`).

---

## 4. Post-Handshake Nonce Schedule

| Channel | Key | 12-Byte Nonce Format |
| :--- | :--- | :--- |
| `Control` (`0x10`) | `k_c2s` / `k_s2c` | `[0x10, Dir(1B), 0x00, 0x00, WireSeq_BE(8B)]` (`Dir`: `0x01` C→S, `0x02` S→C; `WireSeq >= 1`) |
| `RoamPing` (`0x11`) | `k_c2s` | `[0x11, 0x01, 0x00, 0x00, WireSeq_BE(8B)]` |
| `RoamPong` (`0x12`) | `k_s2c` | `[0x12, 0x02, 0x00, 0x00, WireSeq_BE(8B)]` |
| `KeepAlive` (`0x30`) | `k_c2s` / `k_s2c` | `[0x30, Dir(1B), 0x00, 0x00, WireSeq_BE(8B)]` |
| `Voice` (`0x20`) | `RoomKey` | `[0x20, 0x00, 0x00, 0x00, SenderUserID_BE(4B), VoiceSeq_BE(4B)]` |

Including `SenderUserID` in the `Voice` nonce prevents nonce reuse across simultaneous speakers sharing a `RoomKey`. Using monotonically increasing `WireSeq` in `Control`/`Roam`/`KeepAlive` guarantees unique nonces across ARQ retransmissions (each retransmission receives a fresh `WireSeq`).

---

## 5. `Control` Channel (`0x10`) & Windowed ARQ (32 Packets)

### 5.1. `Control` Packet Format (`0x10`)

**Plaintext Header / AAD (14 bytes):**

| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `Type` | `0x10` |
| `1` | 1 | `Flags` | `bit 0`: `AckOnly`; `bit 1`: `HasMessage` (carries a `CmdType` command) |
| `2..5` | 4 | `SessionID` | `uint32` BE |
| `6..13` | 8 | `WireSeq` | `uint64` BE (`>= 1`, monotonically incremented per transmitted datagram, including retries) |

**Encrypted `ControlInner` (key `k_c2s` or `k_s2c`, AAD = bytes `0..13`):**

| Inner Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0..3` | 4 | `AckReliableSeq` | `uint32` BE — highest **contiguously** received `ReliableSeq` from peer (`0` if none yet) |
| `4..7` | 4 | `AckBitmap` | `uint32` BE — SACK bitmask over a **32-packet** window: bit `i` (`0..31`) is `1` if `ReliableSeq == AckReliableSeq + 1 + i` was received |
| `8..11` | 4 | `ReliableSeq` | `uint32` BE — reliable command sequence number (`>= 1` when `HasMessage=1`, `0` when `HasMessage=0`) |
| `12` | 1 | `CmdType` | Command identifier (table below; `0x00` when `HasMessage=0`) |
| `13..14` | 2 | `CmdPayloadLen` | `uint16` BE — byte length of `CmdPayload` |
| `15..` | `CmdPayloadLen` | `CmdPayload` | Binary command payload |

### 5.2. ARQ Window Rules (32 Packets)
* Maximum unacknowledged inflight outgoing commands: **32**.
* Retransmission timeout (RTO): `max(200 ms, 2 * RTT)` with exponential backoff capped at `2000 ms`.
* Retransmissions preserve the original `ReliableSeq`, but use a **new** `WireSeq` and the latest `AckReliableSeq` + `AckBitmap`.
* If an active command remains unacknowledged for 15 seconds (or no inbound traffic arrives for > 30 s — ghost timeout), the session terminates with `NetworkTimeout`.

### 5.3. `CmdType` Table & Binary Payload Encoding

| `CmdType` | Name | Direction | Binary `CmdPayload` Format (Big-Endian) |
| :--- | :--- | :--- | :--- |
| `0x00` | `CMD_NOP` | C ↔ S | Empty (pure ACK/SACK packet) |
| `0x01` | `CMD_ROOM_LIST` | S → C | `ChunkIndex(u8) \| TotalChunks(u8) \| Count(u16)` + `Count` `RoomRecord` entries |
| `0x02` | `CMD_USER_LIST` | S → C | `ChunkIndex(u8) \| TotalChunks(u8) \| Count(u16)` + `Count` `UserRecord` entries |
| `0x03` | `CMD_ROOM_JOIN` | C ↔ S | C→S: `TargetRoomID(u32)`<br>S→C: `UserID(u32) \| RoomID(u32)` |
| `0x04` | `CMD_ROOM_CREATE` | C ↔ S | C→S: `ParentID(u32) \| MaxUsers(u32) \| IsPermanent(u8: 0=temp, 1=permanent) \| NameLen(u8) \| NameUTF8`<br>S→C: `RoomRecord` |
| `0x05` | `CMD_ROOM_REKEY` | S → C | `RoomID(u32) \| KeyEpoch(u32) \| RoomKey(32B)` |
| `0x06` | `CMD_USER_STATE` | C ↔ S | C→S: `UpdateMask(u8) \| StateFlags(u8) \| NickLen(u8) \| NickUTF8`<br>S→C: `EventKind(u8: 1=Joined,2=Updated,3=Left) \| UserID(u32)` + (if `EventKind != 3`) remaining `UserRecord` fields |
| `0x07` | `CMD_TELEMETRY` | C ↔ S | C→S: `ClientRxLossPermille(u16) \| ClientSendTimeMs(u64)`<br>S→C: `ServerRxLossPermille(u16) \| EchoClientSendTimeMs(u64) \| ServerTimeMs(u64)` |
| `0x08` | `CMD_MOD_ACTION` | C → S | `Action(u8: 1=Kick,2=Ban,3=ServerMute,4=ServerUnmute,5=MoveRoom,6=PrioritySpeakerOn,7=PrioritySpeakerOff) \| TargetUserID(u32) \| TargetRoomID(u32) \| ReasonLen(u8) \| ReasonUTF8` |
| `0x09` | `CMD_INVITE_CREATE` | C ↔ S | C→S: `RoleID(u32) \| MaxUses(u32) \| TTLSeconds(u32)`<br>S→C: `UrlLen(u16) \| FullInviteUrlUTF8` (`kvp://...`) |
| `0x0A` | `CMD_ERROR` | S → C | `ErrorCode(u16) \| DetailsLen(u16) \| DetailsUTF8` |
| `0x0B` | `CMD_DISCONNECT` | C ↔ S | `ErrorCode(u16) \| ReasonLen(u8) \| ReasonUTF8` |
| `0x0C` | `CMD_ROOM_DELETE` | C ↔ S | C→S: `RoomID(u32)`<br>S→C: `RoomID(u32)` |
| `0x0D` | `CMD_CHAT_MESSAGE` | C ↔ S | C→S: `TextLen(u16) \| TextUTF8`<br>S→C: `Flags(u8) \| RoomID(u32) \| SenderUserID(u32) \| TimestampMs(u64) \| NickLen(u8) \| NickUTF8 \| TextLen(u16) \| TextUTF8` `[+ SystemEventBlock when Flags & 0x02]` |

**`CMD_ROOM_CREATE` (`0x04`) Rules:**
- `IsPermanent` (`uint8`):
  - `0` — temporary room (deleted automatically when empty); requires `CreateTempRoom` or `ManageRooms`.
  - `1` — permanent room (persisted across server restarts); requires `ManageRooms`.
- Minimum C→S payload length is `10` bytes; `10 + NameLen == len(CmdPayload)`, `1 <= NameLen <= 64`.
- Missing permissions return `CMD_ERROR` (`PermissionDenied`); invalid `IsPermanent` (`> 1`), invalid name length, or unknown `ParentID` return `CMD_ERROR` (`InternalError`).
- On success, the server sends `CMD_ROOM_CREATE` (`RoomRecord`) to the requester and broadcasts an updated `CMD_ROOM_LIST` to all active sessions.

**`CMD_ROOM_DELETE` (`0x0C`) Rules:**
- Both C→S and S→C payloads are exactly `4` bytes (`RoomID`, `uint32` BE).
- Requires `ManageRooms` (otherwise `PermissionDenied`). Deleting the default root room (`RoomID == 1`, `Lobby`) is forbidden (`PermissionDenied`); unknown `RoomID` returns `InternalError`.
- Child rooms (`parent_id == RoomID`) are reparented to root (`parent_id = 0`).
- All occupants of the deleted room are moved to `Lobby` (`RoomID = 1`): moved users receive `CMD_ROOM_REKEY` with `Lobby`'s current key and `KeyEpoch`, all sessions receive `CMD_ROOM_JOIN` and updated `CMD_ROOM_LIST`, and the requester receives `CMD_ROOM_DELETE` (`RoomID`).

**`CMD_CHAT_MESSAGE` (`0x0D`) Rules (Room Text Chat & Structured System Events):**
- **Client → Server (C→S):**
  - Payload: `TextLen(u16 BE) | TextUTF8(TextLen bytes)`. Minimum length is `3` bytes; `2 + TextLen == len(CmdPayload)`.
  - Messages are always scoped to the sender's current room (`RoomID` is derived server-side from the active session).
- **Text Validation & Length Limits:**
  - Must be valid UTF-8 with no `0x00` bytes or non-printable control characters `< 0x20` (except `\n` and `\t`), and non-empty after whitespace trimming (`>= 1` byte).
  - User message maximum length: **`1024` UTF-8 bytes**. With `Control` (14 B), `ControlInner` (15 B), S→C `CMD_CHAT_MESSAGE` header (20 B + up to 32 B nickname), and Poly1305 tag (16 B), the worst-case UDP datagram is `1121` bytes (`<= 1200` B MTU).
  - Invalid, empty, or oversized messages are rejected with `CMD_ERROR` (`InternalError`).
- **Server Flood Rate Limit:**
  - Per-session token bucket: **burst of `5` messages**, refilling **`1` message per `1000 ms`**. Excess messages are dropped and answered with `CMD_ERROR` (`InternalError`, `"chat rate limit exceeded"`).
- **Server → Client (S→C) Broadcast:**
  - Base header: `Flags(u8) | RoomID(u32 BE) | SenderUserID(u32 BE) | TimestampMs(u64 BE) | NickLen(u8) | NickUTF8 | TextLen(u16 BE) | TextUTF8`.
  - `Flags` bits:
    - `bit 0` (`0x01`): `IsSystem` (`0` = user message, `1` = room/server system event)
    - `bit 1` (`0x02`): `HasSystemData` (`1` = followed by `SystemEventBlock`; valid only when `IsSystem = 1`, i.e. `Flags = 0x03`)
    - `bits 2..7`: reserved (`0`)
  - When `IsSystem = 0`, the server broadcasts to all active sessions in `sender.RoomID` (including the sender for authoritative `TimestampMs` confirmation), with `20 + NickLen + TextLen == len(CmdPayload)`, `NickLen <= 32`, `1 <= TextLen <= 1024`.
- **Structured `SystemEventBlock` (when `Flags & 0x02 != 0`):**
  - Appended immediately after `TextUTF8` in Big-Endian:
    `EventType(u8) | EventFlag(u8: 0 or 1) | ActorNickLen(u8) | ActorNickUTF8 | TargetNickLen(u8) | TargetNickUTF8 | RoomNameLen(u8) | RoomNameUTF8 | FromRoomNameLen(u8) | FromRoomNameUTF8 | ToRoomNameLen(u8) | ToRoomNameUTF8`
  - Bounds: `SenderUserID = 0`, `NickLen = 0`, `TextLen <= 512` (English fallback string), `ActorNickLen <= 32`, `TargetNickLen <= 32`, `RoomNameLen <= 64`, `FromRoomNameLen <= 64`, `ToRoomNameLen <= 64`, `EventFlag` in `{0, 1}`, and total `len(CmdPayload) <= 1155` bytes (strictly `<= 1200` B UDP MTU).

  | `EventType` | Name | Populated `SystemEventData` Fields | Trigger |
  | :--- | :--- | :--- | :--- |
  | `0` | `None` | *(empty)* | Untyped system event or user chat message (uses `TextUTF8`) |
  | `1` | `UserJoined` | `targetNick`, `roomName` | Client finishes handshake and enters `AssignedRoomID` |
  | `2` | `UserLeft` | `targetNick`, `roomName`, `flag` (`false`=disconnect, `true`=ghost timeout) | Disconnect or ghost timeout (not sent on `SessionReplaced`) |
  | `3` | `UserMovedRoom` | `targetNick`, `fromRoomName`, `toRoomName`, `actorNick` (optional), `flag` (`false`=old room, `true`=new room) | Voluntary room switch, `MoveRoom`, or `Lobby` fallback after room deletion |
  | `4` | `UserNickChanged` | `actorNick` (old), `targetNick` (new) | In-session nickname change via `CMD_USER_STATE` |
  | `5` | `RoomCreated` | `roomName`, `actorNick`, `flag` (`true`=permanent, `false`=temporary) | `CMD_ROOM_CREATE` broadcast to all active sessions |
  | `6` | `RoomDeleted` | `roomName`, `actorNick` (optional), `flag` (`true`=admin delete, `false`=empty temp cleanup) | `CMD_ROOM_DELETE` or automatic empty temporary room cleanup |
  | `7` | `PrioritySpeakerChanged` | `targetNick`, `actorNick`, `flag` (`true`=enabled, `false`=disabled) | `CMD_MOD_ACTION` (`PrioritySpeakerOn` / `Off`) |
  | `8` | `UserKicked` | `actorNick`, `targetNick`, `roomName` | `CMD_MOD_ACTION` (`Kick`) sent to previous room |
  | `9` | `UserBanned` | `actorNick`, `targetNick`, `roomName` | `CMD_MOD_ACTION` (`Ban`) sent to previous room |

**`RoomRecord` Layout:**
`RoomID(u32) | ParentID(u32) | MaxUsers(u32) | BitrateLimitBps(u32) | MinRolePriority(i32) | IsPermanent(u8) | NameLen(u8) | NameUTF8`

**`UserRecord` Layout:**
`UserID(u32) | RoomID(u32) | RolePriority(i32) | Permissions(u64) | StateFlags(u8) | NickLen(u8) | NickUTF8 | RoleNameLen(u8) | RoleNameUTF8`

**`StateFlags` Bits (in `UserRecord` and `CMD_USER_STATE`):**
- `bit 0` (`0x01`): `isServerMuted` (ignored in C→S)
- `bit 1` (`0x02`): `isSelfMuted`
- `bit 2` (`0x04`): `isDeafened`
- `bits 3..4` (`(flags >> 3) & 0x03`): `activeRadioPreset` (`0..3`)
- `bit 5` (`0x20`): `isPrioritySpeaker` (ignored in C→S; managed by server via `CMD_MOD_ACTION`)
- `bits 6..7`: reserved (`0`)

**`UpdateMask` Bits (in C→S `CMD_USER_STATE`):**
- `bit 0` (`0x01`): update `isSelfMuted`
- `bit 1` (`0x02`): update `isDeafened`
- `bit 2` (`0x04`): update `activeRadioPreset`
- `bit 3` (`0x08`): update `Nickname` (enforcing uniqueness and the 5-nickname limit per Ed25519 key)

**Priority Speaker Rules:**
- Toggled via `CMD_MOD_ACTION` (`0x08`) with `Action = 6` (`PrioritySpeakerOn`) or `Action = 7` (`PrioritySpeakerOff`), `TargetUserID`, `TargetRoomID = 0`.
- Requires **`MuteOthers`** (`0x04`). Allowed on self (`actorID == targetID`) or on other users where `actorPriority >= targetPriority`. On success, broadcasts `CMD_USER_STATE` (`Updated`) and system chat event `PrioritySpeakerChanged`.
- Scoped to the current room session and automatically cleared (`false`) upon voluntary room switch (`CMD_ROOM_JOIN`), forced move (`MoveRoom` / room deletion), or disconnect/timeout.

**Nickname Ownership & In-Session Nickname Changes:**
- Nicknames are trimmed of leading/trailing whitespace and must be **1 to 32 UTF-8 bytes**.
- Normalized form uses Unicode `trim` + `lowercase`.
- Each normalized nickname belongs exclusively to a single user identity (Ed25519 public key). One key may claim **at most 5 distinct normalized nicknames** (reusing or changing casing of an already-claimed nickname does not consume a new slot).
- Claimed by another key → `NicknameTaken (13)`; limit exceeded → `NicknameLimitReached (14)`.
- Enforced both in `ClientHello` (atomically within the invite-consumption transaction in `invite_only` mode so failed attempts never burn invites) and in `CMD_USER_STATE` (`UpdateMask bit 3`, which also broadcasts `UserNickChanged` on success).

**Permission Bitmask (`Permissions`, `uint64` BE):**
`0x01 = Speak`, `0x02 = CreateTempRoom`, `0x04 = MuteOthers`, `0x08 = MoveUsers`, `0x10 = KickBan`, `0x20 = IssueInvite`, `0x40 = ManageRooms`.

**Default Roles & Room:**
* Roles: `Admin` (`priority=100`, `permissions=0x7F`), `Moderator` (`priority=50`, `permissions=0x3F`), `Member` (`priority=10`, `permissions=0x03`), `Guest` (`priority=0`, `permissions=0x01`).
* Default room: `Lobby` (`RoomID = 1`, `ParentID = 0`, `IsPermanent = 1`).

**`ErrorCode` Values (`uint16` BE):**
`0 = None`, `1 = InvalidInviteLink`, `2 = InvalidRecoveryKey`, `3 = IdentityNotInitialized`, `4 = AuthFailed`, `5 = InviteExpiredOrUsed`, `6 = UserBanned`, `7 = SessionReplaced`, `8 = RoomFull`, `9 = PermissionDenied`, `10 = NetworkTimeout`, `11 = AudioDeviceError`, `12 = InternalError`, `13 = NicknameTaken`, `14 = NicknameLimitReached`.

> **Duplicate Login (`SessionReplaced`):** if a client successfully authenticates with a `ClientSignPub` that already has an active session, the server sends `CMD_ERROR` with `ErrorCode = 7 (SessionReplaced)` to the old session and closes it.

---

## 6. Roaming (`RoamPing` `0x11` / `RoamPong` `0x12`) & `KeepAlive` (`0x30`)

### 6.1. `RoamPing` (`0x11`) & `RoamPong` (`0x12`)
* **Header / AAD (14 bytes):** `Type(1B: 0x11 or 0x12) | Flags(1B=0x00) | SessionID(u32 BE) | WireSeq(u64 BE)`.
* **Encrypted Payload (16 bytes):** `ClientSendTimeUs(u64 BE) | ChallengeToken(u64 BE)`.
* **Migration Logic:** upon detecting a local interface/port change (or periodically), the client sends `RoamPing`. The server **first** verifies the AEAD tag under `k_c2s` and anti-replay `WireSeq`, and **only then** updates the session's source address and replies with `RoamPong` to the new address.

### 6.2. `KeepAlive` (`0x30`)
* **Header / AAD (14 bytes):** `Type(1B: 0x30) | Flags(1B=0x00) | SessionID(u32 BE) | WireSeq(u64 BE)`.
* **Encrypted Payload (8 bytes):** `TimestampMs(u64 BE)`.
* Interval: every 5 seconds when idle. Server ghost timeout: 30 seconds.

---

## 7. `Voice` Packet (`0x20`) & Media Relay

### 7.1. `Voice` Packet Format (`0x20`)

**Plaintext Header / AAD (22 bytes):**

| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `Type` | `0x20` |
| `1` | 1 | `Flags` | `bits 0..1` (`0x03`): `RadioPreset` (`0..3`)<br>`bit 2` (`0x04`): `DTX` (1 = end of utterance / Roger Beep trigger)<br>`bit 3` (`0x08`): `Piggyback` (1 = current + previous frame)<br>`bit 4` (`0x10`): `Whisper` (1 = whisper to `RoomID`)<br>`bits 5..7`: `0` |
| `2..5` | 4 | `SessionID` | Sender `uint32` BE session ID (for O(1) server lookup) |
| `6..9` | 4 | `SenderUserID` | Sender `uint32` BE user ID |
| `10..13` | 4 | `RoomID` | Target `uint32` BE room ID |
| `14..17` | 4 | `KeyEpoch` | `RoomKey` epoch (`uint32` BE) |
| `18..21` | 4 | `VoiceSeq` | Frame sequence number (`uint32` BE, `>= 1`, monotonic per `(SenderUserID, KeyEpoch)`) |

**Encrypted Payload (key `RoomKey`, nonce `[0x20, 0,0,0, SenderUserID_BE(4), VoiceSeq_BE(4)]`, AAD = bytes `0..21`):**
* If `Flags.Piggyback == 0`:
  `Plaintext = OpusFrame` (single 20 ms Opus frame).
* If `Flags.Piggyback == 1` (used when packet loss > 8%):
  `Plaintext = CurrentFrameLen(uint16 BE) || CurrentOpusFrame(CurrentFrameLen bytes) || PrevOpusFrame(remainder)`.

### 7.2. Server Relay Rules (Zero-Decrypt Relay)
1. The server **never stores `RoomKey`** and never decrypts `Voice` payloads.
2. Receive and send buffers are pooled with zero per-packet heap allocations (`sync.Pool`).
3. The server validates:
   - `SessionID` is active and `session.UserID == SenderUserID`;
   - the user holds `Speak` and is not server-muted;
   - rate limit: at most **65 packets/sec** per `UserID` (excess packets are dropped);
   - target `RoomID` matches the sender's current room (or is an authorized `Whisper` target when `Flags.Whisper == 1`).
4. The server forwards the datagram **byte-for-byte unmodified** to all other participants in `RoomID` (excluding the sender and deafened users).

### 7.3. Client Rules (Anti-Loss, Key Rotation & Radio DSP)
* **Room Key Rotation:** the client keeps `current` (`KeyEpoch`) and `previous` (`KeyEpoch - 1`, retained for 3000 ms for in-flight packets). When a user leaves or is kicked, the server sends `CMD_ROOM_REKEY` with a fresh `RoomKey` and `KeyEpoch + 1` to remaining occupants.
* **Adaptive Anti-Loss:**
  - `0% .. 3%` loss: `Normal` (single 20 ms Opus frame).
  - `3% .. 8%` loss: `OpusFEC` (Opus In-Band FEC enabled).
  - `> 8%` loss: `Piggyback` (`Flags.Piggyback = 1`, repeats previous frame).
* **Audio Format:** 48,000 Hz, mono, `float32`, 20 ms frame = **960 samples** (`RNNoise` runs in two **480-sample** passes).
* **Radio DSP Effect:** microphone audio is always Opus-encoded **clean** (after noise suppression and AGC). Radio DSP processing runs **strictly on the receiver** after Opus decoding and before mixing:
  - `Clean` (`0`): bypass.
  - `TacticalVHF` (`1`): `350–3200 Hz` IIR bandpass filter, hard compressor + `tanh` saturator, dynamic squelch noise scaled by configured intensity and packet loss, squelch click, and Roger Beep on `Flags.DTX = 1`.
  - `CivilianCB` (`2`): `250–3800 Hz` IIR bandpass filter, soft `tanh` overdrive, moderate noise.
  - `Intercom` (`3`): `300–3500 Hz` IIR bandpass filter, tight headset compression, subtle background hum.

---

## 8. `kvp://` URI and Recovery Key Formats

### 8.1. Connection / Invite URI (`kvp://`)
```text
kvp://<host>[:<port>]?pk=<serverPubKeyBase64Url>[&inv=<inviteCode>]
```
* **Scheme:** `kvp://` (case-insensitive).
* `port`: integer `1..65535`; defaults to `42069` if omitted. IPv6 hosts are bracketed, e.g. `kvp://[::1]:42069?pk=...`.
* `pk`: **required** — 32-byte static server X25519 public key `S_pub`, encoded in **unpadded Base64URL** (43 characters).
* `inv`: **optional** — single-use or multi-use invite code for `invite_only` servers.

### 8.2. Recovery Key (Ed25519 Seed Backup)
* Input: 32-byte `C_seed`.
* Checksum (3 bytes): `chk = BLAKE2b-256(key=nil, msg="KVP-RECOVERY-v1" || C_seed)[0:3]`.
* Encoding: 35 bytes (`C_seed || chk`) encoded as **unpadded uppercase RFC 4648 Base32** → exactly **56 characters**, formatted in 14 hyphen-separated 4-character groups (`XXXX-XXXX-...-XXXX`).
* During recovery, whitespace and hyphens are stripped, characters uppercased, 35 bytes decoded, and `chk` verified (`InvalidRecoveryKey` on mismatch).
