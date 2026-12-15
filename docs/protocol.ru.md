# Kestrel Voice Protocol (KVP) — Спецификация протокола

[English](protocol.md) | **Русский**

Этот документ описывает сетевой формат пакетов, криптографию, транспорт управления (ARQ), медиаконвейер и формат ссылок `kvp://` протокола **Kestrel Voice Protocol (KVP)**.

---

## 1. Базовые инварианты

1. **Порядок байт:** все многобайтовые целые числа (`uint16`, `uint32`, `int32`, `uint64`) кодируются строго в **Big-Endian**.
2. **Единый UDP-порт и MTU:** весь трафик (`Handshake`, `Control`, `RoamPing/Pong`, `Voice`, `KeepAlive`) передаётся по одному UDP-порту (по умолчанию `42069`). Максимальный размер любой UDP-датаграммы — **1200 байт** (для исключения IP-фрагментации).
3. **DSCP / IP_TOS:** на клиентских и серверных UDP-сокетах выставляется значение `0xB8` (`EF` — Expedited Forwarding).
4. **Идентичность Ed25519 (совместимость Go ↔ libsodium):**
   - Приватный ключ клиента хранится и передаётся исключительно как **32-байтный seed** (`C_seed`).
   - Go: `priv := ed25519.NewKeyFromSeed(seed)` → `pub := priv.Public().(ed25519.PublicKey)`, `ed25519.Sign(priv, msg)`.
   - C++ (`libsodium`): `crypto_sign_seed_keypair(pk, sk, seed)` → `crypto_sign_detached(sig, nullptr, msg, msg_len, sk)`.
5. **AEAD-шифрование:** **RFC 8439 IETF ChaCha20-Poly1305** (ключ 32 байта, **12-байтный nonce**, **16-байтный Poly1305 тег**; именно IETF-вариант `*_ietf_*`).
6. **Хеширование и KDF:** **BLAKE2b** без salt и personalization (`BLAKE2b-256` и `BLAKE2b-512` с ключом или без него).
7. **Обмен ключами X25519:** RFC 7748. Общий секрет, состоящий из одних нулей, отвергается.

### 1.1. Идентификаторы протокола и доменные метки

* **Название и версия протокола:** **Kestrel Voice Protocol (KVP) v1.1.0** (`ProtoVersion = 0x01` на проводе; `protocol_version = "1.1.0"` в [kvp_constants.json](../proto/kvp_constants.json) и `protocol_semver = "1.1.0"` в [vectors.json](../tests/vectors.json)).
* **Политика версий клиента:** Десктопный клиент / UI следует `MAJOR.MINOR.PATCH` (`v1.3.1`, третья цифра зарезервирована под багфиксы).
* **Схема ссылок:** `kvp://` (регистронезависимо, подробнее в [разделе 8](#8-форматы-ссылки-kvp-и-recovery-key)).
* **Криптографические доменные строки:** `KVP-HDR-MASK-v1`, `KVP-INIT-v1`, `KVP-AUTH-v1`, `KVP-COOKIE-v1`, `KVP-SESSION-v1`, `KVP-KEYS-v1`, `KVP-RECOVERY-v1` (см. [kvp_constants.json](../proto/kvp_constants.json) и эталонные тест-векторы [vectors.json](../tests/vectors.json)).

---

## 2. Типы пакетов и Header Masking

Первый байт любого UDP-пакета KVP — `Type` (до маскирования), второй — `Flags`.

| `Type` | Имя | Направление | Назначение |
| :--- | :--- | :--- | :--- |
| `0x01` | `ClientHello` | C → S | Инициация 1-RTT хендшейка (с `Cookie` или без) |
| `0x03` | `CookieChallenge` | S → C | Stateless anti-DDoS вызов с 32-байтным `Cookie` |
| `0x04` | `ServerHello` | S → C | Завершение 1-RTT хендшейка, выдача `SessionID` и начального `RoomKey` |
| `0x10` | `Control` | C ↔ S | Надёжный ARQ-канал команд (окно 32 пакета) |
| `0x11` | `RoamPing` | C → S | Проверка RTT и миграция UDP-адреса |
| `0x12` | `RoamPong` | S → C | Подтверждение `RoamPing` и эхо метки времени |
| `0x20` | `Voice` | C ↔ S | Голосовой Opus-фрейм (сервер ретранслирует без расшифровки) |
| `0x30` | `KeepAlive` | C ↔ S | Поддержание NAT-сессии (интервал 5 с, Ghost-таймаут 30 с) |

### 2.1. Header Masking (`enable_header_masking`)

По умолчанию маскирование заголовка (`enable_header_masking`) выключено (`false`).
При `enable_header_masking == true` обфусцируются **первые 2 байта** (`Type`, `Flags`) любого пакета KVP (длина каждого валидного пакета всегда `>= 38` байт):

1. Ключ маскирования сервера (вычисляется один раз из публичного X25519-ключа сервера `S_pub`):
   $$k_{\text{mask}} = \text{BLAKE2b-256}(\text{key}=\varnothing,\ \text{msg}=\texttt{"KVP-HDR-MASK-v1"} \parallel S_{\text{pub}})$$
2. Для конкретного пакета длиной $L \ge 34$ байта берётся срез `packet[2 : min(L, 34)]` (32 байта после заголовка `[0..1]`, содержащие меняющиеся `E_c_pub` / `WireSeq` / `VoiceSeq` / шифртекст):
   $$\text{mask} = \text{BLAKE2b-256}(\text{key}=k_{\text{mask}},\ \text{msg}=\text{packet}[2 : \min(L, 34)])$$
3. XOR первых двух байт:
   - `packet[0] ^= mask[0]`
   - `packet[1] ^= mask[1]`
4. **Обработка на приёмнике:** если `enable_header_masking == true`, приёмник сначала снимает XOR с `packet[0..1]`, и только потом читает `Type`/`Flags` и проверяет AEAD (AAD всегда считается по **незамаскированному** заголовку).

---

## 3. Криптографический 1-RTT хендшейк (Noise_IK-подобный)

### 3.1. Ключи сторон
* **Сервер:** статическая пара X25519 `(S_priv, S_pub)` (32 байта). Клиент получает `S_pub` из ссылки `kvp://...?pk=...`. Также сервер хранит случайный 32-байтный секрет `cookie_secret` для генерации stateless-cookie.
* **Клиент:** постоянный Ed25519-ключ `(C_sign_priv, C_sign_pub)` из 32-байтного seed `C_seed`. Для каждого подключения клиент генерирует свежую эфемерную пару X25519 `(E_c_priv, E_c_pub)`.

### 3.2. Вывод начального ключа `k_init`
$$\text{dh}_{es} = \text{X25519}(E_{c,\text{priv}}, S_{\text{pub}}) = \text{X25519}(S_{\text{priv}}, E_{c,\text{pub}})$$
$$k_{\text{init}} = \text{BLAKE2b-256}(\text{key}=\text{dh}_{es},\ \text{msg}=\texttt{"KVP-INIT-v1"} \parallel E_{c,\text{pub}} \parallel S_{\text{pub}})$$

Nonce для `ClientHello` (12 байт):
`[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]` (`Type=0x01`, `Seq=1`).

### 3.3. Формат `ClientHello` (`Type = 0x01`)

**Открытый заголовок / AAD (68 байт):**

| Смещение | Размер | Поле | Описание |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `Type` | `0x01` |
| `1` | 1 | `Flags` | `bit 0`: `HasCookie` (`0` — первый запрос, `1` — повтор с Cookie); биты `1..7 = 0` |
| `2` | 1 | `ProtoVersion` | `0x01` |
| `3` | 1 | `Reserved` | `0x00` |
| `4..35` | 32 | `E_c_pub` | Эфемерный публичный X25519-ключ клиента |
| `36..67` | 32 | `Cookie` | 32 нуля, если `HasCookie=0`; иначе 32-байтный `Cookie` из `CookieChallenge` |

**Зашифрованный блок `ClientHelloInner` (ключ `k_init`, nonce см. выше, AAD = байты `0..67`):**

| Поле | Размер | Описание |
| :--- | :--- | :--- |
| `ClientSignPub` | 32 | Публичный ключ Ed25519 клиента (`C_sign_pub`) |
| `ClientTimestampMs` | 8 | Unix-время в миллисекундах (`uint64` BE); сервер проверяет `\|now - ts\| <= 60000` мс |
| `ClientNonce` | 16 | Случайные байты клиента |
| `AuthMode` | 1 | `0x00` = open / уже зарегистрированный пользователь, `0x01` = инвайт-код, `0x02` = пароль сервера |
| `NicknameLen` | 1 | Длина никнейма (`1..32`) |
| `Nickname` | `NicknameLen` | UTF-8 никнейм клиента |
| `AuthSecretLen` | 1 | Длина секрета (`0..128`) |
| `AuthSecret` | `AuthSecretLen` | Код инвайта (`inv`) или пароль сервера (пусто при `AuthMode=0x00`) |
| `Signature` | 64 | Ed25519-подпись клиента над транскриптом |

**Подписываемый транскрипт для `Signature`:**
$$\text{transcript}_{\text{auth}} = \texttt{"KVP-AUTH-v1"} \parallel S_{\text{pub}} \parallel E_{c,\text{pub}} \parallel \text{ClientTimestampMs}_{\text{BE}}(8) \parallel \text{ClientNonce}(16) \parallel \text{AuthMode}(1) \parallel \text{NicknameLen}(1) \parallel \text{Nickname} \parallel \text{AuthSecretLen}(1) \parallel \text{AuthSecret}$$

Итого на проводе: `68 (AAD) + len(ClientHelloInner) + 16 (Poly1305 tag)`.

### 3.4. Формат `CookieChallenge` (`Type = 0x03`)

При включённой анти-DDoS защите на первый `ClientHello` без `HasCookie` сервер **не выделяет память под сессию** и отвечает stateless-пакетом длиной ровно **68 байт**:

| Смещение | Размер | Поле | Описание |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `Type` | `0x03` |
| `1` | 1 | `Flags` | `0x00` |
| `2` | 1 | `ProtoVersion` | `0x01` |
| `3` | 1 | `Reserved` | `0x00` |
| `4..35` | 32 | `EchoE_c_pub` | Копия `E_c_pub` из `ClientHello` |
| `36..67` | 32 | `Cookie` | `ServerTimestampSec_BE(8B) \|\| Tag(24B)` |

**Вычисление `Cookie`:**
$$\text{Tag}_{24} = \text{BLAKE2b-256}(\text{key}=\text{cookie\_secret},\ \text{msg}=\texttt{"KVP-COOKIE-v1"} \parallel \text{IPBytes} \parallel \text{Port}_{\text{BE}}(2) \parallel \text{ServerTimestampSec}_{\text{BE}}(8) \parallel E_{c,\text{pub}})[0:24]$$
где `IPBytes` — 4 байта для IPv4 (в т.ч. развёрнутый IPv4-mapped IPv6) или 16 байт для IPv6.
При получении повторного `ClientHello` сервер проверяет `now_sec - ts <= 30` и константно-временно сравнивает `Tag_24`.

### 3.5. Вывод сессионных ключей `k_c2s`, `k_s2c` и формат `ServerHello` (`Type = 0x04`)

После проверки `ClientHello` (подпись Ed25519, метка времени, режим доступа `invite_only`/`password`/`open`, статус бана, уникальность и лимит 5 никнеймов на идентичность) сервер:
1. Выделяет `SessionID` (`uint32` > 0; при отклонении хендшейка `SessionID = 0`).
2. Генерирует свежую эфемерную пару X25519 `(E_s_priv, E_s_pub)`.
3. Вычисляет ключи сессии:
   $$\text{dh}_{ee} = \text{X25519}(E_{s,\text{priv}}, E_{c,\text{pub}}) = \text{X25519}(E_{c,\text{priv}}, E_{s,\text{pub}})$$
   $$\text{master\_secret} = \text{BLAKE2b-256}(\text{key}=\text{dh}_{ee},\ \text{msg}=\texttt{"KVP-SESSION-v1"} \parallel \text{dh}_{es} \parallel E_{c,\text{pub}} \parallel E_{s,\text{pub}} \parallel S_{\text{pub}} \parallel C_{\text{sign\_pub}})$$
   $$\text{keys}_{64} = \text{BLAKE2b-512}(\text{key}=\text{master\_secret},\ \text{msg}=\texttt{"KVP-KEYS-v1"} \parallel \text{SessionID}_{\text{BE}}(4))$$
   $$k_{c2s} = \text{keys}_{64}[0:32], \qquad k_{s2c} = \text{keys}_{64}[32:64]$$

**Открытый заголовок / AAD `ServerHello` (72 байта):**

| Смещение | Размер | Поле | Описание |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `Type` | `0x04` |
| `1` | 1 | `Flags` | `bit 0`: `Accepted` (`1` = успех, `0` = отказ с кодом ошибки) |
| `2` | 1 | `ProtoVersion` | `0x01` |
| `3` | 1 | `Reserved` | `0x00` |
| `4..7` | 4 | `SessionID` | Назначенный сервером `uint32` BE (`0` при `Accepted=0`) |
| `8..39` | 32 | `E_s_pub` | Эфемерный публичный X25519-ключ сервера |
| `40..71` | 32 | `EchoE_c_pub` | Эхо `E_c_pub` клиента |

**Зашифрованный блок `ServerHelloInner` (ключ `k_s2c`, nonce `[0x04, 0,0,0, 0..0 (8B)]`, AAD = байты `0..71`):**

| Поле | Размер | Описание |
| :--- | :--- | :--- |
| `StatusCode` | 2 (`uint16` BE) | `0` (`None`) при успехе, иначе код `ErrorCode` (раздел 5.3) |
| `SelfUserID` | 4 (`uint32` BE) | ID пользователя (`0` при отказе) |
| `SelfPermissions` | 8 (`uint64` BE) | Битовая маска прав |
| `AssignedRoomID` | 4 (`uint32` BE) | Начальная комната (обычно `1` = `Lobby`) |
| `KeyEpoch` | 4 (`uint32` BE) | Начальная эпоха ключа комнаты (`>= 1`) |
| `RoomKey` | 32 | Начальный ключ `ChaCha20-Poly1305` для `AssignedRoomID` |
| `ServerTimeMs` | 8 (`uint64` BE) | Серверное время Unix ms |
| `ReasonLen` | 1 (`uint8`) | Длина текста причины ошибки (`0` при успехе) |
| `ReasonUTF8` | `ReasonLen` | Текст ошибки в UTF-8 |

> **Завершение 1-RTT:** клиент получает `SessionID`, `k_c2s`, `k_s2c`, `SelfUserID`, `SelfPermissions`, `AssignedRoomID`, `KeyEpoch` и `RoomKey` в одном ответном пакете. Вслед за `ServerHello` сервер отправляет списки комнат и участников через `Control` (`CMD_ROOM_LIST`, `CMD_USER_LIST`).

---

## 4. Схема Nonce для пост-хендшейковых пакетов

| Контур | Ключ | Формат 12-байтного Nonce |
| :--- | :--- | :--- |
| `Control` (`0x10`) | `k_c2s` / `k_s2c` | `[0x10, Dir(1B), 0x00, 0x00, WireSeq_BE(8B)]` (`Dir`: `0x01` C→S, `0x02` S→C; `WireSeq >= 1`) |
| `RoamPing` (`0x11`) | `k_c2s` | `[0x11, 0x01, 0x00, 0x00, WireSeq_BE(8B)]` |
| `RoamPong` (`0x12`) | `k_s2c` | `[0x12, 0x02, 0x00, 0x00, WireSeq_BE(8B)]` |
| `KeepAlive` (`0x30`) | `k_c2s` / `k_s2c` | `[0x30, Dir(1B), 0x00, 0x00, WireSeq_BE(8B)]` |
| `Voice` (`0x20`) | `RoomKey` | `[0x20, 0x00, 0x00, 0x00, SenderUserID_BE(4B), VoiceSeq_BE(4B)]` |

Включение `SenderUserID` в Nonce голосового пакета исключает коллизию nonce при одновременной речи нескольких участников под общим `RoomKey`. Применение `WireSeq` в `Control`/`Roam`/`KeepAlive` гарантирует уникальность nonce при ретрансмиссиях ARQ (повторная отправка получает новый `WireSeq`).

---

## 5. Контур управления `Control` (`0x10`) и ARQ (окно 32)

### 5.1. Формат пакета `Control` (`0x10`)

**Открытый заголовок / AAD (14 байт):**

| Смещение | Размер | Поле | Описание |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `Type` | `0x10` |
| `1` | 1 | `Flags` | `bit 0`: `AckOnly` (только подтверждения); `bit 1`: `HasMessage` (содержит команду `CmdType`) |
| `2..5` | 4 | `SessionID` | `uint32` BE |
| `6..13` | 8 | `WireSeq` | `uint64` BE (`>= 1`, монотонно растёт с каждым отправленным UDP-пакетом, включая повторы) |

**Зашифрованный блок `ControlInner` (ключ `k_c2s` или `k_s2c`, AAD = байты `0..13`):**

| Смещение внутри Inner | Размер | Поле | Описание |
| :--- | :--- | :--- | :--- |
| `0..3` | 4 | `AckReliableSeq` | `uint32` BE — последний **непрерывно** полученный `ReliableSeq` от собеседника (`0`, если команд ещё не было) |
| `4..7` | 4 | `AckBitmap` | `uint32` BE — SACK-битовая маска окна **32 пакета**: бит `i` (`0..31`) равен `1`, если получен пакет с `ReliableSeq == AckReliableSeq + 1 + i` |
| `8..11` | 4 | `ReliableSeq` | `uint32` BE — порядковый номер надёжной команды (`>= 1` при `HasMessage=1`, `0` при `HasMessage=0`) |
| `12` | 1 | `CmdType` | Код команды (см. таблицу ниже, `0x00` при `HasMessage=0`) |
| `13..14` | 2 | `CmdPayloadLen` | `uint16` BE — длина `CmdPayload` |
| `15..` | `CmdPayloadLen` | `CmdPayload` | Бинарные данные команды |

### 5.2. Правила ARQ-окна (32 пакета)
* Максимальное число неподтверждённых исходящих команд в полёте (`inflight`): **32**.
* Таймаут ретрансмиссии (RTO): `max(200 ms, 2 * RTT)`, с экспоненциальным отступом до `2000 ms`.
* При ретрансмиссии команда сохраняет исходный `ReliableSeq`, но получает **новый** `WireSeq` и текущие актуальные `AckReliableSeq` + `AckBitmap`.
* Если за 15 секунд не получено подтверждение на активную команду (или нет входящего трафика > 30 с — Ghost-таймаут), сессия разрывается с `NetworkTimeout`.

### 5.3. Таблица `CmdType` и бинарная кодировка payload

| `CmdType` | Имя | Направление | Бинарный формат `CmdPayload` (Big-Endian) |
| :--- | :--- | :--- | :--- |
| `0x00` | `CMD_NOP` | C ↔ S | Пусто (пакет только с ACK/SACK) |
| `0x01` | `CMD_ROOM_LIST` | S → C | `ChunkIndex(u8) \| TotalChunks(u8) \| Count(u16)` + `Count` записей `RoomRecord` |
| `0x02` | `CMD_USER_LIST` | S → C | `ChunkIndex(u8) \| TotalChunks(u8) \| Count(u16)` + `Count` записей `UserRecord` |
| `0x03` | `CMD_ROOM_JOIN` | C ↔ S | C→S: `TargetRoomID(u32)`<br>S→C: `UserID(u32) \| RoomID(u32)` |
| `0x04` | `CMD_ROOM_CREATE` | C ↔ S | C→S: `ParentID(u32) \| MaxUsers(u32) \| IsPermanent(u8: 0=temp, 1=permanent) \| NameLen(u8) \| NameUTF8`<br>S→C: `RoomRecord` |
| `0x05` | `CMD_ROOM_REKEY` | S → C | `RoomID(u32) \| KeyEpoch(u32) \| RoomKey(32B)` |
| `0x06` | `CMD_USER_STATE` | C ↔ S | C→S: `UpdateMask(u8) \| StateFlags(u8) \| NickLen(u8) \| NickUTF8`<br>S→C: `EventKind(u8: 1=Joined,2=Updated,3=Left) \| UserID(u32)` + (если `EventKind != 3`) поля `UserRecord` без `UserID` |
| `0x07` | `CMD_TELEMETRY` | C ↔ S | C→S: `ClientRxLossPermille(u16) \| ClientSendTimeMs(u64)`<br>S→C: `ServerRxLossPermille(u16) \| EchoClientSendTimeMs(u64) \| ServerTimeMs(u64)` |
| `0x08` | `CMD_MOD_ACTION` | C → S | `Action(u8: 1=Kick,2=Ban,3=ServerMute,4=ServerUnmute,5=MoveRoom,6=PrioritySpeakerOn,7=PrioritySpeakerOff) \| TargetUserID(u32) \| TargetRoomID(u32) \| ReasonLen(u8) \| ReasonUTF8` |
| `0x09` | `CMD_INVITE_CREATE` | C ↔ S | C→S: `RoleID(u32) \| MaxUses(u32) \| TTLSeconds(u32)`<br>S→C: `UrlLen(u16) \| FullInviteUrlUTF8` (схема `kvp://...`) |
| `0x0A` | `CMD_ERROR` | S → C | `ErrorCode(u16) \| DetailsLen(u16) \| DetailsUTF8` |
| `0x0B` | `CMD_DISCONNECT` | C ↔ S | `ErrorCode(u16) \| ReasonLen(u8) \| ReasonUTF8` |
| `0x0C` | `CMD_ROOM_DELETE` | C ↔ S | C→S: `RoomID(u32)`<br>S→C: `RoomID(u32)` |
| `0x0D` | `CMD_CHAT_MESSAGE` | C ↔ S | C→S: `TextLen(u16) \| TextUTF8`<br>S→C: `Flags(u8) \| RoomID(u32) \| SenderUserID(u32) \| TimestampMs(u64) \| NickLen(u8) \| NickUTF8 \| TextLen(u16) \| TextUTF8` `[+ SystemEventBlock при Flags & 0x02]` |

**Правила `CMD_ROOM_CREATE` (`0x04`):**
- Поле `IsPermanent` (`uint8`):
  - `0` — временная комната (удаляется сервером при опустошении); требует право `CreateTempRoom` или `ManageRooms`.
  - `1` — постоянная комната (сохраняется на сервере и переживает перезапуск); требует право `ManageRooms`.
- Минимальная длина payload C→S — `10` байт; `10 + NameLen == len(CmdPayload)`, `1 <= NameLen <= 64`.
- При отсутствии права сервер отвечает `CMD_ERROR` (`PermissionDenied`); при некорректном `IsPermanent` (`> 1`), пустом/слишком длинном имени или несуществующем `ParentID` — `CMD_ERROR` (`InternalError`).
- При успехе сервер отвечает инициатору `CMD_ROOM_CREATE` (`RoomRecord`) и рассылает обновлённый `CMD_ROOM_LIST` всем активным сессиям.

**Правила `CMD_ROOM_DELETE` (`0x0C`):**
- Payload C→S и S→C — ровно `4` байта (`RoomID`, `uint32` BE).
- Требует право `ManageRooms` (иначе `PermissionDenied`). Удаление корневой комнаты (`RoomID == 1`, `Lobby`) запрещено (`PermissionDenied`); если комната не найдена — `InternalError`.
- Дочерние комнаты (`parent_id == RoomID`) перепривязываются к корню (`parent_id = 0`).
- Всех участников удаляемой комнаты сервер переводит в `Lobby` (`RoomID = 1`): отправляет переведённым участникам `CMD_ROOM_REKEY` с ключом и `KeyEpoch` комнаты `Lobby`, рассылает `CMD_ROOM_JOIN`, обновлённый `CMD_ROOM_LIST` и подтверждение `CMD_ROOM_DELETE` (`RoomID`).

**Правила `CMD_CHAT_MESSAGE` (`0x0D`) — текстовый чат в комнате и структурированные системные события:**
- **Отправка сообщения клиентом (C → S):**
  - Payload: `TextLen(u16 BE) | TextUTF8(TextLen байт)`. Минимальная длина — `3` байта; `2 + TextLen == len(CmdPayload)`.
  - Сообщение всегда адресуется в текущую комнату отправителя (`RoomID` определяется сервером по активной сессии).
- **Валидация текста и ограничение длины UTF-8:**
  - Текст должен быть валидным UTF-8 без нулевых байтов `0x00` и непечатных управляющих символов `< 0x20` (кроме `\n` и `\t`), а после trim оставаться непустым (`>= 1` байта).
  - Максимальная длина пользовательского сообщения: **`1024` байта** UTF-8. С учётом заголовков `Control` (14 Б), `ControlInner` (15 Б), `CMD_CHAT_MESSAGE` S→C (20 Б + до 32 Б ника) и тега Poly1305 (16 Б) максимальный размер UDP-пакета составляет `1121` байт (`<= 1200` Б MTU).
  - Невалидные, пустые или слишком длинные сообщения отклоняются с `CMD_ERROR` (`InternalError`).
- **Серверный rate-limit от флуда:**
  - Для каждой активной сессии действует token-bucket ограничитель: **всплеск `5` сообщений**, пополнение **`1` сообщение каждые `1000 мс`**. Превышение отбрасывается с ответом `CMD_ERROR` (`InternalError`, `"chat rate limit exceeded"`).
- **Трансляция сообщений (S → C):**
  - Базовый заголовок: `Flags(u8) | RoomID(u32 BE) | SenderUserID(u32 BE) | TimestampMs(u64 BE) | NickLen(u8) | NickUTF8 | TextLen(u16 BE) | TextUTF8`.
  - Биты `Flags`:
    - `bit 0` (`0x01`): `IsSystem` (`0` — сообщение пользователя, `1` — системное событие)
    - `bit 1` (`0x02`): `HasSystemData` (`1` — далее следует `SystemEventBlock`; допустимо только при `IsSystem = 1`, т.е. `Flags = 0x03`)
    - `bits 2..7`: зарезервированы (`0`)
  - При `IsSystem = 0` сервер рассылает сообщение всем активным сессиям в комнате `sender.RoomID` (включая самого отправителя для подтверждения и авторитетного `TimestampMs`), при `20 + NickLen + TextLen == len(CmdPayload)`, `NickLen <= 32`, `1 <= TextLen <= 1024`.
- **Структурированный блок `SystemEventBlock` (при `Flags & 0x02 != 0`):**
  - Следует сразу после `TextUTF8` в Big-Endian:
    `EventType(u8) | EventFlag(u8: 0 или 1) | ActorNickLen(u8) | ActorNickUTF8 | TargetNickLen(u8) | TargetNickUTF8 | RoomNameLen(u8) | RoomNameUTF8 | FromRoomNameLen(u8) | FromRoomNameUTF8 | ToRoomNameLen(u8) | ToRoomNameUTF8`
  - Ограничения: `SenderUserID = 0`, `NickLen = 0`, `TextLen <= 512` (резервная строка на английском), `ActorNickLen <= 32`, `TargetNickLen <= 32`, `RoomNameLen <= 64`, `FromRoomNameLen <= 64`, `ToRoomNameLen <= 64`, `EventFlag` ∈ `{0, 1}`, итого `len(CmdPayload) <= 1155` байт (строго `<= 1200` Б UDP MTU).

  | `EventType` | Имя | Заполняемые поля `SystemEventData` | Когда рассылается |
  | :--- | :--- | :--- | :--- |
  | `0` | `None` | *(пусто)* | Нетипизированное событие или сообщение пользователя (использует `TextUTF8`) |
  | `1` | `UserJoined` | `targetNick`, `roomName` | Вход участника в `AssignedRoomID` после хендшейка |
  | `2` | `UserLeft` | `targetNick`, `roomName`, `flag` (`false`=выход, `true`=Ghost-таймаут) | Отключение или Ghost-таймаут (при `SessionReplaced` не отправляется) |
  | `3` | `UserMovedRoom` | `targetNick`, `fromRoomName`, `toRoomName`, `actorNick` (опц.), `flag` (`false`=в старую комнату, `true`=в новую) | Добровольный переход, `MoveRoom` или перевод в `Lobby` при удалении комнаты |
  | `4` | `UserNickChanged` | `actorNick` (старый), `targetNick` (новый) | Смена ника в активной сессии через `CMD_USER_STATE` |
  | `5` | `RoomCreated` | `roomName`, `actorNick`, `flag` (`true`=постоянная, `false`=временная) | Создание комнаты `CMD_ROOM_CREATE` (всем активным сессиям) |
  | `6` | `RoomDeleted` | `roomName`, `actorNick` (опц.), `flag` (`true`=админом, `false`=автоудаление пустой) | Удаление комнаты `CMD_ROOM_DELETE` или автоочистка пустой временной |
  | `7` | `PrioritySpeakerChanged` | `targetNick`, `actorNick`, `flag` (`true`=вкл, `false`=выкл) | Команда `CMD_MOD_ACTION` (`PrioritySpeakerOn` / `Off`) |
  | `8` | `UserKicked` | `actorNick`, `targetNick`, `roomName` | Кик через `CMD_MOD_ACTION` (в прошлую комнату) |
  | `9` | `UserBanned` | `actorNick`, `targetNick`, `roomName` | Бан через `CMD_MOD_ACTION` (в прошлую комнату) |

**Структура `RoomRecord`:**
`RoomID(u32) | ParentID(u32) | MaxUsers(u32) | BitrateLimitBps(u32) | MinRolePriority(i32) | IsPermanent(u8) | NameLen(u8) | NameUTF8`

**Структура `UserRecord`:**
`UserID(u32) | RoomID(u32) | RolePriority(i32) | Permissions(u64) | StateFlags(u8) | NickLen(u8) | NickUTF8 | RoleNameLen(u8) | RoleNameUTF8`

**Биты `StateFlags` (в `UserRecord` и `CMD_USER_STATE`):**
- `bit 0` (`0x01`): `isServerMuted` (в C→S игнорируется)
- `bit 1` (`0x02`): `isSelfMuted`
- `bit 2` (`0x04`): `isDeafened`
- `bits 3..4` (`(flags >> 3) & 0x03`): `activeRadioPreset` (`0..3`)
- `bit 5` (`0x20`): `isPrioritySpeaker` (в C→S игнорируется; управляется сервером через `CMD_MOD_ACTION`)
- `bits 6..7`: зарезервированы (`0`)

**Биты `UpdateMask` (в C→S `CMD_USER_STATE`):**
- `bit 0` (`0x01`): обновить `isSelfMuted`
- `bit 1` (`0x02`): обновить `isDeafened`
- `bit 2` (`0x04`): обновить `activeRadioPreset`
- `bit 3` (`0x08`): обновить `Nickname` (с проверкой уникальности и лимита 5 ников на Ed25519-ключ)

**Правила Priority Speaker:**
- Назначение и снятие статуса `isPrioritySpeaker` выполняется командой `CMD_MOD_ACTION` (`0x08`) с `Action = 6` (`PrioritySpeakerOn`) или `Action = 7` (`PrioritySpeakerOff`), `TargetUserID`, `TargetRoomID = 0`.
- Требуемое право: **`MuteOthers`** (`0x04`). Разрешено применять как к самому себе (`actorID == targetID`), так и к другим участникам при `actorPriority >= targetPriority`. При успехе рассылается `CMD_USER_STATE` (`Updated`) и системное событие `PrioritySpeakerChanged`.
- Статус действует только в текущей комнате и автоматически сбрасывается в `false` при добровольном переходе (`CMD_ROOM_JOIN`), принудительном перемещении (`MoveRoom` / удаление комнаты) или завершении сессии.

**Правила уникальности и закрепления никнеймов:**
- Никнейм очищается от крайних пробелов и должен иметь длину от **1 до 32 байт** в UTF-8.
- Нормализованная форма вычисляется через Unicode `trim` + `lowercase`.
- Каждый нормализованный никнейм закрепляется строго за одной идентичностью пользователя (публичным ключом Ed25519). Одному ключу разрешено закрепить **не более 5 различных нормализованных никнеймов** (повторное использование уже закреплённого за тем же ключом ника, включая смену регистра, допустимо и не занимает новый слот).
- Если ник занят другим ключом — отказ с `NicknameTaken (13)`; при превышении лимита 5 ников — `NicknameLimitReached (14)`.
- Проверка выполняется как при входе в `ClientHello` (в режиме `invite_only` — атомарно в одной транзакции с потреблением инвайта, чтобы инвайт не сгорал при отказе), так и при смене ника в активной сессии (`CMD_USER_STATE`, `UpdateMask bit 3`, что также рассылает событие `UserNickChanged`).

**Битовая маска прав (`Permissions`, `uint64` BE):**
`0x01 = Speak`, `0x02 = CreateTempRoom`, `0x04 = MuteOthers`, `0x08 = MoveUsers`, `0x10 = KickBan`, `0x20 = IssueInvite`, `0x40 = ManageRooms`.

**Роли и комната по умолчанию:**
* Роли: `Admin` (`priority=100`, `permissions=0x7F`), `Moderator` (`priority=50`, `permissions=0x3F`), `Member` (`priority=10`, `permissions=0x03`), `Guest` (`priority=0`, `permissions=0x01`).
* Комната по умолчанию: `Lobby` (`RoomID = 1`, `ParentID = 0`, `IsPermanent = 1`).

**Коды ошибок `ErrorCode` (`uint16` BE):**
`0 = None`, `1 = InvalidInviteLink`, `2 = InvalidRecoveryKey`, `3 = IdentityNotInitialized`, `4 = AuthFailed`, `5 = InviteExpiredOrUsed`, `6 = UserBanned`, `7 = SessionReplaced`, `8 = RoomFull`, `9 = PermissionDenied`, `10 = NetworkTimeout`, `11 = AudioDeviceError`, `12 = InternalError`, `13 = NicknameTaken`, `14 = NicknameLimitReached`.

> **Двойной вход (`SessionReplaced`):** при успешной аутентификации клиента с тем же `ClientSignPub`, который уже имеет активную сессию, сервер отправляет старой сессии `CMD_ERROR` с `ErrorCode = 7 (SessionReplaced)` и закрывает её.

---

## 6. Роуминг (`RoamPing` `0x11` / `RoamPong` `0x12`) и `KeepAlive` (`0x30`)

### 6.1. `RoamPing` (`0x11`) и `RoamPong` (`0x12`)
* **Заголовок / AAD (14 байт):** `Type(1B: 0x11 или 0x12) | Flags(1B=0x00) | SessionID(u32 BE) | WireSeq(u64 BE)`.
* **Зашифрованный блок (16 байт):** `ClientSendTimeUs(u64 BE) | ChallengeToken(u64 BE)`.
* **Логика миграции:** клиент при смене локального интерфейса/порта (или периодически) шлёт `RoamPing`. Сервер **сначала** проверяет AEAD-тег ключом `k_c2s` и защиту от повтора по `WireSeq`, и **только после успеха** обновляет адрес источника сессии, отвечая `RoamPong` на новый адрес.

### 6.2. `KeepAlive` (`0x30`)
* **Заголовок / AAD (14 байт):** `Type(1B: 0x30) | Flags(1B=0x00) | SessionID(u32 BE) | WireSeq(u64 BE)`.
* **Зашифрованный блок (8 байт):** `TimestampMs(u64 BE)`.
* Интервал отправки: каждые 5 секунд при отсутствии другого трафика. Ghost-таймаут на сервере: 30 секунд.

---

## 7. Голосовой пакет `Voice` (`0x20`) и ретрансляция

### 7.1. Формат пакета `Voice` (`0x20`)

**Открытый заголовок / AAD (22 байта):**

| Смещение | Размер | Поле | Описание |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `Type` | `0x20` |
| `1` | 1 | `Flags` | `bits 0..1` (`0x03`): `RadioPreset` (`0..3`)<br>`bit 2` (`0x04`): `DTX` (1 = конец фразы / триггер Roger Beep)<br>`bit 3` (`0x08`): `Piggyback` (1 = в теле текущий + прошлый фрейм)<br>`bit 4` (`0x10`): `Whisper` (1 = шёпот в `RoomID`)<br>`bits 5..7`: `0` |
| `2..5` | 4 | `SessionID` | `uint32` BE сессии отправителя (для O(1) проверки на сервере) |
| `6..9` | 4 | `SenderUserID` | `uint32` BE отправителя |
| `10..13` | 4 | `RoomID` | `uint32` BE целевой комнаты |
| `14..17` | 4 | `KeyEpoch` | `uint32` BE эпохи `RoomKey` |
| `18..21` | 4 | `VoiceSeq` | `uint32` BE номер фрейма (`>= 1`, монотонно для `(SenderUserID, KeyEpoch)`) |

**Зашифрованный блок (ключ `RoomKey`, nonce `[0x20, 0,0,0, SenderUserID_BE(4), VoiceSeq_BE(4)]`, AAD = байты `0..21`):**
* Если `Flags.Piggyback == 0`:
  `Plaintext = OpusFrame` (один 20-мс фрейм Opus).
* Если `Flags.Piggyback == 1` (режим при потерях > 8%):
  `Plaintext = CurrentFrameLen(uint16 BE) || CurrentOpusFrame(CurrentFrameLen bytes) || PrevOpusFrame(остаток)`.

### 7.2. Правила сервера (Zero-Decrypt Relay)
1. Сервер **не хранит `RoomKey`** и никогда не расшифровывает полезную нагрузку `Voice`.
2. Буферы приёма и отправки переиспользуются без аллокаций на пакет (`sync.Pool`).
3. Сервер проверяет:
   - `SessionID` активен и `session.UserID == SenderUserID`;
   - у пользователя есть право `Speak` и отсутствует серверный мьют;
   - rate-limit: не более **65 пакетов/сек** на `UserID` (пакеты сверх лимита отбрасываются);
   - целевая комната `RoomID` совпадает с текущей комнатой пользователя (либо разрешённый `Whisper` при `Flags.Whisper == 1`).
4. Сервер ретранслирует буфер **без изменения байтов** всем остальным участникам комнаты `RoomID` (кроме отправителя и пользователей с `isDeafened == true`).

### 7.3. Правила клиента (Анти-потери, ротация ключа и DSP рации)
* **Ротация `RoomKey`:** клиент хранит два ключа для текущей комнаты: `current` (`KeyEpoch`) и `previous` (`KeyEpoch - 1`, удерживается 3000 мс для доходящих пакетов). При выходе или кике пользователя сервер рассылает оставшимся участникам `CMD_ROOM_REKEY` с новым `RoomKey` и `KeyEpoch + 1`.
* **Адаптивный Anti-Loss:**
  - Потери `0% .. 3%`: `Normal` (1 Opus-фрейм 20 мс).
  - Потери `3% .. 8%`: `OpusFEC` (встроенный In-Band FEC в Opus).
  - Потери `> 8%`: `Piggyback` (`Flags.Piggyback = 1`, дублирование прошлого фрейма).
* **Аудиоформат:** 48 000 Гц, моно, `float32`, фрейм 20 мс = **960 сэмплов** (`RNNoise` обрабатывает двумя проходами по **480 сэмплов**).
* **Эффект рации:** микрофон говорящего всегда кодируется Opus **чистым** (после шумоподавления и AGC). DSP-эффект рации применяется **строго на стороне получателя** после декодирования Opus и перед микшированием:
  - `Clean` (`0`): байпас.
  - `TacticalVHF` (`1`): полосовой IIR-фильтр `350–3200 Гц`, жёсткий компрессор и `tanh`-сатурация, динамический squelch-шум пропорционально настроенной интенсивности и уровню потерь, squelch-клик и Roger Beep по `Flags.DTX = 1`.
  - `CivilianCB` (`2`): полосовой IIR-фильтр `250–3800 Гц`, мягкий перегруз `tanh`, умеренный шум.
  - `Intercom` (`3`): полосовой IIR-фильтр `300–3500 Гц`, плотная компрессия бортовой гарнитуры, лёгкий фоновый гул.

---

## 8. Форматы ссылки `kvp://` и Recovery Key

### 8.1. Ссылка подключения / инвайта `kvp://`
```text
kvp://<host>[:<port>]?pk=<serverPubKeyBase64Url>[&inv=<inviteCode>]
```
* **Схема:** `kvp://` (регистронезависимо).
* `port`: целое `1..65535`; если опущен — по умолчанию `42069`. Для IPv6 адрес заключается в квадратные скобки, например `kvp://[::1]:42069?pk=...`.
* `pk`: **обязательный** параметр — 32-байтный статический X25519-ключ сервера `S_pub`, закодированный в **Base64URL без padding** (43 символа).
* `inv`: **опциональный** параметр — код приглашения для режима `invite_only`.

### 8.2. Recovery Key (резервная копия Ed25519 seed)
* Вход: 32-байтный `C_seed`.
* Контрольная сумма (3 байта): `chk = BLAKE2b-256(key=nil, msg="KVP-RECOVERY-v1" || C_seed)[0:3]`.
* Кодирование: 35 байт (`C_seed || chk`) кодируются в **RFC 4648 Base32 (верхний регистр, без `=`)** → ровно **56 символов**, форматируемых группами по 4 символа через дефис (`XXXX-XXXX-...-XXXX`, 14 групп).
* При восстановлении удаляются пробелы и дефисы, строка приводится к верхнему регистру, декодируется 35 байт и сверяется контрольная сумма `chk` (при несовпадении возвращается ошибка `InvalidRecoveryKey`).
