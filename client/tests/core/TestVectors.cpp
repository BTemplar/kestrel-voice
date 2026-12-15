#include <catch2/catch_test_macros.hpp>

#include "JsonMini.h"
#include "core/ByteOrder.h"
#include "core/IdentityManager.h"
#include "core/InviteLink.h"
#include "net/ControlArq.h"
#include "net/KvpCrypto.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <filesystem>

using namespace kvp;
using namespace kvp::net;
using namespace kvp::util;

namespace {

template <size_t N>
std::array<uint8_t, N> hexToArray(const std::string& hex) {
    auto vec = fromHex(hex);
    REQUIRE(vec.has_value());
    REQUIRE(vec->size() == N);
    std::array<uint8_t, N> arr{};
    std::memcpy(arr.data(), vec->data(), N);
    return arr;
}

std::vector<uint8_t> hexToVec(const std::string& hex) {
    auto vec = fromHex(hex);
    REQUIRE(vec.has_value());
    return *vec;
}

} // namespace

TEST_CASE("Kestrel Voice Protocol (KVP) canonical test vectors (tests/vectors.json)", "[vectors][crypto]") {
    const auto root = kvp::test::JsonParser::parseFile(KVP_VECTORS_PATH);
    CHECK(root["protocol_name"].asString() == "Kestrel Voice Protocol");
    CHECK(root["protocol_semver"].asString() == kProtocolVersion);
    CHECK(root["client_version"].asString() == kClientVersion);
#ifdef KVP_PROTOCOL_VERSION
    CHECK(std::string(KVP_PROTOCOL_VERSION) == "1.1.0");
    CHECK(std::string(KVP_PROTOCOL_VERSION) == kProtocolVersion);
#endif
#ifdef KVP_CORE_VERSION
    CHECK(std::string(KVP_CORE_VERSION) == kCoreVersion);
#endif
    const auto& keys = root["keys"];
    const auto& kdf = root["kdf"];
    const auto& inv = root["invite_and_recovery"];

    const Key32 clientSeed = hexToArray<32>(keys["client_ed25519_seed_hex"].asString());
    const Key32 expectedClientPub = hexToArray<32>(keys["client_ed25519_pub_hex"].asString());
    const Key32 eClientPriv = hexToArray<32>(keys["client_ephemeral_x25519_priv_hex"].asString());
    const Key32 eClientPub = hexToArray<32>(keys["client_ephemeral_x25519_pub_hex"].asString());
    const Key32 serverStaticPub = hexToArray<32>(keys["server_static_x25519_pub_hex"].asString());
    const Key32 eServerPub = hexToArray<32>(keys["server_ephemeral_x25519_pub_hex"].asString());
    const Key32 roomKey1 = hexToArray<32>(keys["room_key_epoch1_hex"].asString());
    const Key32 roomKey2 = hexToArray<32>(keys["room_key_epoch2_hex"].asString());
    const Key32 expectedMaskKey = hexToArray<32>(keys["header_mask_key_hex"].asString());

    SECTION("Invite link kvp:// and Recovery Key") {
        auto parsed = core::parseInviteLinkUrl(inv["invite_url"].asString());
        REQUIRE(parsed.has_value());
        CHECK(parsed->host == inv["expected_host"].asString());
        CHECK(parsed->port == static_cast<uint16_t>(inv["expected_port"].asUInt64()));
        CHECK(parsed->serverPubKeyBase64Url == inv["expected_pk_base64url"].asString());
        CHECK(parsed->inviteCode == inv["expected_invite_code"].asString());

        auto pkDecoded = decodeBase64Url(parsed->serverPubKeyBase64Url);
        REQUIRE(pkDecoded.has_value());
        REQUIRE(pkDecoded->size() == 32);
        CHECK(std::equal(pkDecoded->begin(), pkDecoded->end(), serverStaticPub.begin()));

        core::IdentityManager idMgr;
        REQUIRE(idMgr.loadFromSeed(clientSeed, "AlphaWolf"));
        CHECK(idMgr.publicKey() == expectedClientPub);

        const std::string recKey = core::IdentityManager::encodeRecoveryKey(clientSeed);
        CHECK(recKey == inv["recovery_key"].asString());

        auto decodedSeed = core::IdentityManager::decodeRecoveryKey(recKey);
        REQUIRE(decodedSeed.has_value());
        CHECK(*decodedSeed == clientSeed);
    }

    SECTION("Header mask key and KDF") {
        const Key32 maskKey = computeHeaderMaskKey(serverStaticPub);
        CHECK(maskKey == expectedMaskKey);

        auto dhEs = computeX25519Shared(eClientPriv, serverStaticPub);
        REQUIRE(dhEs.has_value());
        CHECK(toHex(*dhEs) == kdf["dh_es_hex"].asString());

        const Key32 kInit = deriveKInit(*dhEs, eClientPub, serverStaticPub);
        CHECK(toHex(kInit) == kdf["k_init_hex"].asString());

        auto dhEe = computeX25519Shared(eClientPriv, eServerPub);
        REQUIRE(dhEe.has_value());
        CHECK(toHex(*dhEe) == kdf["dh_ee_hex"].asString());

        const uint32_t sessionId = static_cast<uint32_t>(kdf["session_id"].asUInt64());
        const SessionKeys skeys = deriveSessionKeys(*dhEe, *dhEs, eClientPub, eServerPub,
                                                    serverStaticPub, expectedClientPub, sessionId);
        CHECK(toHex(skeys.kC2s) == kdf["k_c2s_hex"].asString());
        CHECK(toHex(skeys.kS2c) == kdf["k_s2c_hex"].asString());
    }

    SECTION("ClientHello initial and with Cookie") {
        core::IdentityManager idMgr;
        REQUIRE(idMgr.loadFromSeed(clientSeed, "AlphaWolf"));
        auto dhEs = computeX25519Shared(eClientPriv, serverStaticPub);
        REQUIRE(dhEs.has_value());
        const Key32 kInit = deriveKInit(*dhEs, eClientPub, serverStaticPub);
        const Key32 maskKey = computeHeaderMaskKey(serverStaticPub);

        const auto& ch0 = root["client_hello_initial"];
        const auto clientNonce = hexToArray<16>(ch0["client_nonce_hex"].asString());
        const uint64_t tsMs = ch0["timestamp_ms"].asUInt64();

        auto transcript = buildAuthTranscript(
            serverStaticPub, eClientPub, tsMs, clientNonce,
            static_cast<AuthMode>(ch0["auth_mode"].asUInt64()),
            ch0["nickname"].asString(), ch0["auth_secret"].asString());
        CHECK(toHex(transcript) == ch0["auth_transcript_hex"].asString());

        auto sig = idMgr.signDetached(transcript);
        REQUIRE(sig.has_value());
        CHECK(toHex(*sig) == ch0["signature_hex"].asString());

        ClientHelloParams params;
        params.hasCookie = (ch0["flags"].asUInt64() & 1) != 0;
        params.eClientPub = eClientPub;
        params.eClientPriv = eClientPriv;
        params.serverStaticPub = serverStaticPub;
        params.cookie = hexToArray<32>(ch0["cookie_hex"].asString());
        params.clientSignPub = expectedClientPub;
        params.timestampMs = tsMs;
        params.clientNonce = clientNonce;
        params.authMode = static_cast<AuthMode>(ch0["auth_mode"].asUInt64());
        params.nickname = ch0["nickname"].asString();
        params.authSecret = ch0["auth_secret"].asString();
        params.signature = *sig;

        auto pkt0 = buildClientHello(params, kInit);
        REQUIRE(pkt0.has_value());
        CHECK(toHex(*pkt0) == ch0["packet_hex"].asString());

        REQUIRE(applyHeaderMask(*pkt0, maskKey));
        CHECK(toHex(*pkt0) == ch0["masked_packet_hex"].asString());

        // CookieChallenge
        const auto& cc = root["cookie_challenge"];
        auto ccBytes = hexToVec(cc["masked_packet_hex"].asString());
        REQUIRE(removeHeaderMask(ccBytes, maskKey));
        CHECK(toHex(ccBytes) == cc["packet_hex"].asString());

        auto parsedCc = parseCookieChallenge(ccBytes);
        REQUIRE(parsedCc.has_value());
        CHECK(parsedCc->echoEClientPub == eClientPub);
        CHECK(toHex(parsedCc->cookie) == cc["cookie_hex"].asString());

        // ClientHello with cookie
        const auto& ch1 = root["client_hello_with_cookie"];
        params.hasCookie = true;
        params.cookie = parsedCc->cookie;
        auto pkt1 = buildClientHello(params, kInit);
        REQUIRE(pkt1.has_value());
        CHECK(toHex(*pkt1) == ch1["packet_hex"].asString());

        REQUIRE(applyHeaderMask(*pkt1, maskKey));
        CHECK(toHex(*pkt1) == ch1["masked_packet_hex"].asString());
    }

    SECTION("ServerHello") {
        const Key32 maskKey = computeHeaderMaskKey(serverStaticPub);
        auto dhEs = computeX25519Shared(eClientPriv, serverStaticPub);
        REQUIRE(dhEs.has_value());

        const auto& shVec = root["server_hello"];
        auto shBytes = hexToVec(shVec["masked_packet_hex"].asString());
        REQUIRE(removeHeaderMask(shBytes, maskKey));
        CHECK(toHex(shBytes) == shVec["packet_hex"].asString());

        SessionKeys derived{};
        auto sh = parseServerHello(shBytes, eClientPriv, eClientPub, *dhEs,
                                   serverStaticPub, expectedClientPub, derived);
        REQUIRE(sh.has_value());
        CHECK(sh->accepted == true);
        CHECK(sh->sessionId == static_cast<uint32_t>(shVec["session_id"].asUInt64()));
        CHECK(sh->statusCode == static_cast<uint16_t>(shVec["status_code"].asUInt64()));
        CHECK(sh->selfUserId == static_cast<uint32_t>(shVec["self_user_id"].asUInt64()));
        CHECK(sh->selfPermissions == shVec["self_permissions"].asUInt64());
        CHECK(sh->assignedRoomId == static_cast<uint32_t>(shVec["assigned_room_id"].asUInt64()));
        CHECK(sh->keyEpoch == static_cast<uint32_t>(shVec["key_epoch"].asUInt64()));
        CHECK(toHex(sh->roomKey) == shVec["room_key_hex"].asString());
        CHECK(sh->serverTimeMs == shVec["server_time_ms"].asUInt64());
        CHECK(toHex(derived.kC2s) == kdf["k_c2s_hex"].asString());
        CHECK(toHex(derived.kS2c) == kdf["k_s2c_hex"].asString());
    }

    SECTION("Control C2S and S2C") {
        const Key32 maskKey = computeHeaderMaskKey(serverStaticPub);
        const Key32 kC2s = hexToArray<32>(kdf["k_c2s_hex"].asString());
        const Key32 kS2c = hexToArray<32>(kdf["k_s2c_hex"].asString());

        const auto& c2s = root["control_c2s"];
        ControlPacketData tx;
        tx.flags = static_cast<uint8_t>(c2s["flags"].asUInt64());
        tx.sessionId = static_cast<uint32_t>(c2s["session_id"].asUInt64());
        tx.wireSeq = c2s["wire_seq"].asUInt64();
        tx.ackReliableSeq = static_cast<uint32_t>(c2s["ack_reliable_seq"].asUInt64());
        tx.ackBitmap = static_cast<uint32_t>(c2s["ack_bitmap"].asUInt64());
        tx.reliableSeq = static_cast<uint32_t>(c2s["reliable_seq"].asUInt64());
        tx.cmdType = static_cast<CmdType>(c2s["cmd_type"].asUInt64());
        tx.cmdPayload = hexToVec(c2s["cmd_payload_hex"].asString());

        auto pkt = buildControlPacket(tx, Direction::ClientToServer, kC2s);
        CHECK(toHex(pkt) == c2s["packet_hex"].asString());
        REQUIRE(applyHeaderMask(pkt, maskKey));
        CHECK(toHex(pkt) == c2s["masked_packet_hex"].asString());

        const auto& s2c = root["control_s2c"];
        auto rxBytes = hexToVec(s2c["masked_packet_hex"].asString());
        REQUIRE(removeHeaderMask(rxBytes, maskKey));
        CHECK(toHex(rxBytes) == s2c["packet_hex"].asString());

        auto parsed = parseControlPacket(rxBytes, Direction::ServerToClient, kS2c);
        REQUIRE(parsed.has_value());
        CHECK(parsed->flags == static_cast<uint8_t>(s2c["flags"].asUInt64()));
        CHECK(parsed->sessionId == static_cast<uint32_t>(s2c["session_id"].asUInt64()));
        CHECK(parsed->wireSeq == s2c["wire_seq"].asUInt64());
        CHECK(parsed->ackReliableSeq == static_cast<uint32_t>(s2c["ack_reliable_seq"].asUInt64()));
        CHECK(parsed->ackBitmap == static_cast<uint32_t>(s2c["ack_bitmap"].asUInt64()));
        CHECK(parsed->reliableSeq == static_cast<uint32_t>(s2c["reliable_seq"].asUInt64()));
        CHECK(parsed->cmdType == static_cast<CmdType>(s2c["cmd_type"].asUInt64()));
        CHECK(toHex(parsed->cmdPayload) == s2c["cmd_payload_hex"].asString());
    }

    SECTION("CR-002 RoomCreate (IsPermanent) and RoomDelete C2S/S2C") {
        const Key32 maskKey = computeHeaderMaskKey(serverStaticPub);
        const Key32 kC2s = hexToArray<32>(kdf["k_c2s_hex"].asString());
        const Key32 kS2c = hexToArray<32>(kdf["k_s2c_hex"].asString());

        // control_room_create_c2s: parentId=1, maxUsers=10, isPermanent=true, name="Command"
        const auto& rc = root["control_room_create_c2s"];
        const auto rcPayload = encodeCmdRoomCreate(1, 10, true, "Command");
        CHECK(toHex(rcPayload) == rc["cmd_payload_hex"].asString());

        ControlPacketData txCreate;
        txCreate.flags = static_cast<uint8_t>(rc["flags"].asUInt64());
        txCreate.sessionId = static_cast<uint32_t>(rc["session_id"].asUInt64());
        txCreate.wireSeq = rc["wire_seq"].asUInt64();
        txCreate.ackReliableSeq = static_cast<uint32_t>(rc["ack_reliable_seq"].asUInt64());
        txCreate.ackBitmap = static_cast<uint32_t>(rc["ack_bitmap"].asUInt64());
        txCreate.reliableSeq = static_cast<uint32_t>(rc["reliable_seq"].asUInt64());
        txCreate.cmdType = static_cast<CmdType>(rc["cmd_type"].asUInt64());
        txCreate.cmdPayload = rcPayload;
        CHECK(txCreate.cmdType == CmdType::RoomCreate);

        auto pktCreate = buildControlPacket(txCreate, Direction::ClientToServer, kC2s);
        CHECK(toHex(pktCreate) == rc["packet_hex"].asString());
        REQUIRE(applyHeaderMask(pktCreate, maskKey));
        CHECK(toHex(pktCreate) == rc["masked_packet_hex"].asString());

        // control_room_delete_c2s: roomId=2
        const auto& rdc = root["control_room_delete_c2s"];
        const auto rdPayload = encodeCmdRoomDelete(2);
        CHECK(toHex(rdPayload) == rdc["cmd_payload_hex"].asString());
        CHECK(decodeCmdRoomDelete(rdPayload) == std::optional<uint32_t>(2u));

        ControlPacketData txDel;
        txDel.flags = static_cast<uint8_t>(rdc["flags"].asUInt64());
        txDel.sessionId = static_cast<uint32_t>(rdc["session_id"].asUInt64());
        txDel.wireSeq = rdc["wire_seq"].asUInt64();
        txDel.ackReliableSeq = static_cast<uint32_t>(rdc["ack_reliable_seq"].asUInt64());
        txDel.ackBitmap = static_cast<uint32_t>(rdc["ack_bitmap"].asUInt64());
        txDel.reliableSeq = static_cast<uint32_t>(rdc["reliable_seq"].asUInt64());
        txDel.cmdType = static_cast<CmdType>(rdc["cmd_type"].asUInt64());
        txDel.cmdPayload = rdPayload;
        CHECK(txDel.cmdType == CmdType::RoomDelete);

        auto pktDel = buildControlPacket(txDel, Direction::ClientToServer, kC2s);
        CHECK(toHex(pktDel) == rdc["packet_hex"].asString());
        REQUIRE(applyHeaderMask(pktDel, maskKey));
        CHECK(toHex(pktDel) == rdc["masked_packet_hex"].asString());

        // control_room_delete_s2c
        const auto& rds = root["control_room_delete_s2c"];
        auto rxBytes = hexToVec(rds["masked_packet_hex"].asString());
        REQUIRE(removeHeaderMask(rxBytes, maskKey));
        CHECK(toHex(rxBytes) == rds["packet_hex"].asString());

        auto parsedDel = parseControlPacket(rxBytes, Direction::ServerToClient, kS2c);
        REQUIRE(parsedDel.has_value());
        CHECK(parsedDel->cmdType == CmdType::RoomDelete);
        CHECK(toHex(parsedDel->cmdPayload) == rds["cmd_payload_hex"].asString());
        CHECK(decodeCmdRoomDelete(parsedDel->cmdPayload) == std::optional<uint32_t>(2u));
        CHECK_FALSE(decodeCmdRoomDelete(std::vector<uint8_t>{0x01, 0x02}).has_value());
    }

    SECTION("CR-003 PrioritySpeaker, Nickname change, and NicknameTaken/LimitReached") {
        const Key32 maskKey = computeHeaderMaskKey(serverStaticPub);
        const Key32 kC2s = hexToArray<32>(kdf["k_c2s_hex"].asString());
        const Key32 kS2c = hexToArray<32>(kdf["k_s2c_hex"].asString());

        // 1. control_mod_priority_speaker_c2s
        const auto& modVec = root["control_mod_priority_speaker_c2s"];
        const auto modPayload = encodeCmdModAction(ModAction::PrioritySpeakerOn, 1002, 0, "");
        CHECK(toHex(modPayload) == modVec["cmd_payload_hex"].asString());

        ControlPacketData txMod;
        txMod.flags = static_cast<uint8_t>(modVec["flags"].asUInt64());
        txMod.sessionId = static_cast<uint32_t>(modVec["session_id"].asUInt64());
        txMod.wireSeq = modVec["wire_seq"].asUInt64();
        txMod.ackReliableSeq = static_cast<uint32_t>(modVec["ack_reliable_seq"].asUInt64());
        txMod.ackBitmap = static_cast<uint32_t>(modVec["ack_bitmap"].asUInt64());
        txMod.reliableSeq = static_cast<uint32_t>(modVec["reliable_seq"].asUInt64());
        txMod.cmdType = static_cast<CmdType>(modVec["cmd_type"].asUInt64());
        txMod.cmdPayload = modPayload;
        CHECK(txMod.cmdType == CmdType::ModAction);

        auto pktMod = buildControlPacket(txMod, Direction::ClientToServer, kC2s);
        CHECK(toHex(pktMod) == modVec["packet_hex"].asString());
        REQUIRE(applyHeaderMask(pktMod, maskKey));
        CHECK(toHex(pktMod) == modVec["masked_packet_hex"].asString());

        // 2. control_user_state_priority_s2c
        const auto& uspVec = root["control_user_state_priority_s2c"];
        auto uspBytes = hexToVec(uspVec["masked_packet_hex"].asString());
        REQUIRE(removeHeaderMask(uspBytes, maskKey));
        CHECK(toHex(uspBytes) == uspVec["packet_hex"].asString());

        auto parsedUsp = parseControlPacket(uspBytes, Direction::ServerToClient, kS2c);
        REQUIRE(parsedUsp.has_value());
        CHECK(parsedUsp->cmdType == CmdType::UserState);
        CHECK(toHex(parsedUsp->cmdPayload) == uspVec["cmd_payload_hex"].asString());

        auto ev = decodeCmdUserStateEvent(parsedUsp->cmdPayload);
        REQUIRE(ev.has_value());
        CHECK(ev->eventKind == 2);
        CHECK(ev->user.id == 1002u);
        CHECK(ev->user.roomId == 1u);
        CHECK(ev->user.rolePriority == 10);
        CHECK(ev->user.permissions == (Permission::Speak | Permission::CreateTempRoom));
        CHECK(ev->user.isPrioritySpeaker == true);
        CHECK(ev->user.isServerMuted == false);
        CHECK(ev->user.isSelfMuted == false);
        CHECK(ev->user.isDeafened == false);
        CHECK(ev->user.nickname == "AlphaWolf");
        CHECK(ev->user.roleName == "Member");

        // 3. control_user_nickname_c2s
        const auto& nickVec = root["control_user_nickname_c2s"];
        const auto nickPayload = encodeCmdUserStateUpdate(UserUpdateMask::Nickname, 0, "BravoFox");
        CHECK(toHex(nickPayload) == nickVec["cmd_payload_hex"].asString());

        ControlPacketData txNick;
        txNick.flags = static_cast<uint8_t>(nickVec["flags"].asUInt64());
        txNick.sessionId = static_cast<uint32_t>(nickVec["session_id"].asUInt64());
        txNick.wireSeq = nickVec["wire_seq"].asUInt64();
        txNick.ackReliableSeq = static_cast<uint32_t>(nickVec["ack_reliable_seq"].asUInt64());
        txNick.ackBitmap = static_cast<uint32_t>(nickVec["ack_bitmap"].asUInt64());
        txNick.reliableSeq = static_cast<uint32_t>(nickVec["reliable_seq"].asUInt64());
        txNick.cmdType = static_cast<CmdType>(nickVec["cmd_type"].asUInt64());
        txNick.cmdPayload = nickPayload;
        CHECK(txNick.cmdType == CmdType::UserState);

        auto pktNick = buildControlPacket(txNick, Direction::ClientToServer, kC2s);
        CHECK(toHex(pktNick) == nickVec["packet_hex"].asString());
        REQUIRE(applyHeaderMask(pktNick, maskKey));
        CHECK(toHex(pktNick) == nickVec["masked_packet_hex"].asString());

        // 4. control_error_nickname_taken_s2c
        const auto& errVec = root["control_error_nickname_taken_s2c"];
        auto errBytes = hexToVec(errVec["masked_packet_hex"].asString());
        REQUIRE(removeHeaderMask(errBytes, maskKey));
        CHECK(toHex(errBytes) == errVec["packet_hex"].asString());

        auto parsedErr = parseControlPacket(errBytes, Direction::ServerToClient, kS2c);
        REQUIRE(parsedErr.has_value());
        CHECK(parsedErr->cmdType == CmdType::Error);
        CHECK(toHex(parsedErr->cmdPayload) == errVec["cmd_payload_hex"].asString());

        auto cmdErr = decodeCmdError(parsedErr->cmdPayload);
        REQUIRE(cmdErr.has_value());
        CHECK(cmdErr->code == ErrorCode::NicknameTaken);
        CHECK(cmdErr->details == "nickname already claimed");
        CHECK(formatProtocolErrorDetails(cmdErr->code, cmdErr->details).find("nickname already claimed") != std::string::npos);

        // 5. NicknameLimitReached (14) & UserList isPrioritySpeaker serialization/deserialization
        std::vector<uint8_t> limitErrPayload;
        writeU16BE(limitErrPayload, static_cast<uint16_t>(ErrorCode::NicknameLimitReached));
        const std::string limitMsg = "max 5 nicknames per key";
        writeU16BE(limitErrPayload, static_cast<uint16_t>(limitMsg.size()));
        limitErrPayload.insert(limitErrPayload.end(), limitMsg.begin(), limitMsg.end());

        auto decodedLimit = decodeCmdError(limitErrPayload);
        REQUIRE(decodedLimit.has_value());
        CHECK(decodedLimit->code == ErrorCode::NicknameLimitReached);
        CHECK(decodedLimit->details == limitMsg);
        CHECK(formatProtocolErrorDetails(decodedLimit->code, decodedLimit->details).find("5") != std::string::npos);
        CHECK(mapProtocolErrorCode(13) == ErrorCode::NicknameTaken);
        CHECK(mapProtocolErrorCode(14) == ErrorCode::NicknameLimitReached);
        CHECK(mapProtocolErrorCode(9999) == ErrorCode::InternalError);

        // UserList chunk with mixed isPrioritySpeaker flags (bit 5 = 0x20)
        std::vector<uint8_t> userListPayload;
        userListPayload.push_back(0); // chunkIndex
        userListPayload.push_back(1); // totalChunks
        writeU16BE(userListPayload, 2); // count
        // User 1: priority speaker = true (0x20)
        writeU32BE(userListPayload, 101);
        writeU32BE(userListPayload, 1);
        writeI32BE(userListPayload, 50);
        writeU64BE(userListPayload, 0x3F);
        userListPayload.push_back(StateFlags::IsPrioritySpeaker | StateFlags::IsSelfMuted);
        userListPayload.push_back(4);
        userListPayload.insert(userListPayload.end(), {'C', 'm', 'd', 'r'});
        userListPayload.push_back(3);
        userListPayload.insert(userListPayload.end(), {'M', 'o', 'd'});
        // User 2: priority speaker = false (0x00)
        writeU32BE(userListPayload, 102);
        writeU32BE(userListPayload, 1);
        writeI32BE(userListPayload, 10);
        writeU64BE(userListPayload, 0x03);
        userListPayload.push_back(0x00);
        userListPayload.push_back(4);
        userListPayload.insert(userListPayload.end(), {'G', 'r', 'n', 't'});
        userListPayload.push_back(6);
        userListPayload.insert(userListPayload.end(), {'M', 'e', 'm', 'b', 'e', 'r'});

        auto ul = decodeCmdUserList(userListPayload);
        REQUIRE(ul.has_value());
        REQUIRE(ul->users.size() == 2);
        CHECK(ul->users[0].id == 101u);
        CHECK(ul->users[0].isPrioritySpeaker == true);
        CHECK(ul->users[0].isSelfMuted == true);
        CHECK(ul->users[1].id == 102u);
        CHECK(ul->users[1].isPrioritySpeaker == false);
    }

    SECTION("CR-005 / CR-006 CMD_CHAT_MESSAGE C2S, S2C, and structured system events") {
        const Key32 maskKey = computeHeaderMaskKey(serverStaticPub);
        const Key32 kC2s = hexToArray<32>(kdf["k_c2s_hex"].asString());
        const Key32 kS2c = hexToArray<32>(kdf["k_s2c_hex"].asString());

        // 1. control_chat_message_c2s
        const auto& c2sVec = root["control_chat_message_c2s"];
        const std::string c2sText = "Привет, Alpha squad!";
        REQUIRE(validateChatMessageText(c2sText) == ChatValidationResult::Valid);
        auto c2sPayload = encodeCmdChatMessage(c2sText);
        REQUIRE(c2sPayload.has_value());
        CHECK(toHex(*c2sPayload) == c2sVec["cmd_payload_hex"].asString());

        ControlPacketData txChat;
        txChat.flags = static_cast<uint8_t>(c2sVec["flags"].asUInt64());
        txChat.sessionId = static_cast<uint32_t>(c2sVec["session_id"].asUInt64());
        txChat.wireSeq = c2sVec["wire_seq"].asUInt64();
        txChat.ackReliableSeq = static_cast<uint32_t>(c2sVec["ack_reliable_seq"].asUInt64());
        txChat.ackBitmap = static_cast<uint32_t>(c2sVec["ack_bitmap"].asUInt64());
        txChat.reliableSeq = static_cast<uint32_t>(c2sVec["reliable_seq"].asUInt64());
        txChat.cmdType = static_cast<CmdType>(c2sVec["cmd_type"].asUInt64());
        txChat.cmdPayload = *c2sPayload;
        CHECK(txChat.cmdType == CmdType::ChatMessage);

        auto pktC2s = buildControlPacket(txChat, Direction::ClientToServer, kC2s);
        CHECK(toHex(pktC2s) == c2sVec["packet_hex"].asString());
        REQUIRE(applyHeaderMask(pktC2s, maskKey));
        CHECK(toHex(pktC2s) == c2sVec["masked_packet_hex"].asString());

        // 2. control_chat_message_s2c
        const auto& s2cVec = root["control_chat_message_s2c"];
        auto s2cBytes = hexToVec(s2cVec["masked_packet_hex"].asString());
        REQUIRE(removeHeaderMask(s2cBytes, maskKey));
        CHECK(toHex(s2cBytes) == s2cVec["packet_hex"].asString());

        auto parsedS2c = parseControlPacket(s2cBytes, Direction::ServerToClient, kS2c);
        REQUIRE(parsedS2c.has_value());
        CHECK(parsedS2c->cmdType == CmdType::ChatMessage);
        CHECK(toHex(parsedS2c->cmdPayload) == s2cVec["cmd_payload_hex"].asString());

        auto userNotice = decodeCmdChatMessage(parsedS2c->cmdPayload);
        REQUIRE(userNotice.has_value());
        CHECK(userNotice->flags == 0x00);
        CHECK(userNotice->roomId == 1u);
        CHECK(userNotice->message.senderId == 1001u);
        CHECK(userNotice->message.senderNick == "AlphaWolf");
        CHECK(userNotice->message.text == c2sText);
        CHECK(userNotice->message.timestampMs == 1795866515500ULL);
        CHECK_FALSE(userNotice->message.isSystem);

        auto reencodedUser = encodeCmdChatMessageS2C(userNotice->flags, userNotice->roomId, userNotice->message);
        REQUIRE(reencodedUser.has_value());
        CHECK(toHex(*reencodedUser) == s2cVec["cmd_payload_hex"].asString());

        // 3. control_chat_system_event_s2c
        const auto& sysVec = root["control_chat_system_event_s2c"];
        auto sysBytes = hexToVec(sysVec["masked_packet_hex"].asString());
        REQUIRE(removeHeaderMask(sysBytes, maskKey));
        CHECK(toHex(sysBytes) == sysVec["packet_hex"].asString());

        auto parsedSys = parseControlPacket(sysBytes, Direction::ServerToClient, kS2c);
        REQUIRE(parsedSys.has_value());
        CHECK(parsedSys->cmdType == CmdType::ChatMessage);
        CHECK(toHex(parsedSys->cmdPayload) == sysVec["cmd_payload_hex"].asString());

        auto sysNotice = decodeCmdChatMessage(parsedSys->cmdPayload);
        REQUIRE(sysNotice.has_value());
        CHECK(sysNotice->flags == ChatFlags::IsSystem);
        CHECK(sysNotice->roomId == 1u);
        CHECK(sysNotice->message.senderId == 0u);
        CHECK(sysNotice->message.senderNick.empty());
        CHECK(sysNotice->message.text == "AlphaWolf joined Lobby");
        CHECK(sysNotice->message.timestampMs == 1795866515600ULL);
        CHECK(sysNotice->message.isSystem == true);
        CHECK(sysNotice->message.systemEvent.eventType == SystemEventType::None);

        auto reencodedSys = encodeCmdChatMessageS2C(sysNotice->flags, sysNotice->roomId, sysNotice->message);
        REQUIRE(reencodedSys.has_value());
        CHECK(toHex(*reencodedSys) == sysVec["cmd_payload_hex"].asString());

        // 4. control_chat_system_structured_s2c (CR-006)
        const auto& structVec = root["control_chat_system_structured_s2c"];
        auto structBytes = hexToVec(structVec["masked_packet_hex"].asString());
        REQUIRE(removeHeaderMask(structBytes, maskKey));
        CHECK(toHex(structBytes) == structVec["packet_hex"].asString());

        auto parsedStruct = parseControlPacket(structBytes, Direction::ServerToClient, kS2c);
        REQUIRE(parsedStruct.has_value());
        CHECK(parsedStruct->cmdType == CmdType::ChatMessage);
        CHECK(toHex(parsedStruct->cmdPayload) == structVec["cmd_payload_hex"].asString());

        auto structNotice = decodeCmdChatMessage(parsedStruct->cmdPayload);
        REQUIRE(structNotice.has_value());
        CHECK(structNotice->flags == (ChatFlags::IsSystem | ChatFlags::HasSystemData));
        CHECK(structNotice->roomId == 2u);
        CHECK(structNotice->message.senderId == 0u);
        CHECK(structNotice->message.senderNick.empty());
        CHECK(structNotice->message.text == "AlphaWolf joined Command from Lobby");
        CHECK(structNotice->message.timestampMs == 1795866515700ULL);
        CHECK(structNotice->message.isSystem == true);
        CHECK(structNotice->message.systemEvent.eventType == SystemEventType::UserMovedRoom);
        CHECK(structNotice->message.systemEvent.flag == true);
        CHECK(structNotice->message.systemEvent.actorNick == "Commander");
        CHECK(structNotice->message.systemEvent.targetNick == "AlphaWolf");
        CHECK(structNotice->message.systemEvent.roomName.empty());
        CHECK(structNotice->message.systemEvent.fromRoomName == "Lobby");
        CHECK(structNotice->message.systemEvent.toRoomName == "Command");

        auto reencodedStruct = encodeCmdChatMessageS2C(structNotice->flags, structNotice->roomId, structNotice->message);
        REQUIRE(reencodedStruct.has_value());
        CHECK(toHex(*reencodedStruct) == structVec["cmd_payload_hex"].asString());
    }

    SECTION("RoamPing and RoamPong") {
        const Key32 maskKey = computeHeaderMaskKey(serverStaticPub);
        const Key32 kC2s = hexToArray<32>(kdf["k_c2s_hex"].asString());
        const Key32 kS2c = hexToArray<32>(kdf["k_s2c_hex"].asString());

        const auto& rp = root["roam_ping"];
        RoamPacketData ping;
        ping.type = PacketType::RoamPing;
        ping.sessionId = static_cast<uint32_t>(rp["session_id"].asUInt64());
        ping.wireSeq = rp["wire_seq"].asUInt64();
        ping.clientSendTimeUs = rp["client_send_time_us"].asUInt64();
        ping.challengeToken = rp["challenge_token"].asUInt64();

        auto pingPkt = buildRoamPacket(ping, Direction::ClientToServer, kC2s);
        CHECK(toHex(pingPkt) == rp["packet_hex"].asString());
        REQUIRE(applyHeaderMask(pingPkt, maskKey));
        CHECK(toHex(pingPkt) == rp["masked_packet_hex"].asString());

        const auto& rpo = root["roam_pong"];
        auto pongBytes = hexToVec(rpo["masked_packet_hex"].asString());
        REQUIRE(removeHeaderMask(pongBytes, maskKey));
        CHECK(toHex(pongBytes) == rpo["packet_hex"].asString());

        auto parsedPong = parseRoamPacket(pongBytes, Direction::ServerToClient, kS2c);
        REQUIRE(parsedPong.has_value());
        CHECK(parsedPong->type == PacketType::RoamPong);
        CHECK(parsedPong->sessionId == static_cast<uint32_t>(rpo["session_id"].asUInt64()));
        CHECK(parsedPong->wireSeq == rpo["wire_seq"].asUInt64());
        CHECK(parsedPong->clientSendTimeUs == rpo["client_send_time_us"].asUInt64());
        CHECK(parsedPong->challengeToken == rpo["challenge_token"].asUInt64());
    }

    SECTION("Voice single and Piggyback+DTX") {
        const Key32 maskKey = computeHeaderMaskKey(serverStaticPub);

        const auto& vs = root["voice_single"];
        VoicePacketData v1;
        v1.radioPreset = static_cast<RadioPreset>(vs["radio_preset"].asUInt64());
        v1.dtx = vs["dtx"].asBool();
        v1.piggyback = vs["piggyback"].asBool();
        v1.whisper = vs["whisper"].asBool();
        v1.sessionId = static_cast<uint32_t>(vs["session_id"].asUInt64());
        v1.senderUserId = static_cast<uint32_t>(vs["sender_user_id"].asUInt64());
        v1.roomId = static_cast<uint32_t>(vs["room_id"].asUInt64());
        v1.keyEpoch = static_cast<uint32_t>(vs["key_epoch"].asUInt64());
        v1.voiceSeq = static_cast<uint32_t>(vs["voice_seq"].asUInt64());
        v1.currentOpusFrame = hexToVec(vs["current_opus_frame_hex"].asString());

        auto p1 = buildVoicePacket(v1, roomKey1);
        REQUIRE(p1.has_value());
        CHECK(toHex(*p1) == vs["packet_hex"].asString());
        REQUIRE(applyHeaderMask(*p1, maskKey));
        CHECK(toHex(*p1) == vs["masked_packet_hex"].asString());
        REQUIRE(removeHeaderMask(*p1, maskKey));
        auto dec1 = parseVoicePacket(*p1, roomKey1);
        REQUIRE(dec1.has_value());
        CHECK(dec1->radioPreset == v1.radioPreset);
        CHECK(dec1->currentOpusFrame == v1.currentOpusFrame);

        const auto& vp = root["voice_piggyback_dtx"];
        VoicePacketData v2;
        v2.radioPreset = static_cast<RadioPreset>(vp["radio_preset"].asUInt64());
        v2.dtx = vp["dtx"].asBool();
        v2.piggyback = vp["piggyback"].asBool();
        v2.whisper = vp["whisper"].asBool();
        v2.sessionId = static_cast<uint32_t>(vp["session_id"].asUInt64());
        v2.senderUserId = static_cast<uint32_t>(vp["sender_user_id"].asUInt64());
        v2.roomId = static_cast<uint32_t>(vp["room_id"].asUInt64());
        v2.keyEpoch = static_cast<uint32_t>(vp["key_epoch"].asUInt64());
        v2.voiceSeq = static_cast<uint32_t>(vp["voice_seq"].asUInt64());
        v2.currentOpusFrame = hexToVec(vp["current_opus_frame_hex"].asString());
        v2.prevOpusFrame = hexToVec(vp["prev_opus_frame_hex"].asString());

        auto p2 = buildVoicePacket(v2, roomKey2);
        REQUIRE(p2.has_value());
        CHECK(toHex(*p2) == vp["packet_hex"].asString());
        REQUIRE(applyHeaderMask(*p2, maskKey));
        CHECK(toHex(*p2) == vp["masked_packet_hex"].asString());
        REQUIRE(removeHeaderMask(*p2, maskKey));
        auto dec2 = parseVoicePacket(*p2, roomKey2);
        REQUIRE(dec2.has_value());
        CHECK(dec2->radioPreset == RadioPreset::Intercom);
        CHECK(dec2->dtx == true);
        CHECK(dec2->piggyback == true);
        CHECK(dec2->currentOpusFrame == v2.currentOpusFrame);
        CHECK(dec2->prevOpusFrame == v2.prevOpusFrame);
    }
}

TEST_CASE("InviteLink edge cases and RecoveryKey validation", "[identity][invite]") {
    auto ipv6 = core::parseInviteLinkUrl("KVP://[::1]:42069?pk=eaYx7t4b-cmPEgMs3q3Q56B5OY_HhriMyEbsia-FpRo");
    REQUIRE(ipv6.has_value());
    CHECK(ipv6->host == "::1");
    CHECK(ipv6->port == 42069);
    CHECK(ipv6->inviteCode.empty());

    auto defaultPort = core::parseInviteLinkUrl("kvp://example.org?pk=eaYx7t4b-cmPEgMs3q3Q56B5OY_HhriMyEbsia-FpRo");
    REQUIRE(defaultPort.has_value());
    CHECK(defaultPort->port == 42069);

    CHECK_FALSE(core::parseInviteLinkUrl("http://example.org?pk=eaYx7t4b-cmPEgMs3q3Q56B5OY_HhriMyEbsia-FpRo").has_value());
    CHECK_FALSE(core::parseInviteLinkUrl("vc://example.org?pk=eaYx7t4b-cmPEgMs3q3Q56B5OY_HhriMyEbsia-FpRo").has_value());
    CHECK_FALSE(core::parseInviteLinkUrl("kvp://example.org?inv=ABC").has_value());
    CHECK_FALSE(core::parseInviteLinkUrl("kvp://example.org:99999?pk=eaYx7t4b-cmPEgMs3q3Q56B5OY_HhriMyEbsia-FpRo").has_value());

    const auto tempDir = std::filesystem::temp_directory_path() / "kvp_core_test_id";
    std::filesystem::remove_all(tempDir);

    std::string recovery;
    std::string fp;
    {
        core::IdentityManager id1;
        REQUIRE(id1.initialize(tempDir.string()));
        CHECK_FALSE(id1.getIdentityInfo().isInitialized);
        auto rec = id1.createNewIdentity("BravoTwo");
        REQUIRE(rec.has_value());
        recovery = *rec;
        fp = id1.getIdentityInfo().pubKeyFingerprintHex;
        CHECK(id1.getIdentityInfo().isInitialized);
        CHECK(id1.getIdentityInfo().nickname == "BravoTwo");
    }

    // Reload persisted identity from DPAPI / encrypted local storage
    {
        core::IdentityManager id2;
        REQUIRE(id2.initialize(tempDir.string()));
        CHECK(id2.getIdentityInfo().isInitialized);
        CHECK(id2.getIdentityInfo().nickname == "BravoTwo");
        CHECK(id2.getIdentityInfo().pubKeyFingerprintHex == fp);
    }

    // Corrupted recovery key must fail
    {
        std::string bad = recovery;
        bad[0] = (bad[0] == 'A') ? 'B' : 'A';
        CHECK_FALSE(core::IdentityManager::decodeRecoveryKey(bad).has_value());
    }

    std::filesystem::remove_all(tempDir);
}

TEST_CASE("ControlArq window 32, SACK reordering, RTO retransmit and 15s timeout", "[net][arq]") {
    ControlArq sender;
    ControlArq receiver;
    uint64_t wireSeqTx = 1;
    uint64_t wireSeqRx = 1;
    bool timedOut = false;

    // Enqueue 35 messages -> only 32 enter inflight window
    for (uint32_t i = 1; i <= 35; ++i) {
        sender.enqueue(CmdType::RoomJoin, encodeCmdRoomJoin(i));
    }
    auto tx1 = sender.pollTransmit(1000, 30, 42, wireSeqTx, timedOut);
    CHECK_FALSE(timedOut);
    REQUIRE(tx1.size() == 32);
    CHECK(sender.inflightCount() == 32);
    CHECK(sender.pendingCount() == 3);

    // Deliver packet #2 and #3 out of order first (drop #1)
    CHECK(receiver.onReceive(tx1[1], 1010).empty());
    CHECK(receiver.onReceive(tx1[2], 1010).empty());
    CHECK(receiver.ackReliableSeq() == 0);
    CHECK(receiver.ackBitmap() == 0b110u); // bits 1 and 2 set (seq 2 and 3)

    // Receiver sends SACK back to sender
    auto ackOnly = receiver.pollTransmit(1015, 30, 42, wireSeqRx, timedOut);
    REQUIRE(ackOnly.size() == 1);
    sender.onReceive(ackOnly[0], 1020);
    CHECK(sender.inflightCount() == 30); // seq 2 and 3 retired via SACK!

    // Now deliver packet #1 -> should deliver 1, 2, 3 in order!
    auto delivered = receiver.onReceive(tx1[0], 1025);
    REQUIRE(delivered.size() == 3);
    REQUIRE(delivered[0].payload.size() == 4);
    CHECK(readU32BE(delivered[0].payload.data()) == 1);
    CHECK(readU32BE(delivered[1].payload.data()) == 2);
    CHECK(readU32BE(delivered[2].payload.data()) == 3);
    CHECK(receiver.ackReliableSeq() == 3);
    CHECK(receiver.ackBitmap() == 0);

    // Deliver the rest up to 32 -> clears window and promotes 33..35
    for (size_t i = 3; i < 32; ++i) {
        auto d = receiver.onReceive(tx1[i], 1030);
        REQUIRE(d.size() == 1);
    }
    auto ackAll = receiver.pollTransmit(1035, 30, 42, wireSeqRx, timedOut);
    REQUIRE(ackAll.size() == 1);
    sender.onReceive(ackAll[0], 1040);
    CHECK(sender.inflightCount() == 0);

    auto tx2 = sender.pollTransmit(1045, 30, 42, wireSeqTx, timedOut);
    REQUIRE(tx2.size() == 3);
    CHECK(tx2[0].reliableSeq == 33);

    // Verify retransmission uses new WireSeq and times out at 15000 ms
    const uint64_t origWire = tx2[0].wireSeq;
    auto retx = sender.pollTransmit(1300, 30, 42, wireSeqTx, timedOut);
    CHECK_FALSE(timedOut);
    REQUIRE(retx.size() == 3);
    CHECK(retx[0].reliableSeq == 33);
    CHECK(retx[0].wireSeq > origWire);

    (void)sender.pollTransmit(17000, 30, 42, wireSeqTx, timedOut);
    CHECK(timedOut);
}
