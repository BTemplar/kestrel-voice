package proto

import (
	"encoding/binary"
	"errors"
	"strings"
	"unicode/utf8"
)

var ErrInvalidChatMessage = errors.New("kvp: invalid or oversized chat message")

// SystemEventData represents structured parameters for a server system chat event ([CR-006]).
type SystemEventData struct {
	EventType    byte
	Flag         bool
	ActorNick    string
	TargetNick   string
	RoomName     string
	FromRoomName string
	ToRoomName   string
}

// ChatMessage represents a decoded S->C CMD_CHAT_MESSAGE (0x0D) payload.
type ChatMessage struct {
	Flags        byte
	RoomID       uint32
	SenderUserID uint32
	TimestampMs  uint64
	Nickname     string
	Text         string
	SystemEvent  SystemEventData
}

func (m ChatMessage) IsSystem() bool {
	return m.Flags&ChatFlagSystem != 0
}

func (m ChatMessage) HasSystemData() bool {
	return m.Flags&ChatFlagHasSystemData != 0
}

// ValidateChatMessageText enforces KVP [CR-005] UTF-8, control-character, non-empty, and length rules.
func ValidateChatMessageText(text string) error {
	if len(text) < MinChatMessageBytes || len(text) > MaxChatMessageBytes {
		return ErrInvalidChatMessage
	}
	if !utf8.ValidString(text) {
		return ErrInvalidChatMessage
	}
	for _, r := range text {
		if r < 0x20 && r != '\n' && r != '\t' {
			return ErrInvalidChatMessage
		}
	}
	if strings.TrimSpace(text) == "" {
		return ErrInvalidChatMessage
	}
	return nil
}

// EncodeChatMessageC2S encodes C->S CMD_CHAT_MESSAGE (0x0D): TextLen(u16 BE) | TextUTF8.
func EncodeChatMessageC2S(text string) ([]byte, error) {
	if len(text) < MinChatMessageBytes || len(text) > MaxChatMessageBytes {
		return nil, ErrInvalidChatMessage
	}
	b := make([]byte, 2+len(text))
	binary.BigEndian.PutUint16(b[0:2], uint16(len(text)))
	copy(b[2:], text)
	return b, nil
}

// DecodeChatMessageC2S decodes C->S CMD_CHAT_MESSAGE (0x0D) framing and enforces length bounds.
func DecodeChatMessageC2S(payload []byte) (string, error) {
	if len(payload) < 2+MinChatMessageBytes {
		return "", ErrMalformedInner
	}
	textLen := int(binary.BigEndian.Uint16(payload[0:2]))
	if textLen < MinChatMessageBytes || textLen > MaxChatMessageBytes || 2+textLen != len(payload) {
		return "", ErrMalformedInner
	}
	return string(payload[2 : 2+textLen]), nil
}

func appendLen8Str(dst []byte, s string) []byte {
	dst = append(dst, byte(len(s)))
	return append(dst, s...)
}

func readLen8Str(payload []byte, off *int, maxLen int) (string, error) {
	if *off+1 > len(payload) {
		return "", ErrMalformedInner
	}
	n := int(payload[*off])
	*off++
	if n > maxLen || *off+n > len(payload) {
		return "", ErrMalformedInner
	}
	s := string(payload[*off : *off+n])
	*off += n
	return s, nil
}

// EncodeChatMessageS2C encodes S->C CMD_CHAT_MESSAGE (0x0D):
// Flags(u8) | RoomID(u32 BE) | SenderUserID(u32 BE) | TimestampMs(u64 BE) | NickLen(u8) | NickUTF8 | TextLen(u16 BE) | TextUTF8
// optionally followed by SystemEventBlock when Flags & ChatFlagHasSystemData != 0 ([CR-006]).
func EncodeChatMessageS2C(msg ChatMessage) ([]byte, error) {
	hasSysData := msg.Flags&ChatFlagHasSystemData != 0
	if hasSysData && msg.Flags&ChatFlagSystem == 0 {
		return nil, ErrMalformedInner
	}
	if len(msg.Nickname) > MaxNicknameBytes {
		return nil, ErrMalformedInner
	}
	maxTextLen := MaxChatMessageBytes
	if hasSysData {
		maxTextLen = MaxSystemEventTextBytes
		if len(msg.SystemEvent.ActorNick) > MaxNicknameBytes ||
			len(msg.SystemEvent.TargetNick) > MaxNicknameBytes ||
			len(msg.SystemEvent.RoomName) > MaxRoomNameBytes ||
			len(msg.SystemEvent.FromRoomName) > MaxRoomNameBytes ||
			len(msg.SystemEvent.ToRoomName) > MaxRoomNameBytes {
			return nil, ErrMalformedInner
		}
	}
	if len(msg.Text) < MinChatMessageBytes || len(msg.Text) > maxTextLen {
		return nil, ErrInvalidChatMessage
	}

	baseLen := 20 + len(msg.Nickname) + len(msg.Text)
	totalLen := baseLen
	if hasSysData {
		totalLen += 7 + len(msg.SystemEvent.ActorNick) + len(msg.SystemEvent.TargetNick) +
			len(msg.SystemEvent.RoomName) + len(msg.SystemEvent.FromRoomName) + len(msg.SystemEvent.ToRoomName)
		if totalLen > MaxChatPayloadBytes {
			return nil, ErrMalformedInner
		}
	}

	b := make([]byte, baseLen, totalLen)
	b[0] = msg.Flags
	binary.BigEndian.PutUint32(b[1:5], msg.RoomID)
	binary.BigEndian.PutUint32(b[5:9], msg.SenderUserID)
	binary.BigEndian.PutUint64(b[9:17], msg.TimestampMs)
	b[17] = byte(len(msg.Nickname))
	off := 18
	copy(b[off:], msg.Nickname)
	off += len(msg.Nickname)
	binary.BigEndian.PutUint16(b[off:off+2], uint16(len(msg.Text)))
	off += 2
	copy(b[off:], msg.Text)

	if hasSysData {
		var flagByte byte
		if msg.SystemEvent.Flag {
			flagByte = 1
		}
		b = append(b, msg.SystemEvent.EventType, flagByte)
		b = appendLen8Str(b, msg.SystemEvent.ActorNick)
		b = appendLen8Str(b, msg.SystemEvent.TargetNick)
		b = appendLen8Str(b, msg.SystemEvent.RoomName)
		b = appendLen8Str(b, msg.SystemEvent.FromRoomName)
		b = appendLen8Str(b, msg.SystemEvent.ToRoomName)
	}
	return b, nil
}

// DecodeChatMessageS2C decodes S->C CMD_CHAT_MESSAGE (0x0D), including optional SystemEventBlock ([CR-006]).
func DecodeChatMessageS2C(payload []byte) (*ChatMessage, error) {
	if len(payload) < 21 || len(payload) > MaxChatPayloadBytes {
		return nil, ErrMalformedInner
	}
	flags := payload[0]
	hasSysData := flags&ChatFlagHasSystemData != 0
	if hasSysData && flags&ChatFlagSystem == 0 {
		return nil, ErrMalformedInner
	}
	roomID := binary.BigEndian.Uint32(payload[1:5])
	senderUserID := binary.BigEndian.Uint32(payload[5:9])
	timestampMs := binary.BigEndian.Uint64(payload[9:17])
	nickLen := int(payload[17])
	if nickLen > MaxNicknameBytes || 18+nickLen+2 > len(payload) {
		return nil, ErrMalformedInner
	}
	off := 18
	nick := string(payload[off : off+nickLen])
	off += nickLen
	textLen := int(binary.BigEndian.Uint16(payload[off : off+2]))
	off += 2

	maxTextLen := MaxChatMessageBytes
	if hasSysData {
		maxTextLen = MaxSystemEventTextBytes
	}
	if textLen < MinChatMessageBytes || textLen > maxTextLen || off+textLen > len(payload) {
		return nil, ErrMalformedInner
	}
	text := string(payload[off : off+textLen])
	off += textLen

	var sysEvt SystemEventData
	if hasSysData {
		if off+2 > len(payload) {
			return nil, ErrMalformedInner
		}
		sysEvt.EventType = payload[off]
		flagByte := payload[off+1]
		off += 2
		if flagByte > 1 {
			return nil, ErrMalformedInner
		}
		sysEvt.Flag = flagByte == 1

		var err error
		if sysEvt.ActorNick, err = readLen8Str(payload, &off, MaxNicknameBytes); err != nil {
			return nil, err
		}
		if sysEvt.TargetNick, err = readLen8Str(payload, &off, MaxNicknameBytes); err != nil {
			return nil, err
		}
		if sysEvt.RoomName, err = readLen8Str(payload, &off, MaxRoomNameBytes); err != nil {
			return nil, err
		}
		if sysEvt.FromRoomName, err = readLen8Str(payload, &off, MaxRoomNameBytes); err != nil {
			return nil, err
		}
		if sysEvt.ToRoomName, err = readLen8Str(payload, &off, MaxRoomNameBytes); err != nil {
			return nil, err
		}
	}

	if off != len(payload) {
		return nil, ErrMalformedInner
	}

	return &ChatMessage{
		Flags:        flags,
		RoomID:       roomID,
		SenderUserID: senderUserID,
		TimestampMs:  timestampMs,
		Nickname:     nick,
		Text:         text,
		SystemEvent:  sysEvt,
	}, nil
}
