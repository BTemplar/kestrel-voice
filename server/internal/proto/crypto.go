package proto

import (
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net/netip"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

var (
	ErrZeroSharedSecret = errors.New("kvp: x25519 shared secret is all zeros")
	ErrInvalidKeyLength = errors.New("kvp: invalid key length")
	ErrDecryptFailed    = errors.New("kvp: aead decryption failed")
	ErrInvalidSignature = errors.New("kvp: ed25519 signature verification failed")
)

func blake2b256(key []byte, parts ...[]byte) [32]byte {
	h, err := blake2b.New256(key)
	if err != nil {
		panic(err)
	}
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func blake2b512(key []byte, parts ...[]byte) [64]byte {
	h, err := blake2b.New512(key)
	if err != nil {
		panic(err)
	}
	for _, p := range parts {
		h.Write(p)
	}
	var out [64]byte
	h.Sum(out[:0])
	return out
}

// GenerateX25519KeyPair generates a random clamped X25519 private/public key pair.
func GenerateX25519KeyPair() (priv, pub [32]byte, err error) {
	if _, err = rand.Read(priv[:]); err != nil {
		return priv, pub, err
	}
	// Standard X25519 clamping so stored private key is canonical.
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	pubSlice, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return priv, pub, err
	}
	copy(pub[:], pubSlice)
	return priv, pub, nil
}

// X25519PublicFromPrivate derives the public key from a 32-byte private scalar.
func X25519PublicFromPrivate(priv [32]byte) ([32]byte, error) {
	var pub [32]byte
	out, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return pub, err
	}
	copy(pub[:], out)
	return pub, nil
}

// X25519 computes the shared secret and rejects all-zero outputs.
func X25519(priv, pub [32]byte) ([32]byte, error) {
	var out [32]byte
	res, err := curve25519.X25519(priv[:], pub[:])
	if err != nil {
		return out, ErrZeroSharedSecret
	}
	var acc byte
	for _, b := range res {
		acc |= b
	}
	if acc == 0 {
		return out, ErrZeroSharedSecret
	}
	copy(out[:], res)
	return out, nil
}

// DeriveHeaderMaskKey computes k_mask = BLAKE2b-256(nil, "KVP-HDR-MASK-v1" || S_pub).
func DeriveHeaderMaskKey(sPub [32]byte) [32]byte {
	return blake2b256(nil, []byte("KVP-HDR-MASK-v1"), sPub[:])
}

// ApplyHeaderMask XORs pkt[0..1] in place with BLAKE2b-256(k_mask, pkt[2:min(L,34)])[0:2].
// Because XOR is an involution and slice [2:min(L,34)] is untouched, masking and unmasking use the exact same operation.
func ApplyHeaderMask(kMask [32]byte, pkt []byte) {
	if len(pkt) < 3 {
		return
	}
	end := 34
	if len(pkt) < end {
		end = len(pkt)
	}
	mask := blake2b256(kMask[:], pkt[2:end])
	pkt[0] ^= mask[0]
	pkt[1] ^= mask[1]
}

// DeriveKInit computes k_init = BLAKE2b-256(dh_es, "KVP-INIT-v1" || E_c_pub || S_pub).
func DeriveKInit(dhES, ecPub, sPub [32]byte) [32]byte {
	return blake2b256(dhES[:], []byte("KVP-INIT-v1"), ecPub[:], sPub[:])
}

// DeriveSessionKeys computes master_secret, k_c2s, and k_s2c.
func DeriveSessionKeys(dhEE, dhES, ecPub, esPub, sPub, cSignPub [32]byte, sessionID uint32) (masterSecret, kC2S, kS2C [32]byte) {
	masterSecret = blake2b256(
		dhEE[:],
		[]byte("KVP-SESSION-v1"),
		dhES[:],
		ecPub[:],
		esPub[:],
		sPub[:],
		cSignPub[:],
	)
	var sidBE [4]byte
	binary.BigEndian.PutUint32(sidBE[:], sessionID)
	keys64 := blake2b512(masterSecret[:], []byte("KVP-KEYS-v1"), sidBE[:])
	copy(kC2S[:], keys64[:32])
	copy(kS2C[:], keys64[32:64])
	return masterSecret, kC2S, kS2C
}

// ComputeCookie computes ServerTimestampSec_BE(8B) || Tag(24B).
func ComputeCookie(secret [32]byte, addr netip.Addr, port uint16, serverTsSec uint64, ecPub [32]byte) [32]byte {
	var portBE [2]byte
	binary.BigEndian.PutUint16(portBE[:], port)
	var tsBE [8]byte
	binary.BigEndian.PutUint64(tsBE[:], serverTsSec)

	unmapped := addr.Unmap()
	tag := blake2b256(
		secret[:],
		[]byte("KVP-COOKIE-v1"),
		unmapped.AsSlice(),
		portBE[:],
		tsBE[:],
		ecPub[:],
	)

	var cookie [32]byte
	copy(cookie[:8], tsBE[:])
	copy(cookie[8:32], tag[:24])
	return cookie
}

// VerifyCookie checks cookie freshness (nowSec - tsSec <= 30) and constant-time tag equality.
func VerifyCookie(secret [32]byte, cookie [32]byte, addr netip.Addr, port uint16, nowSec uint64, ecPub [32]byte) bool {
	tsSec := binary.BigEndian.Uint64(cookie[:8])
	if nowSec < tsSec {
		return false
	}
	if nowSec-tsSec > uint64(CookieTTLSec) {
		return false
	}
	expected := ComputeCookie(secret, addr, port, tsSec, ecPub)
	return subtle.ConstantTimeCompare(cookie[8:32], expected[8:32]) == 1
}

// BuildAuthTranscript builds the signed Ed25519 transcript for ClientHello.
func BuildAuthTranscript(
	sPub, ecPub [32]byte,
	tsMs uint64,
	clientNonce [16]byte,
	authMode byte,
	nickname string,
	authSecret string,
) []byte {
	buf := make([]byte, 0, 11+32+32+8+16+1+1+len(nickname)+1+len(authSecret))
	buf = append(buf, "KVP-AUTH-v1"...)
	buf = append(buf, sPub[:]...)
	buf = append(buf, ecPub[:]...)
	var tsBE [8]byte
	binary.BigEndian.PutUint64(tsBE[:], tsMs)
	buf = append(buf, tsBE[:]...)
	buf = append(buf, clientNonce[:]...)
	buf = append(buf, authMode)
	buf = append(buf, byte(len(nickname)))
	buf = append(buf, nickname...)
	buf = append(buf, byte(len(authSecret)))
	buf = append(buf, authSecret...)
	return buf
}

// VerifyEd25519 verifies a detached Ed25519 signature.
func VerifyEd25519(pub [32]byte, msg, sig []byte) bool {
	if len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub[:]), msg, sig)
}

// NewAEAD creates an RFC 8439 IETF ChaCha20-Poly1305 AEAD instance.
func NewAEAD(key [32]byte) (cipher.AEAD, error) {
	return chacha20poly1305.New(key[:])
}

// SealAEAD encrypts plaintext with ChaCha20-Poly1305.
func SealAEAD(key [32]byte, nonce [12]byte, aad, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce[:], plaintext, aad), nil
}

// OpenAEAD decrypts ciphertext with ChaCha20-Poly1305.
func OpenAEAD(key [32]byte, nonce [12]byte, aad, ciphertext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, nonce[:], ciphertext, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return pt, nil
}
