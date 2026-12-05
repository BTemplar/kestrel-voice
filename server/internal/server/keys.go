package server

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"kvp-server/internal/proto"
)

type KeyFile struct {
	PrivateKeyHex      string `json:"private_key_hex"`
	PublicKeyHex       string `json:"public_key_hex"`
	PublicKeyBase64URL string `json:"public_key_base64url"`
}

func GenerateAndSaveKeyFile(path string) (*KeyFile, [32]byte, [32]byte, error) {
	priv, pub, err := proto.GenerateX25519KeyPair()
	if err != nil {
		return nil, priv, pub, err
	}
	kf := &KeyFile{
		PrivateKeyHex:      hex.EncodeToString(priv[:]),
		PublicKeyHex:       hex.EncodeToString(pub[:]),
		PublicKeyBase64URL: base64.RawURLEncoding.EncodeToString(pub[:]),
	}
	raw, err := json.MarshalIndent(kf, "", "  ")
	if err != nil {
		return nil, priv, pub, err
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return nil, priv, pub, err
	}
	return kf, priv, pub, nil
}

func LoadKeyFile(path string) (priv, pub [32]byte, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return priv, pub, err
	}
	var kf KeyFile
	if err := json.Unmarshal(raw, &kf); err != nil {
		return priv, pub, fmt.Errorf("parse key file %s: %w", path, err)
	}
	privBytes, err := hex.DecodeString(kf.PrivateKeyHex)
	if err != nil || len(privBytes) != 32 {
		return priv, pub, fmt.Errorf("invalid private_key_hex in %s", path)
	}
	copy(priv[:], privBytes)
	pub, err = proto.X25519PublicFromPrivate(priv)
	if err != nil {
		return priv, pub, err
	}
	return priv, pub, nil
}

func LoadOrGenerateKeyFile(path string) (priv, pub [32]byte, generated bool, err error) {
	priv, pub, err = LoadKeyFile(path)
	if err == nil {
		return priv, pub, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return priv, pub, false, err
	}
	_, priv, pub, err = GenerateAndSaveKeyFile(path)
	return priv, pub, true, err
}
