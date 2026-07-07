package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"

	"golang.org/x/crypto/argon2"
)

const (
	PayloadVersion = 1

	KDFArgon2id = "argon2id"
	AEADAESGCM  = "AES-256-GCM"

	defaultSaltSize = 16
)

var (
	ErrDecrypt        = errors.New("decrypt failed")
	ErrInvalidPayload = errors.New("invalid encrypted payload")
	ErrInvalidParams  = errors.New("invalid crypto parameters")
)

// KDFParams describes the Argon2id parameters needed to derive an encryption key.
type KDFParams struct {
	Algorithm string `json:"algorithm"`
	Time      uint32 `json:"time"`
	Memory    uint32 `json:"memory"`
	Threads   uint8  `json:"threads"`
	KeyLength uint32 `json:"keyLength"`
	Salt      []byte `json:"salt"`
}

// EncryptedPayload contains all public metadata required to decrypt ciphertext.
type EncryptedPayload struct {
	Version    int       `json:"version"`
	KDF        KDFParams `json:"kdf"`
	AEAD       string    `json:"aead"`
	Nonce      []byte    `json:"nonce"`
	Ciphertext []byte    `json:"ciphertext"`
}

// DefaultKDFParams returns conservative interactive Argon2id parameters.
func DefaultKDFParams() KDFParams {
	return KDFParams{
		Algorithm: KDFArgon2id,
		Time:      3,
		Memory:    64 * 1024,
		Threads:   4,
		KeyLength: 32,
	}
}

// Encrypt derives a key from masterPassword and seals plaintext with AES-256-GCM.
func Encrypt(plaintext []byte, masterPassword string) (EncryptedPayload, error) {
	return EncryptWithParams(plaintext, masterPassword, DefaultKDFParams())
}

// EncryptWithParams is like Encrypt but allows callers to tune Argon2id parameters.
func EncryptWithParams(plaintext []byte, masterPassword string, params KDFParams) (EncryptedPayload, error) {
	params = normalizeParams(params)
	if len(params.Salt) == 0 {
		var err error
		params.Salt, err = randomBytes(defaultSaltSize)
		if err != nil {
			return EncryptedPayload{}, err
		}
	}
	if err := validateParams(params); err != nil {
		return EncryptedPayload{}, err
	}

	key := deriveKey([]byte(masterPassword), params)
	defer zero(key)

	aead, err := newAEAD(key)
	if err != nil {
		return EncryptedPayload{}, err
	}

	nonce, err := randomBytes(aead.NonceSize())
	if err != nil {
		return EncryptedPayload{}, err
	}

	return EncryptedPayload{
		Version:    PayloadVersion,
		KDF:        cloneParams(params),
		AEAD:       AEADAESGCM,
		Nonce:      nonce,
		Ciphertext: aead.Seal(nil, nonce, plaintext, nil),
	}, nil
}

// Decrypt derives a key from masterPassword and opens the encrypted payload.
func Decrypt(payload EncryptedPayload, masterPassword string) ([]byte, error) {
	if payload.Version != PayloadVersion || payload.AEAD != AEADAESGCM {
		return nil, ErrInvalidPayload
	}
	if err := validateParams(payload.KDF); err != nil {
		return nil, ErrInvalidPayload
	}

	key := deriveKey([]byte(masterPassword), payload.KDF)
	defer zero(key)

	aead, err := newAEAD(key)
	if err != nil {
		return nil, ErrInvalidPayload
	}
	if len(payload.Nonce) != aead.NonceSize() || len(payload.Ciphertext) == 0 {
		return nil, ErrInvalidPayload
	}

	plaintext, err := aead.Open(nil, payload.Nonce, payload.Ciphertext, nil)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

func normalizeParams(params KDFParams) KDFParams {
	defaults := DefaultKDFParams()
	if params.Algorithm == "" {
		params.Algorithm = defaults.Algorithm
	}
	if params.Time == 0 {
		params.Time = defaults.Time
	}
	if params.Memory == 0 {
		params.Memory = defaults.Memory
	}
	if params.Threads == 0 {
		params.Threads = defaults.Threads
	}
	if params.KeyLength == 0 {
		params.KeyLength = defaults.KeyLength
	}
	params.Salt = append([]byte(nil), params.Salt...)
	return params
}

func validateParams(params KDFParams) error {
	if params.Algorithm != KDFArgon2id {
		return ErrInvalidParams
	}
	if params.Time == 0 || params.Memory == 0 || params.Threads == 0 || params.KeyLength != 32 {
		return ErrInvalidParams
	}
	if len(params.Salt) < defaultSaltSize {
		return ErrInvalidParams
	}
	return nil
}

func deriveKey(password []byte, params KDFParams) []byte {
	return argon2.IDKey(password, params.Salt, params.Time, params.Memory, params.Threads, params.KeyLength)
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func randomBytes(size int) ([]byte, error) {
	out := make([]byte, size)
	if _, err := io.ReadFull(rand.Reader, out); err != nil {
		return nil, err
	}
	return out, nil
}

func cloneParams(params KDFParams) KDFParams {
	params.Salt = append([]byte(nil), params.Salt...)
	return params
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
