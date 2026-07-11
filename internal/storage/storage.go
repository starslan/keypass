package storage

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	vaultcrypto "keypass/internal/crypto"
	"keypass/internal/vault"
)

const (
	fileVersion = uint16(1)

	saltSize          = 16
	nonceSize         = 12
	binaryHeaderSize  = 8 + 2 + 4 + 4 + 1 + 1 + saltSize + nonceSize + 8
	minKDFMemory      = 8 * 1024
	maxKDFTime        = 10
	maxKDFMemory      = 256 * 1024
	maxKDFThreads     = 64
	aes256KeySize     = 32
	minCiphertextSize = 16
)

var (
	fileMagic             = [8]byte{'K', 'P', 'A', 'S', 'S', 0, '\r', '\n'}
	ErrInvalidPath        = errors.New("invalid vault path")
	ErrInvalidVaultFile   = errors.New("invalid vault file")
	ErrUnsupportedVersion = errors.New("unsupported vault file version")
	ErrVaultExists        = errors.New("vault file already exists")
)

// FileStore reads and writes encrypted vault files.
type FileStore struct {
	KDFParams vaultcrypto.KDFParams
}

// NewFileStore creates a file store using default production crypto parameters.
func NewFileStore() FileStore {
	return FileStore{KDFParams: vaultcrypto.DefaultKDFParams()}
}

// Save writes vault to path using the default file store.
func Save(path string, v *vault.Vault, masterPassword string) error {
	return NewFileStore().Save(path, v, masterPassword)
}

// Create writes a new vault file and fails if the path already exists.
func Create(path string, v *vault.Vault, masterPassword string) error {
	return NewFileStore().Create(path, v, masterPassword)
}

// Load reads vault from path using the default file store.
func Load(path string, masterPassword string) (*vault.Vault, error) {
	return NewFileStore().Load(path, masterPassword)
}

// Save serializes, encrypts, and atomically writes a vault file.
func (s FileStore) Save(path string, v *vault.Vault, masterPassword string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return ErrInvalidPath
	}
	if v == nil || strings.TrimSpace(v.ID) == "" || strings.TrimSpace(v.Name) == "" {
		return vault.ErrInvalidVault
	}

	plaintext, err := json.Marshal(v)
	if err != nil {
		return err
	}

	params := s.KDFParams
	if params.Algorithm == "" {
		params = vaultcrypto.DefaultKDFParams()
	}
	params.Salt = nil
	sealed, err := vaultcrypto.EncryptWithParams(plaintext, masterPassword, params)
	if err != nil {
		return err
	}

	encoded, err := encodeVaultFile(sealed)
	if err != nil {
		return err
	}

	return writeFileAtomic(path, encoded, 0o600)
}

// Create serializes, encrypts, and writes a new vault file without overwriting an existing path.
func (s FileStore) Create(path string, v *vault.Vault, masterPassword string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return ErrInvalidPath
	}
	if v == nil || strings.TrimSpace(v.ID) == "" || strings.TrimSpace(v.Name) == "" {
		return vault.ErrInvalidVault
	}

	plaintext, err := json.Marshal(v)
	if err != nil {
		return err
	}

	params := s.KDFParams
	if params.Algorithm == "" {
		params = vaultcrypto.DefaultKDFParams()
	}
	params.Salt = nil
	sealed, err := vaultcrypto.EncryptWithParams(plaintext, masterPassword, params)
	if err != nil {
		return err
	}

	encoded, err := encodeVaultFile(sealed)
	if err != nil {
		return err
	}

	return writeFileExclusive(path, encoded, 0o600)
}

// Load decrypts and deserializes a vault file.
func (s FileStore) Load(path string, masterPassword string) (*vault.Vault, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, ErrInvalidPath
	}

	encoded, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	payload, err := decodeVaultFile(encoded)
	if err != nil {
		return nil, err
	}
	plaintext, err := vaultcrypto.Decrypt(payload, masterPassword)
	if err != nil {
		return nil, err
	}

	var v vault.Vault
	if err := json.Unmarshal(plaintext, &v); err != nil {
		return nil, ErrInvalidVaultFile
	}
	if strings.TrimSpace(v.ID) == "" || strings.TrimSpace(v.Name) == "" {
		return nil, ErrInvalidVaultFile
	}
	if v.Entries == nil {
		v.Entries = []vault.Entry{}
	}
	return &v, nil
}

func encodeVaultFile(payload vaultcrypto.EncryptedPayload) ([]byte, error) {
	if !validPayloadMetadata(payload) || len(payload.Ciphertext) < minCiphertextSize {
		return nil, vaultcrypto.ErrInvalidPayload
	}

	if len(payload.Ciphertext) > int(^uint(0)>>1)-binaryHeaderSize {
		return nil, vaultcrypto.ErrInvalidPayload
	}

	encoded := make([]byte, binaryHeaderSize+len(payload.Ciphertext))
	offset := copy(encoded, fileMagic[:])
	binary.BigEndian.PutUint16(encoded[offset:], fileVersion)
	offset += 2
	binary.BigEndian.PutUint32(encoded[offset:], payload.KDF.Time)
	offset += 4
	binary.BigEndian.PutUint32(encoded[offset:], payload.KDF.Memory)
	offset += 4
	encoded[offset] = payload.KDF.Threads
	encoded[offset+1] = byte(payload.KDF.KeyLength)
	offset += 2
	offset += copy(encoded[offset:], payload.KDF.Salt)
	offset += copy(encoded[offset:], payload.Nonce)
	binary.BigEndian.PutUint64(encoded[offset:], uint64(len(payload.Ciphertext)))
	offset += 8
	copy(encoded[offset:], payload.Ciphertext)
	return encoded, nil
}

func decodeVaultFile(encoded []byte) (vaultcrypto.EncryptedPayload, error) {
	if len(encoded) < len(fileMagic) || !bytes.Equal(encoded[:len(fileMagic)], fileMagic[:]) {
		return vaultcrypto.EncryptedPayload{}, ErrInvalidVaultFile
	}
	if len(encoded) < binaryHeaderSize {
		return vaultcrypto.EncryptedPayload{}, ErrInvalidVaultFile
	}

	offset := len(fileMagic)
	version := binary.BigEndian.Uint16(encoded[offset:])
	offset += 2
	if version != fileVersion {
		return vaultcrypto.EncryptedPayload{}, ErrUnsupportedVersion
	}

	params := vaultcrypto.KDFParams{
		Algorithm: vaultcrypto.KDFArgon2id,
		Time:      binary.BigEndian.Uint32(encoded[offset:]),
		Memory:    binary.BigEndian.Uint32(encoded[offset+4:]),
		Threads:   encoded[offset+8],
		KeyLength: uint32(encoded[offset+9]),
	}
	offset += 10
	params.Salt = append([]byte(nil), encoded[offset:offset+saltSize]...)
	offset += saltSize
	nonce := append([]byte(nil), encoded[offset:offset+nonceSize]...)
	offset += nonceSize

	ciphertextLength := binary.BigEndian.Uint64(encoded[offset:])
	offset += 8
	if ciphertextLength < minCiphertextSize || ciphertextLength != uint64(len(encoded)-offset) {
		return vaultcrypto.EncryptedPayload{}, ErrInvalidVaultFile
	}

	payload := vaultcrypto.EncryptedPayload{
		Version:    vaultcrypto.PayloadVersion,
		KDF:        params,
		AEAD:       vaultcrypto.AEADAESGCM,
		Nonce:      nonce,
		Ciphertext: append([]byte(nil), encoded[offset:]...),
	}
	if !validPayloadMetadata(payload) {
		return vaultcrypto.EncryptedPayload{}, ErrInvalidVaultFile
	}
	return payload, nil
}

func validPayloadMetadata(payload vaultcrypto.EncryptedPayload) bool {
	params := payload.KDF
	return payload.Version == vaultcrypto.PayloadVersion &&
		payload.AEAD == vaultcrypto.AEADAESGCM &&
		params.Algorithm == vaultcrypto.KDFArgon2id &&
		params.Time > 0 && params.Time <= maxKDFTime &&
		params.Memory >= minKDFMemory && params.Memory <= maxKDFMemory &&
		params.Threads > 0 && params.Threads <= maxKDFThreads &&
		params.KeyLength == aes256KeySize &&
		len(params.Salt) == saltSize &&
		len(payload.Nonce) == nonceSize
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	base := filepath.Base(path)
	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = os.Remove(tmpPath)
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if err := os.Rename(tmpPath, path); err != nil {
		if runtime.GOOS != "windows" {
			return err
		}
		return replaceFileWindows(tmpPath, path)
	}
	return nil
}

func replaceFileWindows(tmpPath, path string) error {
	backupPath := path + ".bak"
	hadExisting := false
	if _, err := os.Stat(path); err == nil {
		if err := os.Rename(path, backupPath); err != nil {
			return err
		}
		hadExisting = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	if err := os.Rename(tmpPath, path); err != nil {
		if hadExisting {
			_ = os.Rename(backupPath, path)
		}
		return err
	}
	if hadExisting {
		_ = os.Remove(backupPath)
	}
	return nil
}

func writeFileExclusive(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrVaultExists
		}
		return err
	}

	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Chmod(perm); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}
