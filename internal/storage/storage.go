package storage

import (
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
	fileFormat  = "keypass-vault"
	fileVersion = 1
)

var (
	ErrInvalidPath        = errors.New("invalid vault path")
	ErrInvalidVaultFile   = errors.New("invalid vault file")
	ErrUnsupportedVersion = errors.New("unsupported vault file version")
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
	sealed, err := vaultcrypto.EncryptWithParams(plaintext, masterPassword, params)
	if err != nil {
		return err
	}

	file := vaultFile{
		Format:     fileFormat,
		Version:    fileVersion,
		Crypto:     sealed,
		Ciphertext: sealed.Ciphertext,
	}
	file.Crypto.Ciphertext = nil

	encoded, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')

	return writeFileAtomic(path, encoded, 0o600)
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

	var file vaultFile
	if err := json.Unmarshal(encoded, &file); err != nil {
		return nil, ErrInvalidVaultFile
	}
	if file.Format != fileFormat {
		return nil, ErrInvalidVaultFile
	}
	if file.Version != fileVersion || file.Crypto.Version != vaultcrypto.PayloadVersion {
		return nil, ErrUnsupportedVersion
	}

	file.Crypto.Ciphertext = file.Ciphertext
	plaintext, err := vaultcrypto.Decrypt(file.Crypto, masterPassword)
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

type vaultFile struct {
	Format     string                       `json:"format"`
	Version    int                          `json:"version"`
	Crypto     vaultcrypto.EncryptedPayload `json:"crypto"`
	Ciphertext []byte                       `json:"payload"`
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
		if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return err
		}
		if renameErr := os.Rename(tmpPath, path); renameErr != nil {
			return renameErr
		}
	}
	return nil
}
