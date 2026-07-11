package storage

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	vaultcrypto "keypass/internal/crypto"
	"keypass/internal/vault"
)

func TestFileStoreSaveLoadRoundTrip(t *testing.T) {
	store := FileStore{KDFParams: testKDFParams()}
	path := filepath.Join(t.TempDir(), "personal.kpass")
	original := mustVault(t)

	if err := store.Save(path, original, "master-password"); err != nil {
		t.Fatalf("Save returned error: %v", err)
	}

	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile returned error: %v", err)
	}
	if len(encoded) < binaryHeaderSize || !bytes.Equal(encoded[:len(fileMagic)], fileMagic[:]) {
		t.Fatalf("vault file does not start with binary magic %q", fileMagic)
	}
	for _, secret := range [][]byte{
		[]byte("GitHub"),
		[]byte("rstarostenko"),
		[]byte("secret-password"),
		[]byte("https://github.com"),
		[]byte("work"),
	} {
		if bytes.Contains(encoded, secret) {
			t.Fatalf("vault file contains plaintext secret %q", secret)
		}
	}

	loaded, err := store.Load(path, "master-password")
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if loaded.ID != original.ID || loaded.Name != original.Name || loaded.Version != original.Version {
		t.Fatalf("loaded vault identity = %#v, want %#v", loaded, original)
	}

	entries := loaded.ListEntries()
	if len(entries) != 1 {
		t.Fatalf("loaded entries length = %d, want 1", len(entries))
	}
	entry := entries[0]
	if entry.Title != "GitHub" || entry.Username != "rstarostenko" || entry.Password != "secret-password" {
		t.Fatalf("loaded entry = %#v, want original secret fields", entry)
	}
}

func TestFileStoreSaveUsesFreshSaltAndNonce(t *testing.T) {
	store := FileStore{KDFParams: testKDFParams()}
	dir := t.TempDir()

	firstPath := filepath.Join(dir, "first.kpass")
	secondPath := filepath.Join(dir, "second.kpass")
	if err := store.Save(firstPath, mustVault(t), "master-password"); err != nil {
		t.Fatalf("first Save returned error: %v", err)
	}
	if err := store.Save(secondPath, mustVault(t), "master-password"); err != nil {
		t.Fatalf("second Save returned error: %v", err)
	}

	first := readFile(t, firstPath)
	second := readFile(t, secondPath)
	const saltOffset = 8 + 2 + 4 + 4 + 1 + 1
	const nonceOffset = saltOffset + saltSize
	if bytes.Equal(first[saltOffset:saltOffset+saltSize], second[saltOffset:saltOffset+saltSize]) {
		t.Fatal("two saves used the same salt")
	}
	if bytes.Equal(first[nonceOffset:nonceOffset+nonceSize], second[nonceOffset:nonceOffset+nonceSize]) {
		t.Fatal("two saves used the same nonce")
	}
}

func TestFileStoreLoadRejectsWrongPassword(t *testing.T) {
	store := FileStore{KDFParams: testKDFParams()}
	path := filepath.Join(t.TempDir(), "personal.kpass")
	if err := store.Save(path, mustVault(t), "right-password"); err != nil {
		t.Fatalf("Save returned error: %v", err)
	}

	_, err := store.Load(path, "wrong-password")
	if !errors.Is(err, vaultcrypto.ErrDecrypt) {
		t.Fatalf("Load error = %v, want %v", err, vaultcrypto.ErrDecrypt)
	}
}

func TestFileStoreLoadRejectsLegacyJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.kpass")
	legacy := []byte(`{"format":"keypass-vault","version":1,"crypto":{},"payload":""}`)
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatalf("WriteFile returned error: %v", err)
	}

	_, err := FileStore{KDFParams: testKDFParams()}.Load(path, "master-password")
	if !errors.Is(err, ErrInvalidVaultFile) {
		t.Fatalf("Load error = %v, want %v", err, ErrInvalidVaultFile)
	}
}

func TestFileStoreLoadRejectsUnsupportedVersion(t *testing.T) {
	store := FileStore{KDFParams: testKDFParams()}
	path := filepath.Join(t.TempDir(), "future.kpass")
	if err := store.Save(path, mustVault(t), "master-password"); err != nil {
		t.Fatalf("Save returned error: %v", err)
	}

	encoded := readFile(t, path)
	encoded[len(fileMagic)] = 0
	encoded[len(fileMagic)+1] = byte(fileVersion + 1)
	writeFile(t, path, encoded)

	_, err := store.Load(path, "master-password")
	if !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("Load error = %v, want %v", err, ErrUnsupportedVersion)
	}
}

func TestFileStoreLoadRejectsMalformedBinaryContainers(t *testing.T) {
	store := FileStore{KDFParams: testKDFParams()}
	path := filepath.Join(t.TempDir(), "malformed.kpass")
	if err := store.Save(path, mustVault(t), "master-password"); err != nil {
		t.Fatalf("Save returned error: %v", err)
	}
	valid := readFile(t, path)

	const (
		timeOffset             = 8 + 2
		memoryOffset           = timeOffset + 4
		threadsOffset          = memoryOffset + 4
		keyLengthOffset        = threadsOffset + 1
		ciphertextLengthOffset = binaryHeaderSize - 8
	)
	tests := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{
			name: "bad magic",
			mutate: func(data []byte) []byte {
				data[0] ^= 0xff
				return data
			},
		},
		{
			name: "truncated header",
			mutate: func(data []byte) []byte {
				return data[:binaryHeaderSize-1]
			},
		},
		{
			name: "truncated ciphertext",
			mutate: func(data []byte) []byte {
				return data[:len(data)-1]
			},
		},
		{
			name: "trailing data",
			mutate: func(data []byte) []byte {
				return append(data, 0)
			},
		},
		{
			name: "wrong ciphertext length",
			mutate: func(data []byte) []byte {
				data[ciphertextLengthOffset+7]++
				return data
			},
		},
		{
			name: "zero time",
			mutate: func(data []byte) []byte {
				clear(data[timeOffset : timeOffset+4])
				return data
			},
		},
		{
			name: "excessive memory",
			mutate: func(data []byte) []byte {
				data[memoryOffset] = 0xff
				data[memoryOffset+1] = 0xff
				data[memoryOffset+2] = 0xff
				data[memoryOffset+3] = 0xff
				return data
			},
		},
		{
			name: "zero threads",
			mutate: func(data []byte) []byte {
				data[threadsOffset] = 0
				return data
			},
		},
		{
			name: "wrong key length",
			mutate: func(data []byte) []byte {
				data[keyLengthOffset] = 16
				return data
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			corrupted := tt.mutate(append([]byte(nil), valid...))
			writeFile(t, path, corrupted)
			_, err := store.Load(path, "master-password")
			if !errors.Is(err, ErrInvalidVaultFile) {
				t.Fatalf("Load error = %v, want %v", err, ErrInvalidVaultFile)
			}
		})
	}
}

func TestFileStoreLoadRejectsCorruptedCiphertext(t *testing.T) {
	store := FileStore{KDFParams: testKDFParams()}
	path := filepath.Join(t.TempDir(), "corrupted.kpass")
	if err := store.Save(path, mustVault(t), "master-password"); err != nil {
		t.Fatalf("Save returned error: %v", err)
	}

	encoded := readFile(t, path)
	encoded[len(encoded)-1] ^= 0xff
	writeFile(t, path, encoded)

	_, err := store.Load(path, "master-password")
	if !errors.Is(err, vaultcrypto.ErrDecrypt) {
		t.Fatalf("Load error = %v, want %v", err, vaultcrypto.ErrDecrypt)
	}
}

func TestFileStoreCreateRejectsExistingFile(t *testing.T) {
	store := FileStore{KDFParams: testKDFParams()}
	path := filepath.Join(t.TempDir(), "new.kpass")
	original := mustVault(t)

	if err := store.Save(path, original, "master-password"); err != nil {
		t.Fatalf("Save returned error: %v", err)
	}

	second, err := vault.NewWithID("vault-2", "Work", time.Date(2026, 7, 7, 11, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("NewWithID returned error: %v", err)
	}
	if err := store.Create(path, second, "master-password"); !errors.Is(err, ErrVaultExists) {
		t.Fatalf("Create error = %v, want %v", err, ErrVaultExists)
	}

	loaded, err := store.Load(path, "master-password")
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if loaded.ID != original.ID {
		t.Fatalf("loaded vault ID = %q, want %q", loaded.ID, original.ID)
	}
}

func TestFileStoreSaveReplacesExistingFile(t *testing.T) {
	store := FileStore{KDFParams: testKDFParams()}
	path := filepath.Join(t.TempDir(), "work.kpass")

	first := mustVault(t)
	if err := store.Save(path, first, "master-password"); err != nil {
		t.Fatalf("first Save returned error: %v", err)
	}

	second, err := vault.NewWithID("vault-2", "Work", time.Date(2026, 7, 7, 11, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("NewWithID returned error: %v", err)
	}
	if err := store.Save(path, second, "master-password"); err != nil {
		t.Fatalf("second Save returned error: %v", err)
	}

	loaded, err := store.Load(path, "master-password")
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if loaded.ID != "vault-2" || loaded.Name != "Work" {
		t.Fatalf("loaded vault = %#v, want replacement vault", loaded)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile returned error: %v", err)
	}
	return data
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile returned error: %v", err)
	}
}

func mustVault(t *testing.T) *vault.Vault {
	t.Helper()

	v, err := vault.NewWithID("vault-1", "Personal", time.Date(2026, 7, 7, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("NewWithID returned error: %v", err)
	}
	entry, err := vault.NewEntryWithID("entry-1", vault.EntryInput{
		Title:    "GitHub",
		Username: "rstarostenko",
		Password: "secret-password",
		URL:      "https://github.com",
		Group:    "work",
		Tags:     []string{"code", "github"},
	}, time.Date(2026, 7, 7, 10, 30, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("NewEntryWithID returned error: %v", err)
	}
	if err := v.AddEntry(entry); err != nil {
		t.Fatalf("AddEntry returned error: %v", err)
	}
	return v
}

func testKDFParams() vaultcrypto.KDFParams {
	return vaultcrypto.KDFParams{
		Algorithm: vaultcrypto.KDFArgon2id,
		Time:      1,
		Memory:    8 * 1024,
		Threads:   1,
		KeyLength: 32,
	}
}
