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
