package tui

import (
	"context"

	"keypass/internal/clipboard"
	"keypass/internal/storage"
	"keypass/internal/vault"
)

type vaultStore interface {
	Load(path, masterPassword string) (*vault.Vault, error)
	Save(path string, openedVault *vault.Vault, masterPassword string) error
	Create(path string, openedVault *vault.Vault, masterPassword string) error
}

type clipboardAccess interface {
	Read(context.Context) (string, error)
	Write(context.Context, string) error
}

type fileStore struct{}

func (fileStore) Load(path, masterPassword string) (*vault.Vault, error) {
	return storage.Load(path, masterPassword)
}

func (fileStore) Save(path string, openedVault *vault.Vault, masterPassword string) error {
	return storage.Save(path, openedVault, masterPassword)
}

func (fileStore) Create(path string, openedVault *vault.Vault, masterPassword string) error {
	return storage.Create(path, openedVault, masterPassword)
}

type systemClipboard struct{}

func (systemClipboard) Read(ctx context.Context) (string, error) {
	return clipboard.Read(ctx)
}

func (systemClipboard) Write(ctx context.Context, text string) error {
	return clipboard.Write(ctx, text)
}
