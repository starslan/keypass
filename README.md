# keypass

`keypass` is a minimal console password manager written in Go.

It stores password entries in encrypted `.kpass` vault files. Vault contents are encrypted with a master password using Argon2id key derivation and AES-256-GCM authenticated encryption.

## Status

This project provides a terminal UI for creating and opening vault files and managing entries inside them.

## Features

- Open `.kpass` vault files from the current directory or by path
- Create encrypted `.kpass` vault files from the terminal UI
- Unlock vaults with a master password
- List and search entries
- View entry metadata without revealing passwords
- Add, edit, and delete entries
- Copy passwords to the system clipboard
- Store vault files encrypted at rest

## Requirements

- Go `1.25.0`
- Optional clipboard tool:
  - macOS: `pbcopy`
  - Linux: `wl-copy`, `xclip`, or `xsel`
  - Windows/WSL: `clip.exe` or PowerShell `Set-Clipboard`

## Run

```sh
go run ./cmd/keypass
```

## Build

```sh
go build -o keypass ./cmd/keypass
```

## Test

```sh
go test ./...
```

## Usage

When started, `keypass` scans the current directory for `.kpass` files.

You can:

- enter a listed number to open a vault
- type a vault path manually
- type `n` or `new` to create a vault
- type `q` to quit

The vault creation wizard asks for:

- a file path (relative paths are resolved from the current directory, and `.kpass` is added when no extension is provided)
- a non-empty vault name
- a non-empty master password and confirmation

Existing files are never overwritten. Leave the vault path empty to return to the selection screen.

After unlocking a vault, the entry browser supports:

- `number` - view an entry
- `n` or `new` - create an entry
- `e N` or `edit N` - edit entry number `N`
- `d N`, `delete N`, or `rm N` - delete entry number `N`
- `c N` or `copy N` - copy entry password
- `/query` - search entries
- empty input - clear search
- `s` - switch vault
- `q` - quit

## Vault Data Model

Each vault contains:

- vault version
- vault ID
- vault name
- entries
- last update timestamp

Each entry contains:

- title
- username
- password
- URL
- notes
- group
- tags
- creation timestamp
- update timestamp

## Security Notes

Vault files are JSON wrappers around encrypted payloads.

The plaintext vault is serialized to JSON, encrypted, and written atomically with file permissions `0600`.

Encryption details:

- KDF: Argon2id
- Default KDF parameters: time `3`, memory `64 MiB`, threads `4`, key length `32`
- AEAD: AES-256-GCM
- Fresh salt and nonce are generated for each encryption

Passwords are masked in the terminal UI and are only copied to the clipboard on request.
