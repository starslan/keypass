# Agent Guidelines

This is a Go console password manager. Keep changes small, security-conscious, and consistent with the current package boundaries.

## Project Structure

- `cmd/keypass` contains the CLI entry point.
- `internal/tui` contains the interactive terminal UI.
- `internal/vault` contains the in-memory vault and entry domain model.
- `internal/storage` handles encrypted vault file load/save.
- `internal/crypto` handles Argon2id key derivation and AES-256-GCM encryption.
- `internal/clipboard` integrates with OS clipboard commands.
- `internal/app`, `internal/password`, and `internal/sync` are placeholders for future application wiring, password generation, and sync behavior.

## Development Commands

Run all tests:

```sh
go test ./...
```

Run the app:

```sh
go run ./cmd/keypass
```

Build the binary:

```sh
go build -o keypass ./cmd/keypass
```

## Coding Guidelines

- Prefer standard library APIs unless the project already depends on a package.
- Keep domain logic in `internal/vault`.
- Keep file format and persistence concerns in `internal/storage`.
- Keep cryptographic primitives and parameter validation in `internal/crypto`.
- Keep terminal interaction in `internal/tui`.
- Avoid leaking plaintext passwords in logs, errors, UI lists, or tests.
- Do not print entry passwords except through intentional clipboard copy behavior.
- Preserve atomic writes and restrictive file permissions for vault files.
- When changing encrypted file format, update version checks and tests.
- When adding user-facing commands, cover parsing and behavior in `internal/tui` tests.
- When changing vault behavior, add or update tests in `internal/vault`.

## Security Expectations

Treat vault contents, master passwords, and entry passwords as sensitive.

- Do not add debug output containing secrets.
- Do not store plaintext vault data on disk.
- Do not weaken Argon2id or AES-GCM defaults without a clear reason.
- Continue zeroing derived keys after use where practical.
- Prefer explicit errors that do not reveal whether a vault path, password, or payload detail is sensitive.

## Current Limitations

The terminal UI can open existing `.kpass` files and manage entries, but it does not currently create the first vault file. If implementing vault creation, add tests for the creation flow and document the command in `README.md`.
