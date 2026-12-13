# Vault golden fixtures

Made by the built-in vault code (core/src/vault) at commit 78df639, before the vault
moved into a plugin (docs/VAULT-PLUGIN-DESIGN.md 6). The vault plugin must open them
byte-for-byte. Generator: `gen_golden_fixtures` in core/src/vault/tests.rs
(`VAULT_GOLDEN_REGEN=1 cargo test -p commander_core gen_golden_fixtures -- --ignored`); checker:
`golden_fixtures_open`. All secrets here are fake test values.

- `golden.cvault/`: passphrase-only vault (no TPM), passphrase `golden-fixture-passphrase`.
- `recovery-key.txt`: its recovery key.
- `golden.cvbak`: encrypted backup of it, backup password `golden-fixture-backup-password`.
- `expected/`: the plaintext of every file.
- Argon2id: m = 65536 KiB, t = 1, p = 1 (the least a release build accepts).

Folders: `docs`, `docs/nested`.

Files (vault path = `expected/` path):
- `empty.txt` (0 bytes)
- `hello.txt` (29 bytes)
- `big.bin` (143417 bytes)
- `docs/nested/note.txt` (19 bytes)
- `Ünïcödé 日本 файл.txt` (19 bytes)
