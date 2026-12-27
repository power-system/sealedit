# sealedit

Transparent file encryption with external editor integration.

## Usage

```sh
# Initialize once: creates config.json (with default_editor) and keystore.bin
# in the OS config directory / sealedit.
sealedit init

# Edit an encrypted file (or create it if it does not exist): password is
# prompted without terminal echo, and the editor comes from config.json's
# default_editor (falling back to SEALEDIT_EDITOR, VISUAL, or EDITOR).
sealedit edit secret.sedit

# Override the configured editor for one edit.
sealedit edit secret.sedit --editor "vim -u NONE"
```

`edit` loads the keystore and seed tree from `config.json`, unlocks the root
key, decrypts into a memfd-backed carrier for the external editor, then
re-encrypts with a fresh nonce and incremented generation. The editor process
never sees key material.
