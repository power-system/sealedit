# sealedit

Transparent file encryption with external editor integration.

## Usage

```sh
# Password is read from stdin; editor comes from SEALEDIT_EDITOR, VISUAL, or EDITOR.
printf '%s\n' 'your-password' | sealedit edit secret.sedit --keystore keystore.bin

# Or pass a password file and an explicit terminal editor.
sealedit edit secret.sedit --keystore keystore.bin \
  --password-file password.txt --editor "vim -u NONE"
```

`edit` unlocks the root key from the keystore, decrypts into a memfd-backed carrier
for the external editor, then re-encrypts with a fresh nonce and incremented
generation. The editor process never sees key material.
