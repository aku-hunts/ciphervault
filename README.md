# CipherVault

A local-first desktop browser interface and command-line tool for encrypting and recovering files and project folders.

## Features

- Encrypt and decrypt `.cvault` packages with authenticated streaming encryption.
- Protect files with Argon2id key derivation and XChaCha20-Poly1305 secretstream via libsodium.
- Generate random passwords locally in the browser.
- Review selected files, filter large selections, and choose a security profile.
- Recover files only after the full package is verified; existing files are never overwritten.
- Runs a local web server bound to `127.0.0.1`; no account or network service is used by the app.

## Requirements

Python 3.10 or later and either PyNaCl or a system libsodium installation. To install PyNaCl:

```powershell
py -m pip install pynacl
```

## Run the app

```powershell
py ciphervault.py
```

The app opens in your browser. It supports dropping files and folders, or selecting them with the file and folder buttons. The generated `.cvault` package is saved to the chosen local folder.

## Command line

```powershell
py ciphervault.py enc PATH... [-o output.cvault] [--profile standard]
py ciphervault.py dec PACKAGE.cvault [-d destination]
py ciphervault.py info PACKAGE.cvault
py ciphervault.py selftest
```

Available profiles are `constrained`, `standard`, and `maximum`. The standard profile is the default.

## Security notes

This software has not been independently audited. Keep a separate copy of every password: CipherVault cannot recover a lost password. Encryption protects data at rest; it cannot protect an unlocked computer from malware or a keylogger. Python cannot reliably erase secrets from memory. Read the in-app Security section before relying on the tool for sensitive data.

