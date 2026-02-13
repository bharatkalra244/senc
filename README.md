# senc

**senc** (secure encrypt) is a hybrid encryption CLI written in Go.

It securely encrypts large files by:

- Generating a random symmetric key
- Encrypting the file using symmetric encryption
- Encrypting the symmetric key using asymmetric encryption
- Bundling both into a single output file

Decryption reverses the process using the private key.

---

## Features

- Hybrid encryption (AES-256-GCM + RSA-OAEP)
- Works with large files
- Pluggable cipher architecture
- Cobra-based CLI
- Simple bundled file format
- Cross-platform Go binary

---

## Architecture

`senc` uses:

- **Symmetric encryption** → AES-256-GCM  
- **Asymmetric encryption** → RSA-OAEP (SHA-256)