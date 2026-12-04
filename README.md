# tateb.online files

File sharing for tatedb.xyz. Files are uploaded from the admin panel at https://tatedb.xyz/admin and shared with links like `https://tateb.online/f/<id>`.

- `data/<id>/meta.json` and `data/<id>/0`, `1`, ... hold each file in 2 MiB parts.
- Files with a password are encrypted in the uploader's browser with AES-256-GCM (key from the password with PBKDF2-SHA256, 600,000 rounds). This repo is public, so it only ever holds the encrypted bytes. The name of a protected file is encrypted too.
- `f.html` is the download page. It asks for the password and decrypts in the visitor's browser.
- `files-crypto.js` must stay identical to `forum/files-crypto.js` in the adcap repo.

The private list of files (names, sizes and who uploaded them) is kept in the tatedb.xyz Neon database.
