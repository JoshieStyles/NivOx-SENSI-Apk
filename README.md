# NVX CRACKED SENSI Android wrapper

Clean Android WebView wrapper for the existing website:
https://joshiestylesx-1.onrender.com

## Build
GitHub Actions runs on pushes to `main` or manually from Actions.
The workflow uploads a **debug APK** as an artifact.

## Important
- This project does not replace or modify the website, backend, database, or activation-key system.
- The debug APK is for installation/testing only, not a protected production release.
- Before public distribution, configure a private release keystore in GitHub Actions secrets and add server-side integrity/version enforcement where appropriate.
- Never commit keystore files or passwords.
