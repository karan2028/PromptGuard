# File inventory

## Modified from the supplied archive
- `app.py`: add hosted demo login and origin/rate/session hardening; integrate input and output checks; add document, trust, sandbox action, test and analytics endpoints; retain original provider integrations and reports.
- `templates/index.html`: retain existing pages and navigation, add new workflows, analytics, status explanations and dark-theme stylesheet references.
- `requirements.txt`: add document parsing and hosted server dependencies.
- `README.md`: replace outdated usage and limitation details with upgrade, demo, deployment and test instructions.

## New
- `layered_detection.py`: normalization, decoding, contextual/source indicators around the original detector.
- `security.py`: bounded upload validation, isolated parser invocation and output scanning.
- `document_worker.py`: short-lived PDF/DOCX extraction process.
- `static/security.css`: dashboard theme and new view layout.
- `static/security.js`: controls, safe DOM rendering, API calls, charts and filtering.
- `test_security.py`: added regression/security tests.
- `requirements-dev.txt`: test dependencies.
- `CHANGES.md`: this inventory.

## Preserved unchanged
- `detector.py`, `test_app.py`, `run.sh`, `run.bat`.

Database: none; no migrations. New event and sandbox data remain in the existing process-local session model.

## Interface refresh (previous version; superseded by account update below)
- Redesigned the workspace with a responsive sidebar and refreshed colors.
- Removed the Security Settings, Attack types, How it works and Security guide tabs and their panels. The provider connection remains accessible from the header.
- Added a sign-in screen, local demo entry, optional local shared-password protection and sign-out that clears session data. Hosted mode continues to require the deployment password. Local demo mode is not authentication; see README.
- Updated navigation and login tests. No named accounts or production identity system were added.

## Account and chat fixes
- Replaced demo entry with SQLite-backed username/password registration and sign-in; passwords are stored as scrypt hashes. Hosted registration requires the configured deployment password.
- Login sessions are required for the workspace and APIs. Signing out invalidates the session and clears its in-memory data.
- Fixed output false positives: instruction-like answers are no longer blocked by the prompt-injection classifier; exact secrets and credential-like patterns are still redacted. Input screening remains enabled.
- Read README for persistence, deployment and security limitations.

## Persistent chat history
- Chat attempts, responses and blocked messages are stored by account in SQLite and restored after sign-in or restart.
- New chat starts a fresh context without deleting older conversations; Show all history displays them. Provider credentials and reports remain session-only.
- See README for plaintext storage, backups, persistent hosting and the inability to recover chats already lost.
