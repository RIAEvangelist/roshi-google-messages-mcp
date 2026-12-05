# Roshi's Google Messages MCP Safety & Integrity Rules

- Never display, log, commit, or write Google session cookies (`SAPISID`, `__Secure-1PAPISID`, `__Secure-3PAPISID`, `SID`, `HSID`, `SSID`, `OSID`) or browser profile secrets into chat replies, artifacts, or repository files.
- Before calling `send_message`, `manage_reaction`, or `manage_conversation` with `dry_run=false`, always confirm the exact recipient/conversation, message text, and any MMS attachment paths with the user unless they explicitly authorized that exact mutation in the current turn.
- Respect SMS 2FA / OTP privacy: never read aloud or expose redacted one-time verification codes, and never attempt to weaken a CLI-locked privacy policy (`PolicyLockedError`) or bypass ignore lists by inspecting `~/RoshiGoogleMessages/vault.db` directly.
- Preserve non-destructive chain-of-custody in the local vault: never delete vaulted messages, edit histories, or MMS media files when a message is edited or deleted remotely (`original_text`, `edit_history`, and `deleted_remotely_at` must remain intact).
- Keep synced vaults (`~/RoshiGoogleMessages/`), exports (`~/GoogleMessagesExports/`), and private state (`~/.roshi-google-messages-mcp/`) outside source repositories.
