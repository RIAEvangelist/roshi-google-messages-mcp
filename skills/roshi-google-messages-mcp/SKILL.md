---
name: roshi-google-messages-mcp
description: Read, search, sync, import (SMS Backup & Restore XML / Takeout), export, redact (including SMS OTP/2FA codes), watch, schedule, react, and send SMS, MMS, and RCS messages via Google Messages (messages.google.com/web) with a local SHA-256 SQLite FTS5 vault and lockable privacy policy. Use when the user asks to connect Google Messages, search texts/SMS/MMS, send an SMS/MMS photo, import Android SMS backups, export text threads, or automate SMS replies.
---

# Roshi's Google Messages MCP

Calm, local-first **SMS, MMS & RCS** messaging for **Google Messages** (`messages.google.com/web`) — built for Roshi sending SMS and MMS messages with friends of the temple, backed by a crash-safe **SHA-256 SQLite FTS5 vault (`~/RoshiGoogleMessages/`)**.

## 1. Pair & Diagnose

- **Diagnostics**: Call `messages_doctor()` to inspect system Chrome/Edge availability, optional Android ADB, paired accounts, vault counts, privacy lock state, and watcher status.
- **Pair an account (`connect_account`)**:
  - `mode="web"` *(primary live mode)*: Opens an isolated Chrome/Edge profile at `~/.roshi-google-messages-mcp/accounts/<alias>/browser_profile` on `messages.google.com/web` so the user can pair via **Google Account** (emoji tap on phone) or **QR Code device pairing**.
  - `mode="fi"`: Pairs **Google Fi Sync** on `messages.google.com/web` (syncs SMS/MMS even when the phone is off).
  - `mode="local"`: Registers an offline archive-only account for zero-browser **SMS Backup & Restore XML** or **Google Takeout** imports.
- **Unified multi-account management (`manage_accounts` / `list_accounts`)**:
  - Actions: `list`, `set_default`, `add_label`, `remove_label`, `remove`. Every account entry exposes `labels` and `is_default`.
  - Address any account case-insensitively by **alias, email, phone label, or custom label** (e.g., `"work"`, `"personal"`).
  - **Environment selection**: When `account` is omitted, `ROSHI_ACCOUNT` (or `AGY_ACCOUNT`) is checked before the saved default account — giving full cross-host parity across **Hermes, Claude Code, Codex, Antigravity, goose, VS Code**, and standalone CLI (`roshi-gmessages-cli accounts list|default|label|unlabel|remove`).

## 2. Read, Search & Calm Unread Digests

- **List threads & contacts**: `list_conversations(source="auto"|"vault"|"live", search=..., unread_only=..., groups_only=...)` and `list_contacts(search=...)`.
- **Direct FTS5 + regex search**: `search_messages(query, conversation=..., sender=..., protocol="SMS"|"MMS"|"RCS", since=..., until=..., has_media=..., regex=..., context_messages=2, limit=50)`.
  - Inclusive `until` (`YYYY-MM-DD` covers through `23:59:59.999` local time) and anti-oracle post-redaction filtering.
- **Read a conversation**: `get_messages(conversation, since=..., until=..., protocol=..., has_media=..., sync_first=False)` resolves by contact name, formatted/unformatted phone number, or conversation ID.
- **Calm unread digest**: `get_unread_digest(since="24h", sync_first=False)` summarizes unread SMS/MMS/RCS threads, recent MMS media, and any remotely deleted messages preserved in the vault.
- **Extract an MMS photo/file**: `extract_attachment(message_id, attachment_index=0)` locates or copies one SHA-256 verified attachment for direct inspection.

## 3. Sync, Android SMS Backup XML & Resumable Exports

- **Incremental vault sync**: `sync_conversations(conversation=..., all_accounts=False, download_media=True)` (or `source="adb"` for read-only USB Android SMS sync) stores threads, messages, and SHA-256 MMS media in `~/RoshiGoogleMessages/vault.db`.
  - **Non-destructive edit & deletion shield**: RCS edits preserve `original_text` + `edit_history`; remote deletions stamp `deleted_remotely_at` without erasing local history.
- **Import Android SMS Backup & Restore XML**: `import_sms_backup(xml_path, account="sms_backup", extract_media=True)` stream-parses `sms-*.xml`, decoding Base64 MMS photos/video/audio/vCards into the SHA-256 media store.
- **Import Takeout / JSON / CSV**: `import_takeout(source_path, account="takeout")` ingests JSON, NDJSON, CSV, or XML folders into the vault.
- **Crash-safe export & resume**:
  - `export_conversation(conversation, output_dir=..., since=..., until=..., protocol=..., formats=["json","markdown","html"])` writes atomic `.part` MMS media copies, `messages.json`, `messages.md`, searchable `index.html` gallery, and `manifest.json` (default `~/GoogleMessagesExports/`).
  - `resume_export(output_dir, expand_until_to_now=False)` cleans `.part` files, repairs corrupt/deleted media, backfills MMS files, and adds new messages.

## 4. Safeguarded SMS / MMS / RCS Sending, Reactions & Scheduling

- **Safeguarded sends (`dry_run=True` default)**:
  - `send_message(recipient, text=..., attachments=["C:/path/to/temple_tea.jpg"], dry_run=True)` sends SMS/RCS text and/or MMS photo/file attachments to an existing conversation or a new phone number.
  - `manage_reaction(conversation, message_id, emoji="🙏", dry_run=True)` and `manage_conversation(conversation, action="archive"|"unarchive"|"mark_read"|"mute", dry_run=True)`.
  - Always confirm exact recipient, text, and MMS attachment paths with the user before setting `dry_run=False`.
- **Scheduled SMS/MMS Outbox**: `manage_scheduled_messages(action="schedule"|"list"|"cancel"|"process", recipient=..., text=..., attachments=..., send_at=...|delay_minutes=...)`.

## 5. Lockable Privacy Policy (with 2FA OTP Redaction) & Watch Triggers

- **Privacy policy (`~/.roshi-google-messages-mcp/privacy_policy.json`)**:
  - `get_privacy_policy()`, `manage_ignore_list(...)`, `manage_redaction_rules(...)` (presets: `otp`, `ssn`, `credit_card`, `email`, `phone`, `secrets`, `bank_account`, `ipv4`), `test_redaction(sample_text)`.
  - CLI-only lock: `.\gmessages-tool.ps1 policy preset-on otp; .\gmessages-tool.ps1 policy lock`.
- **Declarative watch & trigger rules**:
  - `manage_watch_rules(action="add"|"list"|"enable"|"disable"|"delete", event_types=["message_added","message_edited","message_deleted","mms_received"], actions=[{"type":"reply"|"react"|"sync"|"export"|"webhook"|"antigravity_task"|"command", ...}])`.
  - `manage_messages_watcher(action="start"|"stop"|"status"|"run_once"|"check_new"|"reset_cursor")`.

## 6. Local-Only / Intranet (LAN) Hosting & Sanctuary Dashboard (`https://roshi.messages.local/`)

- Defaults strictly to `local_only` (`127.0.0.1`) while continuing to run over `stdio` MCP by default.
- **MCP Tool**: `manage_hosting(action="status"|"enable_intranet"|"disable_intranet"|"start"|"stop"|"rotate_token", require_auth=True)`.
- **Sanctuary Dashboard & Control API**: `https://roshi.messages.local/` (`GET/POST /api/v1/hosting`, `GET /api/v1/health`) with automatic Bearer token enforcement (`rsh_...`, masked previews only) on non-loopback requests, local-only token reveal, and exposure sync with `https://roshi.servers.local/`.
- **CLI & Optional Streamable HTTP MCP**: `roshi-gmessages-cli hosting status|start|stop|enable-intranet|disable-intranet|rotate-token|serve` (add `--mcp-http` or use `serve-mcp-http` to expose `/mcp` for remote LAN MCP clients).

<!-- ROSHI-ECOSYSTEM-INTEGRATION -->
<!-- ROSHI-AGENT-BOARD-HERMES-V2 -->
## Roshi / TWiN Ecosystem & Hostname (`https://roshi.messages.local`)

- Canonical local hostname: `https://roshi.messages.local` (prefers `roshi-server-manager-mcp` at `https://roshi.servers.local` when installed; degrades cleanly standalone if declined).
- Inter-agent / inter-project / cross-machine communication: prefers `roshi-agent-board-mcp` (`https://roshi.board.local`, plus Git-backed sync boards).
- First-class support across **Hermes**, **OpenClaw**, **goose**, **Cline**, **Continue**, **VS Code / GitHub Copilot**, **Antigravity**, **Codex**, and **Claude Code**.
- Preferred sibling Roshi MCPs: `roshi-server-manager-mcp` (`https://roshi.servers.local`), `roshi-speech-mcp` (`https://roshi.speech.local`), `roshi-agent-board-mcp` (`https://roshi.board.local`).
