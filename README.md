<!-- mcp-name: io.github.RIAEvangelist/roshi-google-messages-mcp -->

<p align="center">
  <a href="https://riaevangelist.github.io/roshi-google-messages-mcp/">
    <img src="assets/roshi-google-messages-mcp-header.png" alt="Roshi's Google Messages MCP — Local-First SMS, MMS & RCS with Friends of the Temple" width="100%">
  </a>
</p>

<h1 align="center">Roshi's Google Messages MCP</h1>

<p align="center">
  <strong>Local-first SMS, MMS &amp; RCS for Google Messages (<code>messages.google.com/web</code>).</strong><br>
  Warm lantern light across every text thread: pair, sync, import Android SMS backups, search with FTS5, redact 2FA OTPs under a CLI lock, export MMS photo galleries, automate watch triggers, and send SMS/MMS messages with friends of the temple.
</p>

<p align="center">
  <a href="https://riaevangelist.github.io/roshi-google-messages-mcp/"><strong>Documentation Site</strong></a> &middot;
  <a href="https://riaevangelist.github.io/roshi-google-messages-mcp/workflows.html"><strong>Temple Friends Workflows</strong></a> &middot;
  <a href="https://riaevangelist.github.io/roshi-google-messages-mcp/tools.html"><strong>26 MCP Tools Reference</strong></a> &middot;
  <a href="https://github.com/RIAEvangelist/roshi-google-messages-mcp"><strong>GitHub Repository</strong></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.3.3-1A73E8" alt="Version 0.3.3">
  <img src="https://img.shields.io/badge/python-%3E%3D3.10-4FC3F7?logo=python&logoColor=white" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/MCP-2.x%20stdio%20%2B%20HTTP-4FC3F7" alt="MCP 2.x stdio + HTTP">
  <img src="https://img.shields.io/badge/Hermes%20%7C%20Antigravity%20%7C%20Claude%20%7C%20Codex%20%7C%20VS%20Code-plugin-1A73E8" alt="Multi-AI Plugin">
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-3A76F0" alt="Cross-platform">
  <img src="https://img.shields.io/badge/license-MIT-F5A623" alt="MIT License">
  <a href="https://pypi.org/project/roshi-google-messages-mcp/"><img src="https://img.shields.io/pypi/v/roshi-google-messages-mcp?color=00897B&label=PyPI" alt="PyPI"></a>
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.RIAEvangelist/roshi-google-messages-mcp"><img src="https://img.shields.io/badge/MCP%20Registry-listed-38bdf8" alt="Official MCP Registry"></a>
</p>

<p align="center">
  <strong>Directories &amp; Registries:</strong>
  <a href="https://pypi.org/project/roshi-google-messages-mcp/"><strong>PyPI</strong></a> &middot;
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.RIAEvangelist/roshi-google-messages-mcp"><strong>Official MCP Registry</strong></a> &middot;
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-google-messages-mcp"><strong>Glama Directory</strong></a>
</p>

<p align="center">
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-google-messages-mcp">
    <img width="380" height="200" src="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-google-messages-mcp/badge" alt="Roshi's Google Messages MCP on Glama" />
  </a>
</p>

> **100% Local-First Software:** Installed and run locally on **your own machine, device, or private server** — never a cloud SaaS. All data, vaults, and credentials remain on hardware you control (defaults to `local_only`; optional Bearer-authenticated Intranet/LAN hosting is opt-in).

---

## Sending SMS & MMS with Friends of the Temple

> *"A short text from the veranda — a photo of evening tea, a reminder for morning sitting — carries the warmth of the temple across any valley, and deserves a local archive you actually own."*

**Roshi's Google Messages MCP** (`roshi-google-messages-mcp`) completes the Roshi local-first messaging suite alongside **[Roshi's Signal MCP](https://github.com/RIAEvangelist/roshi-signal-mcp)** and **[Roshi's Google Chat MCP](https://github.com/RIAEvangelist/roshi-google-chat-mcp)** — bringing full local search, archival, privacy lock, and safeguarded automation to **SMS, MMS, and RCS** via **`messages.google.com/web`**:

- **Flexible Local-First Connection & Import Paths**:
  1. **`web` (Live `messages.google.com/web` Pairing)**: Launches an isolated Chrome/Edge profile at `~/.roshi-google-messages-mcp/accounts/<alias>/browser_profile`. Works with **Google Account pairing** (emoji tap on Android), **QR Code device pairing**, and **Google Fi Sync** (`mode="fi"`), automatically clicking `"Use here"` if another tab previously held the lock.
  2. **Native Android SMS Backup & Restore XML Importer (`import_sms_backup`)**: Stream-parses `sms-*.xml` backups — decoding `<sms>` and `<mms>` (including Base64-encoded MMS images, videos, audio, vCards, and group MMS participants) straight into your searchable SHA-256 vault.
  3. **Takeout / JSON / CSV Importer + Optional Read-Only ADB Sync**: Ingest Google Takeout/JSON/CSV archives or pull SMS read-only over USB/wireless `adb`.
- **SHA-256 SQLite FTS5 Vault + Non-Destructive Edit & Delete Shield**:
  - Stores conversations, contacts, SMS/MMS/RCS messages, reactions, and SHA-256 hashed MMS media in `~/RoshiGoogleMessages/vault.db`.
  - Preserves `original_text` + `edit_history` for edited RCS messages and stamps `deleted_remotely_at` without ever erasing local copies.
  - Smart phone-number resolution (`+15551234567`, `(555) 123-4567`, or contact name) plus `±N` search context and inclusive `until` dates.
- **Tamper-Resistant Privacy Lock + Built-In 2FA `otp` Redaction**:
  - Ignore lists (`accounts`, `conversations`, `contacts`, `keywords`, `regexes`) with phone-number-aware matching.
  - Redaction presets including **`otp`** (automatically masks SMS login/2FA verification codes so AI agents never read your security codes!), plus `ssn`, Luhn-validated `credit_card`, `email`, `phone`, `secrets`, `bank_account`, and `ipv4`.
  - Anti-oracle search re-verifies every query post-redaction; lock it from your terminal with `.\gmessages-tool.ps1 policy lock`.
- **Declarative Watch Triggers, Scheduled SMS/MMS Outbox & Resumable Galleries**:
  - Watch for `message_added`, `message_edited`, `message_deleted`, or `mms_received` -> `reply`, `react`, `sync`, `export`, `webhook`, `antigravity_task`, or `command` with redacted `GMESSAGES_*` env vars.
  - Queue future SMS/MMS texts (with photo attachments) in a local scheduled outbox and export crash-safe JSON, Markdown, and searchable HTML galleries (`~/GoogleMessagesExports/`).

<p align="center">
  <img src="assets/roshi-temple-friends-messages.png" alt="Roshi sending SMS and MMS messages with friends of the temple on the evening veranda" width="100%">
</p>

---

## Install in Seconds

### Google Antigravity (one command)

```bash
agy plugin install RIAEvangelist/roshi-google-messages-mcp
```

Installs **all 26 MCP tools**, the **`roshi-google-messages-mcp` skill**, and **bundled safety rules**, bootstrapping an isolated Python environment automatically via [`bootstrap_mcp.py`](./bootstrap_mcp.py).

### Windows / macOS / Linux (local clone)

```powershell
# Windows (PowerShell)
git clone https://github.com/RIAEvangelist/roshi-google-messages-mcp.git
cd roshi-google-messages-mcp
.\setup.ps1 -InstallPlugin
```

```bash
# macOS / Linux
git clone https://github.com/RIAEvangelist/roshi-google-messages-mcp.git
cd roshi-google-messages-mcp
./setup.sh --install-plugin
```

---

## Works with Every Major AI Client

| AI Client / Environment | Integration | Setup |
| --- | --- | --- |
| **Google Antigravity** (App, CLI, IDE) | Native Plugin (MCP + Skill + Rules) | `agy plugin install RIAEvangelist/roshi-google-messages-mcp` |
| **Nous Research Hermes / OpenClaw / goose** | Standard MCP 2.x stdio + full CLI parity | `command: "python"`, `args: ["bootstrap_mcp.py"]` or `roshi-gmessages-cli` |
| **Claude Code & Claude Desktop** | Native Plugin (`.claude-plugin/`) or `uvx` | `claude mcp add roshi-google-messages-mcp -- uvx roshi-google-messages-mcp` |
| **OpenAI Codex** (CLI & App) | Native Plugin (`.codex-plugin/`) or `uvx` | Add `[mcp_servers.roshi-google-messages-mcp]` to `~/.codex/config.toml` |
| **VS Code / GitHub Copilot / Cursor / Windsurf / Zed** | `.vscode/mcp.json` or MCP 2.x stdio server | `command: "uvx"`, `args: ["roshi-google-messages-mcp"]` |
| **Docker / Glama** | Containerized MCP stdio image | `docker build -t roshi-google-messages-mcp .` |
| **Standalone CLI (No AI required)** | Cross-host PowerShell / Python CLI | `.\gmessages-tool.ps1 <cmd>` or `roshi-gmessages-cli <cmd>` |

---

## Multi-Account Management & Env Selection

Pair multiple phones/accounts (personal, work, Google Fi, offline XML archives) and address any of them by **alias, email, phone label, or custom label** (case-insensitive):

- **MCP tools**: `manage_accounts` (and backwards-compatible `list_accounts`) support `action="list"`, `"set_default"`, `"add_label"`, `"remove_label"`, and `"remove"`, returning `labels` and `is_default` on every account.
- **Environment selection**: Set `ROSHI_ACCOUNT=<alias-or-label>` or `AGY_ACCOUNT=<alias-or-label>` (takes precedence over the saved default when `account` is omitted; works identically across Hermes, Claude Code, Codex, Antigravity, goose, VS Code, and CLI scripts).
- **CLI parity**: `roshi-gmessages-cli accounts list | default <account> | label <account> <label> | unlabel <account> <label> | remove <account>`.

---

## MCP Tool Surface (26 Tools)

| Category | Tools |
| --- | --- |
| **Diagnostics & Multi-Account Pairing** | `messages_doctor`, `connect_account`, `list_accounts`, `manage_accounts` |
| **Conversations, Contacts, Search & Digest** | `list_conversations`, `get_conversation`, `get_messages`, `search_messages`, `get_unread_digest`, `list_contacts`, `extract_attachment` |
| **Vault Sync, XML/Takeout Import & Export** | `sync_conversations`, `import_sms_backup`, `import_takeout`, `export_conversation`, `resume_export` |
| **Safeguarded SMS/MMS/RCS Send & Actions** | `send_message`, `manage_reaction`, `manage_conversation` |
| **Lockable Privacy Policy & OTP Redaction** | `get_privacy_policy`, `manage_ignore_list`, `manage_redaction_rules`, `test_redaction` |
| **Watch Automation & Scheduled Outbox** | `manage_watch_rules`, `manage_messages_watcher`, `manage_scheduled_messages` |

---

## Standalone CLI Quick Reference

```powershell
# Diagnostics, pairing & unified multi-account management (works identically via roshi-gmessages-cli)
.\gmessages-tool.ps1 doctor
.\gmessages-tool.ps1 auth login --alias personal --mode web
.\gmessages-tool.ps1 accounts list
.\gmessages-tool.ps1 accounts label personal work
.\gmessages-tool.ps1 accounts default work
.\gmessages-tool.ps1 accounts unlabel personal work
.\gmessages-tool.ps1 accounts remove old_phone
# Or select an account per-shell/per-command with ROSHI_ACCOUNT or AGY_ACCOUNT:
$env:ROSHI_ACCOUNT = "work"; .\gmessages-tool.ps1 conversations

# Sync, import Android SMS Backup XML, search with ±2 context, and export HTML gallery
.\gmessages-tool.ps1 sync --all
.\gmessages-tool.ps1 import-sms-backup "C:\Backups\sms-2026.xml" --account phone_archive
.\gmessages-tool.ps1 search "evening tea" --protocol MMS --context 2
.\gmessages-tool.ps1 digest --since 24h
.\gmessages-tool.ps1 export "Brother Kenji" --output "$HOME\GoogleMessagesExports\Brother_Kenji"
.\gmessages-tool.ps1 resume-export "$HOME\GoogleMessagesExports\Brother_Kenji" --expand-until-to-now

# Safeguarded SMS/MMS send, 2FA OTP redaction lock & watcher daemon
.\gmessages-tool.ps1 send "+15552345678" "Tea on the veranda at 7!" --attach "C:\Photos\tea.jpg"
.\gmessages-tool.ps1 policy preset-on otp
.\gmessages-tool.ps1 policy ignore-add contacts "+15559990000"
.\gmessages-tool.ps1 policy lock
.\gmessages-tool.ps1 watch daemon --interval 20
```

---

## Security & Trust Boundary

- **Zero credential leakage**: Browser profiles and session cookies stay private inside `~/.roshi-google-messages-mcp/` (`0600` on POSIX) and are never returned in tool outputs.
- **Safeguarded mutations**: `send_message`, `manage_reaction`, and `manage_conversation` default to `dry_run=True`.
- **SMS 2FA / OTP protection & CLI lock**: Enable the `otp` preset and run `.\gmessages-tool.ps1 policy lock` so AI agents can never read one-time login codes or weaken privacy rules.
- **Non-destructive chain-of-custody**: Local vaults (`~/RoshiGoogleMessages/`) and exports (`~/GoogleMessagesExports/`) live outside repositories and preserve edited and remotely deleted messages untouched.

## Verification

```powershell
python -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](./LICENSE).

<!-- ROSHI-ECOSYSTEM-INTEGRATION -->
<!-- ROSHI-AGENT-BOARD-HERMES-V2 -->
## Roshi & TWiN Local MCP Ecosystem (`https://roshi.messages.local`)

- **First-Class Open-Source & Local AI Support:** Works out of the box with **Hermes**, **OpenClaw**, **goose**, **Cline**, **Continue**, **VS Code / GitHub Copilot**, **Ollama / local open-source stacks**, **Antigravity**, **Codex**, and **Claude Code** via standard `stdio` MCP (`bootstrap_mcp.py`) with zero vendor lock-in.
- **Canonical Local Hostname:** `https://roshi.messages.local` (`roshi.messages.local`)
- **Server Manager Preference (`roshi-server-manager-mcp`):** Automatically detects and registers with `https://roshi.servers.local` whenever installed, and proceeds gracefully standalone if you opt not to install it.
- **Agent Board Preference (`roshi-agent-board-mcp`):** Prefers `https://roshi.board.local` (plus optional Git-backed sync boards) for all inter-task, inter-project, inter-agent, inter-system, and cross-machine/team communication, notifications, handoffs, and resource locks.
- **Preferred Sibling Roshi MCPs:** `roshi-server-manager-mcp` (`https://roshi.servers.local`), `roshi-speech-mcp` (`https://roshi.speech.local`), `roshi-agent-board-mcp` (`https://roshi.board.local`)

### Multi-Host Install (Hermes · VS Code / GitHub Copilot · OpenClaw · goose · Antigravity · Codex · Claude Code)

- **Nous Research Hermes Agent** (`config.yaml`):
  ```yaml
  mcp_servers:
    roshi-google-messages-mcp:
      command: python
      args: ["bootstrap_mcp.py"]
  ```
- **VS Code / GitHub Copilot** (`.vscode/mcp.json` included in this repo):
  ```json
  {
    "servers": {
      "roshi-google-messages-mcp": {
        "type": "stdio",
        "command": "python",
        "args": ["bootstrap_mcp.py"]
      }
    }
  }
  ```
- **Official MCP Registry / GitHub MCP Registry / PyPI:** `io.github.RIAEvangelist/roshi-google-messages-mcp` (`pip install roshi-google-messages-mcp`)

### Local-Only / Intranet (LAN) Hosting & Sanctuary Status Dashboard (`https://roshi.messages.local/`)

- **Local-Only by Default:** Runs over `stdio` MCP by default with hosting locked strictly to `local_only` (`127.0.0.1`).
- **Sanctuary Status & Hosting Dashboard:** Visit `https://roshi.messages.local/` (or manage from [Roshi Server Manager](https://roshi.servers.local/)) to view safe account/privacy/vault readiness, toggle **Local Only / Intranet (LAN)** access, reveal/rotate the Bearer token (`rsh_...`, local loopback reveal only), and view multi-device connect instructions.
- **MCP Tool:** `manage_hosting(action="status"|"enable_intranet"|"disable_intranet"|"start"|"stop"|"rotate_token", require_auth=True)`
- **CLI Commands:**
  ```bash
  roshi-gmessages-cli hosting status
  roshi-gmessages-cli hosting start
  roshi-gmessages-cli hosting enable-intranet
  roshi-gmessages-cli hosting disable-intranet
  roshi-gmessages-cli hosting rotate-token
  roshi-gmessages-cli hosting serve --mcp-http   # optional Streamable HTTP MCP (/mcp) for LAN clients
  ```
- **Security:** Enabling `intranet` mode auto-generates a `rsh_...` Bearer token stored privately in `~/.roshi-google-messages-mcp/hosting.json` (`0600` on POSIX), requires `Authorization: Bearer <token>` on all non-loopback `/api/v1/hosting` requests, never leaks raw tokens in status outputs, and syncs exposure with `https://roshi.servers.local/`.

---

## Accessibility & Internationalization (WAI-ARIA 1.2 + 10 Locales)

Both the documentation site ([`site/app.js`](site/app.js)) and the Sanctuary Status / Intranet sign-in UI ([`gmessages_mcp/hosting.py`](gmessages_mcp/hosting.py), [`gmessages_mcp/lan_share.py`](gmessages_mcp/lan_share.py)) support standards-based accessibility and browser locale detection:

- **WAI-ARIA 1.2 & Keyboard Ergonomics:** Semantic landmarks, skip-to-content navigation, accessible status announcements/labels, and keyboard focus flows.
- **10 Languages with RTL Support (`Intl.Locale`):** Browser auto-detection and switcher support for `en`, `es`, `fr`, `de`, `pt`, `ar` (RTL `dir="rtl"`), `zh`, `ja`, `hi`, and `vi`.

---

## The Wizard Nexus & Roshi Ecosystem

**Roshi's Google Messages MCP** is built by **RIAEvangelist (Roshi)** as part of **The Wizard Nexus (TWiN)** local-first AI & litigation transparency ecosystem:

- **The Wizard Nexus:** [https://thewizardnexus.com/](https://thewizardnexus.com/) · **Technology & Architecture:** [https://thewizardnexus.com/technology.html](https://thewizardnexus.com/technology.html)
- **Roshi MCP Environment & Storefront:** [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/)
- **Companion TWiN Platforms:** **Redress** ([https://redress.thewizardnexus.com/](https://redress.thewizardnexus.com/)) · **Sentinel** ([https://sentinel.thewizardnexus.com/](https://sentinel.thewizardnexus.com/)) · **PreCrisis** ([https://precrisis.ai/](https://precrisis.ai/))
- **Documentation Site:** [https://riaevangelist.github.io/roshi-google-messages-mcp/](https://riaevangelist.github.io/roshi-google-messages-mcp/)

## License

MIT © 2026 RIAEvangelist (Roshi) — see [LICENSE](LICENSE). Commercial storefront & ecosystem information: [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/).
