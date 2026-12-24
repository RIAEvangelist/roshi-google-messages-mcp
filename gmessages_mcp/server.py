"""Roshi's Google Messages MCP — Antigravity / MCP 2.x Server.

Local-first SMS, MMS & RCS MCP server for Roshi and friends of the temple:
- Multi-account Google Messages for Web (`messages.google.com/web` — Google Account pairing,
  QR Code device pairing, Google Fi sync) plus offline archive-only accounts
- Local SHA-256 SQLite FTS5 vault (`~/RoshiGoogleMessages/vault.db`) with non-destructive
  edit tracking and remote deletion shield
- Native Android SMS Backup & Restore XML (`sms-*.xml`) + Google Takeout / JSON / CSV importers
- Direct FTS5 + regex search with inclusive date ranges, ±N context, protocol filtering, and
  anti-oracle privacy enforcement (including 2FA `otp` code redaction!)
- Crash-safe atomic exports (messages.json, messages.md, searchable HTML gallery) + resume
- Safeguarded SMS/MMS/RCS sending (`dry_run=True` default), RCS reactions, thread actions,
  declarative watch triggers, and local scheduled SMS/MMS outbox
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from . import __version__
from .auth import (
    AccountStore,
    browser_login_google_messages,
    detect_adb_binary,
    detect_installed_browsers,
    detect_system_browser_channel,
    get_preferred_browser,
    register_local_account,
)
from .client import GoogleMessagesClient
from .crypto import active_crypto_backend
from .desktop_app import open_dashboard_window
from .exporter import export_conversation as run_export_conversation
from .exporter import resume_export as run_resume_export
from .hosting import get_hosting_manager
from .policy import PrivacyPolicy
from .vault import MessagesVault
from .watcher import MessagesWatchEngine

policy = PrivacyPolicy()
store = AccountStore()
vault = MessagesVault(policy=policy)
client = GoogleMessagesClient(store=store, policy=policy, vault=vault)
watcher = MessagesWatchEngine(client=client, vault=vault, policy=policy)

mcp = MCPServer(
    name="roshi-google-messages-mcp",
    instructions=(
        "Roshi's Google Messages MCP — Calm, local-first SMS, MMS & RCS with friends of the temple. "
        "Connect Google Messages for Web (Google Account or QR pairing, or Google Fi Sync), sync into a "
        "SHA-256 SQLite FTS5 vault with non-destructive edit/delete preservation, import Android SMS Backup "
        "& Restore XML or Takeout archives, search with ±N context and anti-oracle OTP/PII redaction, "
        "export crash-safe archives, automate watch triggers, schedule future SMS/MMS texts, and send "
        "safeguarded SMS/MMS/RCS messages. Always confirm exact recipient, text, and attachments before "
        "setting dry_run=False on sends or mutations."
    ),
)


# ----------------------------------------------------------------------
# 1. Diagnostics & Multi-Account Pairing
# ----------------------------------------------------------------------


@mcp.tool(
    title="Google Messages Doctor",
    description=(
        "Diagnose Roshi's Google Messages MCP environment: browser availability for messages.google.com/web, "
        "optional Android ADB binary, paired accounts (safe metadata only), vault statistics, privacy lock "
        "state, watcher status, and sibling Roshi MCP suite readiness."
    ),
    annotations=ToolAnnotations(
        title="Google Messages Doctor",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def messages_doctor() -> dict[str, Any]:
    """Inspect environment readiness, paired accounts, vault health, privacy lock, and watcher status."""
    channel, browser_path = detect_system_browser_channel()
    playwright_ok = False
    try:
        import playwright  # noqa: F401

        playwright_ok = True
    except ImportError:
        playwright_ok = False

    plugins_dir = Path.home() / ".gemini" / "config" / "plugins"
    return {
        "version": __version__,
        "state_dir": str(store.state_dir),
        "crypto_backend": active_crypto_backend(),
        "browser_channel": channel,
        "browser_path": browser_path,
        "preferred_browser": get_preferred_browser(store.state_dir),
        "installed_browsers": detect_installed_browsers(),
        "playwright_installed": playwright_ok,
        "adb_path": detect_adb_binary(),
        "default_account": store.get_default_alias(),
        "accounts": [a.safe_dict() for a in store.list_accounts()],
        "vault": vault.stats(),
        "privacy": {
            "locked": policy.locked,
            "redaction_enabled": policy.redaction_enabled,
            "active_presets": policy.get_summary()["redaction"]["presets"],
            "policy_path": str(policy.path),
        },
        "watcher": watcher.status(),
        "roshi_suite": {
            "roshi_signal_mcp_installed": (plugins_dir / "roshi-signal-mcp").exists(),
            "roshi_google_chat_mcp_installed": (plugins_dir / "roshi-google-chat-mcp").exists(),
            "roshi_recorder_mcp_installed": (plugins_dir / "roshi-recorder-mcp").exists(),
            "roshi_transcription_mcp_installed": (plugins_dir / "roshi-transcription-mcp").exists(),
            "roshi_speech_mcp_installed": (plugins_dir / "roshi-speech-mcp").exists(),
        },
    }


@mcp.tool(
    title="Connect Google Messages Account",
    description=(
        "Connect or pair a Google Messages account: "
        "`mode='web'` attaches directly to your live signed-in Chrome/Edge/Brave browser via user-consented "
        "`DevToolsActivePort` CDP (`use_live_browser=True` default) so `messages.google.com/web` opens as a tab "
        "in your already-open browser with zero password re-typing (or pass `use_live_browser=False` for a "
        "dedicated zero-flag isolated profile); supports both Google Account emoji pairing and QR Code pairing; "
        "`mode='fi'` pairs Google Fi Sync on messages.google.com/web; "
        "`mode='local'` registers an offline archive-only account for SMS Backup & Restore XML / Takeout imports."
    ),
    annotations=ToolAnnotations(
        title="Connect Google Messages Account",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=True,
    ),
)
def connect_account(
    alias: str = "personal",
    mode: str = "web",
    pairing_method: str = "google_account",
    phone_label: str = "",
    email: str = "",
    labels: list[str] | None = None,
    authuser: int = 0,
    headless: bool = False,
    make_default: bool = True,
    timeout_seconds: int = 240,
    browser: str | None = None,
    use_live_browser: bool = True,
) -> dict[str, Any]:
    """Pair a Google Messages for Web account or register a local archive account."""
    m = mode.strip().lower()
    if m == "local":
        return register_local_account(
            store,
            alias=alias,
            phone_label=phone_label,
            email=email,
            labels=labels,
            make_default=make_default,
        )
    if m in ("web", "fi"):
        return browser_login_google_messages(
            store,
            alias=alias,
            mode=m,
            pairing_method=pairing_method,
            phone_label=phone_label,
            labels=labels,
            authuser=authuser,
            headless=headless,
            timeout_seconds=timeout_seconds,
            make_default=make_default,
            browser=browser,
            use_live_browser=use_live_browser,
        )
    raise ValueError(f"Unsupported mode {mode!r}. Use 'web', 'fi', or 'local'.")


def _handle_account_action(
    action: str = "list",
    account: str | None = None,
    label: str | None = None,
) -> dict[str, Any]:
    """Shared implementation for `list_accounts` and `manage_accounts`."""
    act = (action or "list").strip().lower()
    if act == "list":
        accounts = store.list_accounts()
        env_account = (os.environ.get("ROSHI_ACCOUNT") or "").strip() or (
            os.environ.get("AGY_ACCOUNT") or ""
        ).strip() or None
        return {
            "default_account": store.get_default_alias(),
            "env_account": env_account,
            "count": len(accounts),
            "accounts": [a.safe_dict() for a in accounts],
        }
    if act == "set_default":
        if not account:
            raise ValueError("Provide `account` alias, email, phone label, or custom label to set as default.")
        prof = store.set_default_account(account)
        return {"default_account": prof.alias, "account": prof.safe_dict()}
    if act == "add_label":
        if not account or not label:
            raise ValueError("Provide both `account` and `label` for action='add_label'.")
        prof = store.add_label(account, label)
        return {"account": prof.safe_dict(), "labels": list(prof.labels)}
    if act == "remove_label":
        if not account or not label:
            raise ValueError("Provide both `account` and `label` for action='remove_label'.")
        prof = store.remove_label(account, label)
        return {"account": prof.safe_dict(), "labels": list(prof.labels)}
    if act == "remove":
        if not account:
            raise ValueError("Provide `account` alias, email, phone label, or custom label to remove.")
        return store.remove_account(account)
    raise ValueError(
        f"Unsupported action {action!r}. Use 'list', 'set_default', 'add_label', 'remove_label', or 'remove'."
    )


def _resolve_vault_account(account: str | None) -> str | None:
    """Resolve custom label / alias / ROSHI_ACCOUNT / AGY_ACCOUNT to a stored account alias when possible."""
    if account is not None and account.strip():
        try:
            return store.get_account(account).alias
        except LookupError:
            return account.strip()
    env_account = (os.environ.get("ROSHI_ACCOUNT") or "").strip() or (
        os.environ.get("AGY_ACCOUNT") or ""
    ).strip()
    if env_account:
        try:
            return store.get_account(env_account).alias
        except LookupError:
            return env_account
    return None


@mcp.tool(
    title="List or Manage Paired Accounts",
    description=(
        "List connected Google Messages accounts (safe metadata only — includes `labels` and `is_default`, "
        "never exposes cookies or secrets), switch the default account (`action='set_default'`), "
        "manage custom labels (`action='add_label'` / `action='remove_label'`), or disconnect an account (`action='remove'`). "
        "Supports `ROSHI_ACCOUNT` / `AGY_ACCOUNT` env selection and lookup by alias, email, phone label, or custom label."
    ),
    annotations=ToolAnnotations(
        title="List or Manage Paired Accounts",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=False,
    ),
)
def list_accounts(
    action: str = "list",
    account: str | None = None,
    label: str | None = None,
) -> dict[str, Any]:
    """List, label, switch default, or remove paired Google Messages accounts."""
    return _handle_account_action(action=action, account=account, label=label)


@mcp.tool(
    title="Manage Paired Accounts",
    description=(
        "Unified multi-account management across Roshi MCPs: `list` connected Google Messages accounts "
        "(with `labels` and `is_default`), switch default (`set_default`), add/remove custom labels "
        "(`add_label`, `remove_label`), or disconnect (`remove`). Accounts can be addressed by alias, "
        "email, phone label, custom label, or via `ROSHI_ACCOUNT` / `AGY_ACCOUNT`."
    ),
    annotations=ToolAnnotations(
        title="Manage Paired Accounts",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=False,
    ),
)
def manage_accounts(
    action: str = "list",
    account: str | None = None,
    label: str | None = None,
) -> dict[str, Any]:
    """Unified alias for listing, labeling, switching default, and removing Google Messages accounts."""
    return _handle_account_action(action=action, account=account, label=label)


# ----------------------------------------------------------------------
# 2. Conversations, Contacts, Read, Search & Digest
# ----------------------------------------------------------------------


@mcp.tool(
    title="List Conversations",
    description=(
        "List Google Messages SMS/MMS/RCS conversations from the local vault (`source='vault'`), "
        "live messages.google.com/web session (`source='live'`), or automatically (`source='auto'`). "
        "Supports filtering by search text, unread_only, groups_only, and include_archived."
    ),
    annotations=ToolAnnotations(
        title="List Conversations",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
)
def list_conversations(
    account: str | None = None,
    source: str = "auto",
    search: str | None = None,
    unread_only: bool = False,
    groups_only: bool = False,
    include_archived: bool = False,
    limit: int = 100,
) -> dict[str, Any]:
    """List SMS/MMS/RCS threads with ignore-list and redaction enforcement."""
    src = source.strip().lower()
    if src == "live":
        return client.list_conversations_live(account=account, search=search, limit=limit)
    resolved_account = _resolve_vault_account(account)
    cached = vault.list_conversations(
        account=resolved_account,
        search=search,
        unread_only=unread_only,
        groups_only=groups_only,
        include_archived=include_archived,
        limit=limit,
    )
    if src == "auto" and not cached and store.list_accounts():
        prof = store.get_account(account)
        if prof.mode != "local":
            return client.list_conversations_live(account=account, search=search, limit=limit)
    return {"source": "vault", "count": len(cached), "conversations": cached}


@mcp.tool(
    title="Get Conversation Details",
    description="Get metadata, participants, phone numbers, and message counts for a conversation by name, phone number, or ID.",
    annotations=ToolAnnotations(
        title="Get Conversation Details",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def get_conversation(conversation: str, account: str | None = None) -> dict[str, Any]:
    """Resolve and inspect one conversation thread."""
    resolved_account = _resolve_vault_account(account)
    conv = vault.resolve_conversation(conversation, account=resolved_account)
    if not conv:
        policy.ensure_conversation_allowed(conversation, account=resolved_account)
        raise LookupError(f"Conversation {conversation!r} not found in local vault.")
    return {
        **conv,
        "display_name": policy.redact_text(conv["display_name"]),
        "snippet": policy.redact_text(conv["snippet"]),
        "phone_numbers": [policy.redact_text(p) for p in conv["phone_numbers"]],
    }


@mcp.tool(
    title="Get Conversation Messages",
    description=(
        "Read SMS/MMS/RCS messages in a conversation (by contact name, phone number, or conversation ID). "
        "Supports inclusive date filters (`since`, `until` where YYYY-MM-DD covers through 23:59:59.999 local), "
        "protocol filter (`SMS`, `MMS`, `RCS`), `sender`, `has_media`, and `sync_first=True`."
    ),
    annotations=ToolAnnotations(
        title="Get Conversation Messages",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
)
def get_messages(
    conversation: str,
    account: str | None = None,
    since: str | None = None,
    until: str | None = None,
    sender: str | None = None,
    protocol: str | None = None,
    has_media: bool = False,
    include_deleted_remotely: bool = True,
    search: str | None = None,
    ascending: bool = False,
    limit: int = 50,
    sync_first: bool = False,
) -> dict[str, Any]:
    """Read privacy-enforced messages from a Google Messages conversation."""
    if sync_first:
        client.sync_conversation(conversation, account=account, max_messages=max(limit, 100))
    return vault.get_messages(
        conversation=conversation,
        account=_resolve_vault_account(account),
        since=since,
        until=until,
        sender=sender,
        protocol=protocol,
        has_media=has_media,
        include_deleted_remotely=include_deleted_remotely,
        search=search,
        ascending=ascending,
        limit=limit,
    )


@mcp.tool(
    title="Search Messages (FTS5 + Regex)",
    description=(
        "Fast full-text (SQLite FTS5) and regex search across all vaulted SMS/MMS/RCS conversations. "
        "Supports `conversation`, `sender`, `protocol` (SMS/MMS/RCS), inclusive `since`/`until`, `has_media`, "
        "`context_messages` (±N surrounding messages per hit), and anti-oracle post-redaction verification."
    ),
    annotations=ToolAnnotations(
        title="Search Messages (FTS5 + Regex)",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def search_messages(
    query: str = "",
    account: str | None = None,
    conversation: str | None = None,
    sender: str | None = None,
    protocol: str | None = None,
    since: str | None = None,
    until: str | None = None,
    has_media: bool = False,
    regex: str | None = None,
    context_messages: int = 0,
    limit: int = 50,
) -> dict[str, Any]:
    """Search across all local Google Messages threads with anti-oracle privacy filtering."""
    hits = vault.search_messages(
        query=query,
        account=_resolve_vault_account(account),
        conversation=conversation,
        sender=sender,
        protocol=protocol,
        since=since,
        until=until,
        has_media=has_media,
        regex=regex,
        context_messages=context_messages,
        limit=limit,
    )
    return {"query": query, "count": len(hits), "messages": hits}


@mcp.tool(
    title="Get Unread Digest",
    description=(
        "Calm cross-account summary of unread SMS/MMS/RCS threads, recent MMS media attachments, "
        "and any remotely deleted messages preserved in the local vault."
    ),
    annotations=ToolAnnotations(
        title="Get Unread Digest",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
)
def get_unread_digest(
    account: str | None = None,
    since: str = "24h",
    sync_first: bool = False,
    limit_per_conversation: int = 10,
) -> dict[str, Any]:
    """Return a calm unread SMS/MMS/RCS digest."""
    resolved_account = _resolve_vault_account(account)
    if sync_first:
        client.sync_all_conversations(
            account=account,
            all_accounts=(resolved_account is None),
            download_media=False,
        )
    return vault.get_unread_digest(
        account=resolved_account,
        since=since,
        limit_per_conversation=limit_per_conversation,
    )


@mcp.tool(
    title="List Contacts",
    description="List and search contacts and phone numbers indexed in the local Google Messages vault.",
    annotations=ToolAnnotations(
        title="List Contacts",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def list_contacts(
    account: str | None = None,
    search: str | None = None,
    limit: int = 200,
) -> dict[str, Any]:
    """List vaulted contacts with privacy ignore and redaction enforcement."""
    items = vault.list_contacts(account=_resolve_vault_account(account), search=search, limit=limit)
    return {"count": len(items), "contacts": items}


@mcp.tool(
    title="Extract MMS Attachment",
    description=(
        "Locate or copy a single MMS/RCS media attachment (photo, video, audio, vCard, PDF) from the "
        "SHA-256 vault to an optional destination path for inspection, honoring privacy redaction rules."
    ),
    annotations=ToolAnnotations(
        title="Extract MMS Attachment",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def extract_attachment(
    message_id: str,
    attachment_index: int = 0,
    account: str | None = None,
    destination: str | None = None,
) -> dict[str, Any]:
    """Extract one vaulted MMS/RCS attachment with SHA-256 metadata."""
    rec = vault.get_attachment_record(message_id, attachment_index, account=_resolve_vault_account(account))
    if not rec:
        raise LookupError(f"No vaulted attachment found for message_id={message_id!r}, index={attachment_index}.")
    if policy.is_account_ignored(rec["account"]) or policy.is_conversation_ignored(rec["conversation_id"]):
        raise PermissionError("Attachment blocked by local privacy ignore policy.")
    src = Path(rec["local_path"])
    if not src.exists():
        raise FileNotFoundError(f"Vault attachment file is missing on disk: {src}")
    out_path = src
    if destination:
        dst = Path(destination).expanduser().resolve()
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(src.read_bytes())
        out_path = dst
    return {
        "account": rec["account"],
        "conversation_id": rec["conversation_id"],
        "message_id": rec["message_id"],
        "attachment_index": rec["attachment_index"],
        "file_name": policy.redact_text(rec["file_name"]),
        "content_type": rec["content_type"],
        "size_bytes": rec["size_bytes"],
        "sha256": rec["sha256"],
        "path": str(out_path),
    }


# ----------------------------------------------------------------------
# 3. Sync, SMS Backup XML / Takeout Import & Resumable Exports
# ----------------------------------------------------------------------


@mcp.tool(
    title="Sync Conversations to Local Vault",
    description=(
        "Incrementally sync one conversation or all conversations (+ MMS media) from Google Messages for Web "
        "(or optional USB `source='adb'`) into ~/RoshiGoogleMessages/vault.db with non-destructive edit/delete preservation."
    ),
    annotations=ToolAnnotations(
        title="Sync Conversations to Local Vault",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
)
def sync_conversations(
    conversation: str | None = None,
    account: str | None = None,
    all_accounts: bool = False,
    source: str = "web",
    max_conversations: int = 30,
    max_messages: int = 150,
    download_media: bool = True,
) -> dict[str, Any]:
    """Sync Google Messages threads into the local SHA-256 SQLite FTS5 vault."""
    if source.strip().lower() == "adb":
        return client.sync_from_adb(account=account or "adb_phone", limit=max_messages)
    if conversation:
        return client.sync_conversation(
            conversation,
            account=account,
            max_messages=max_messages,
            download_media=download_media,
        )
    return client.sync_all_conversations(
        account=account,
        all_accounts=all_accounts,
        max_conversations=max_conversations,
        max_messages_per_conversation=max_messages,
        download_media=download_media,
    )


@mcp.tool(
    title="Import Android SMS Backup & Restore XML",
    description=(
        "Stream-import an Android 'SMS Backup & Restore' XML archive (`sms-*.xml`), including Base64-decoded "
        "MMS photos/videos/audio/vCards and group MMS participants, into the local SHA-256 SQLite FTS5 vault."
    ),
    annotations=ToolAnnotations(
        title="Import Android SMS Backup & Restore XML",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def import_sms_backup(
    xml_path: str,
    account: str = "sms_backup",
    extract_media: bool = True,
) -> dict[str, Any]:
    """Import an Android SMS Backup & Restore XML file into ~/RoshiGoogleMessages/vault.db."""
    if not any(a.alias == account for a in store.list_accounts()):
        register_local_account(store, alias=account)
    return vault.import_sms_backup_xml(xml_path, account=account, extract_media=extract_media)


@mcp.tool(
    title="Import Takeout / JSON / CSV Archive",
    description=(
        "Import a Google Takeout folder, JSON, NDJSON, CSV, or folder of SMS Backup XML files "
        "into the local searchable Google Messages vault."
    ),
    annotations=ToolAnnotations(
        title="Import Takeout / JSON / CSV Archive",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def import_takeout(
    source_path: str,
    account: str = "takeout",
) -> dict[str, Any]:
    """Import JSON/NDJSON/CSV/XML message exports into the local vault."""
    if not any(a.alias == account for a in store.list_accounts()):
        register_local_account(store, alias=account)
    return vault.import_takeout(source_path, account=account)


@mcp.tool(
    title="Export Conversation Archive",
    description=(
        "Crash-safe atomic export of a Google Messages conversation + MMS media into messages.json, "
        "messages.md, standalone searchable index.html gallery, and resumable manifest.json "
        "(default ~/GoogleMessagesExports/). Enforces all ignore and redaction rules."
    ),
    annotations=ToolAnnotations(
        title="Export Conversation Archive",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def export_conversation(
    conversation: str,
    account: str | None = None,
    output_dir: str | None = None,
    since: str | None = None,
    until: str | None = None,
    protocol: str | None = None,
    include_media: bool = True,
    media_only: bool = False,
    formats: list[str] | None = None,
) -> dict[str, Any]:
    """Export a conversation + MMS attachments into JSON, Markdown, and searchable HTML."""
    return run_export_conversation(
        vault=vault,
        conversation=conversation,
        account=_resolve_vault_account(account),
        output_dir=output_dir,
        since=since,
        until=until,
        protocol=protocol,
        include_media=include_media,
        media_only=media_only,
        formats=formats or ["json", "markdown", "html"],
    )


@mcp.tool(
    title="Resume Conversation Export",
    description=(
        "Resume an interrupted export folder from manifest.json: removes leftover .part files, "
        "repairs corrupt/deleted media, backfills newly downloaded MMS files, and adds new messages."
    ),
    annotations=ToolAnnotations(
        title="Resume Conversation Export",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def resume_export(
    output_dir: str,
    since: str | None = None,
    until: str | None = None,
    expand_until_to_now: bool = False,
) -> dict[str, Any]:
    """Resume or incrementally update an existing Google Messages export folder."""
    return run_resume_export(
        vault=vault,
        output_dir=output_dir,
        since=since,
        until=until,
        expand_until_to_now=expand_until_to_now,
    )


# ----------------------------------------------------------------------
# 4. Safeguarded Sending (SMS / MMS / RCS), Reactions & Thread Actions
# ----------------------------------------------------------------------


@mcp.tool(
    title="Send SMS / MMS / RCS Message",
    description=(
        "Send an SMS, RCS, or MMS message (with optional local image/video/file paths in `attachments`) "
        "to a contact name, phone number, or existing conversation. "
        "SAFETY: Defaults to `dry_run=True` — always preview and confirm with the user before setting `dry_run=False`."
    ),
    annotations=ToolAnnotations(
        title="Send SMS / MMS / RCS Message",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=True,
    ),
)
def send_message(
    recipient: str,
    text: str = "",
    account: str | None = None,
    attachments: list[str] | None = None,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Send a safeguarded SMS, MMS, or RCS message."""
    return client.send_message(
        recipient,
        text=text,
        account=account,
        attachments=attachments,
        dry_run=dry_run,
    )


@mcp.tool(
    title="React to Message (RCS)",
    description=(
        "Add an emoji reaction (e.g. '🙏', '❤️', '👍') to an RCS message in Google Messages for Web. "
        "Defaults to `dry_run=True`."
    ),
    annotations=ToolAnnotations(
        title="React to Message (RCS)",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=True,
    ),
)
def manage_reaction(
    conversation: str,
    message_id: str,
    emoji: str = "🙏",
    account: str | None = None,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Add an emoji reaction to a message."""
    return client.add_reaction(
        conversation=conversation,
        message_id=message_id,
        emoji=emoji,
        account=account,
        dry_run=dry_run,
    )


@mcp.tool(
    title="Manage Conversation State",
    description=(
        "Archive, unarchive, mark_read, mute, unmute, or delete (move to trash) a Google Messages conversation "
        "on live web while preserving vaulted history (`deleted_remotely_at`). Defaults to `dry_run=True`."
    ),
    annotations=ToolAnnotations(
        title="Manage Conversation State",
        read_only_hint=False,
        destructive_hint=True,
        idempotent_hint=False,
        open_world_hint=True,
    ),
)
def manage_conversation(
    conversation: str,
    action: str,
    account: str | None = None,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Archive, unarchive, mark_read, mute, unmute, or delete (move to trash) a thread."""
    return client.manage_conversation(
        conversation=conversation,
        action=action,
        account=account,
        dry_run=dry_run,
    )


# ----------------------------------------------------------------------
# 5. Lockable Privacy Policy (Ignore Lists & OTP/PII Redaction)
# ----------------------------------------------------------------------


@mcp.tool(
    title="Get Privacy Policy",
    description="Inspect active ignore lists, redaction presets (including `otp` for SMS 2FA codes), custom rules, and CLI lock status.",
    annotations=ToolAnnotations(
        title="Get Privacy Policy",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def get_privacy_policy() -> dict[str, Any]:
    """Return the active local privacy policy summary."""
    policy.reload()
    return policy.get_summary()


@mcp.tool(
    title="Manage Ignore List",
    description=(
        "Add or remove entries from local ignore lists (`accounts`, `conversations`, `contacts`, `keywords`, `regexes`) "
        "or toggle `blockSendToIgnored`. While CLI-locked, stricter additions succeed while removals raise PolicyLockedError."
    ),
    annotations=ToolAnnotations(
        title="Manage Ignore List",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=False,
    ),
)
def manage_ignore_list(
    action: str,
    category: str | None = None,
    value: str | None = None,
    block_send: bool | None = None,
) -> dict[str, Any]:
    """Manage local ignore lists (`add`, `remove`, `set_block_send`)."""
    policy.reload()
    act = action.strip().lower()
    if act == "add":
        if not category or not value:
            raise ValueError("Provide `category` and `value` for action='add'.")
        return policy.add_ignore(category, value)
    if act == "remove":
        if not category or not value:
            raise ValueError("Provide `category` and `value` for action='remove'.")
        return policy.remove_ignore(category, value, allow_when_locked=False)
    if act == "set_block_send":
        if block_send is None:
            raise ValueError("Provide `block_send` boolean for action='set_block_send'.")
        return policy.set_block_send_to_ignored(block_send, allow_when_locked=False)
    raise ValueError(f"Unsupported action {action!r}. Use 'add', 'remove', or 'set_block_send'.")


@mcp.tool(
    title="Manage Redaction Rules",
    description=(
        "Configure text & metadata redaction presets (`otp`, `ssn`, `credit_card`, `email`, `phone`, `secrets`, "
        "`bank_account`, `ipv4`), custom terms, custom regexes, and `blockMediaOnRedacted`. "
        "While CLI-locked, protections can only be strengthened, never weakened."
    ),
    annotations=ToolAnnotations(
        title="Manage Redaction Rules",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=False,
    ),
)
def manage_redaction_rules(
    action: str,
    enabled: bool | None = None,
    preset: str | None = None,
    term: str | None = None,
    name: str | None = None,
    pattern: str | None = None,
    replacement: str = "[REDACTED]",
    case_sensitive: bool = False,
    whole_word: bool = False,
) -> dict[str, Any]:
    """Manage PII/OTP/secret redaction rules."""
    policy.reload()
    act = action.strip().lower()
    if act == "set_enabled":
        if enabled is None:
            raise ValueError("Provide `enabled` boolean.")
        return policy.set_redaction_enabled(enabled, allow_when_locked=False)
    if act == "set_block_media":
        if enabled is None:
            raise ValueError("Provide `enabled` boolean.")
        return policy.set_block_media_on_redacted(enabled, allow_when_locked=False)
    if act == "enable_preset":
        if not preset:
            raise ValueError("Provide `preset` name.")
        return policy.enable_redaction_preset(preset)
    if act == "disable_preset":
        if not preset:
            raise ValueError("Provide `preset` name.")
        return policy.disable_redaction_preset(preset, allow_when_locked=False)
    if act == "add_term":
        if not term:
            raise ValueError("Provide `term`.")
        return policy.add_redaction_term(
            term, replacement=replacement, case_sensitive=case_sensitive, whole_word=whole_word
        )
    if act == "remove_term":
        if not term:
            raise ValueError("Provide `term`.")
        return policy.remove_redaction_term(term, allow_when_locked=False)
    if act == "add_regex":
        if not name or not pattern:
            raise ValueError("Provide `name` and `pattern`.")
        return policy.add_redaction_regex(
            name, pattern, replacement=replacement, case_sensitive=case_sensitive
        )
    if act == "remove_regex":
        if not name:
            raise ValueError("Provide `name`.")
        return policy.remove_redaction_regex(name, allow_when_locked=False)
    raise ValueError(
        "Unsupported action. Use 'set_enabled', 'set_block_media', 'enable_preset', 'disable_preset', "
        "'add_term', 'remove_term', 'add_regex', or 'remove_regex'."
    )


@mcp.tool(
    title="Test Redaction & Ignore Rules",
    description="Dry-run sample SMS/MMS text against active ignore rules and redaction presets without modifying any state.",
    annotations=ToolAnnotations(
        title="Test Redaction & Ignore Rules",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def test_redaction(sample_text: str) -> dict[str, Any]:
    """Preview how the active privacy policy ignores or redacts sample text."""
    policy.reload()
    return policy.test_text(sample_text)


# ----------------------------------------------------------------------
# 6. Declarative Watch Automation & Scheduled Outbox
# ----------------------------------------------------------------------


@mcp.tool(
    title="Manage Watch Rules",
    description=(
        "Create, list, enable/disable, or delete declarative watch rules for incoming SMS/MMS/RCS events "
        "(`message_added`, `message_edited`, `message_deleted`, `mms_received`). "
        "Supported actions: `reply`, `react`, `sync`, `export`, `webhook`, `antigravity_task`, `command`. "
        "Supports optional `cadence` registration with roshi-emissary-mcp (https://roshi.emissary.local/) "
        "and `auto_star` on the owning Antigravity conversation."
    ),
    annotations=ToolAnnotations(
        title="Manage Watch Rules",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=False,
    ),
)
def manage_watch_rules(
    action: str = "list",
    rule_id_or_name: str | None = None,
    name: str | None = None,
    actions: list[dict[str, Any]] | None = None,
    event_types: list[str] | None = None,
    account: str | None = None,
    conversation: str | None = None,
    sender: str | None = None,
    protocol: str | None = None,
    contains: str | None = None,
    regex: str | None = None,
    has_media: bool = False,
    include_outgoing: bool = False,
    cooldown_seconds: int = 10,
    enabled: bool = True,
    cadence: bool | dict[str, Any] = False,
    auto_star: bool = False,
    conversation_id: str | None = None,
    hot_conversation: bool = False,
) -> dict[str, Any]:
    """Manage declarative watch/trigger rules."""
    act = action.strip().lower()
    if act == "list":
        rules = watcher.list_rules()
        return {"count": len(rules), "rules": rules}
    if act == "add":
        if not name or not actions:
            raise ValueError("Provide `name` and `actions` for action='add'.")
        rule = watcher.add_rule(
            name=name,
            actions=actions,
            event_types=event_types,
            account=account,
            conversation=conversation,
            sender=sender,
            protocol=protocol,
            contains=contains,
            regex=regex,
            has_media=has_media,
            include_outgoing=include_outgoing,
            cooldown_seconds=cooldown_seconds,
            enabled=enabled,
            cadence=cadence,
            auto_star=auto_star,
            conversation_id=conversation_id,
            hot_conversation=hot_conversation,
        )
        return {"added": True, "rule": rule}
    if act in ("enable", "disable", "toggle"):
        if not rule_id_or_name:
            raise ValueError("Provide `rule_id_or_name`.")
        en = True if act == "enable" else (False if act == "disable" else enabled)
        return {"updated": True, "rule": watcher.toggle_rule(rule_id_or_name, en)}
    if act == "delete":
        if not rule_id_or_name:
            raise ValueError("Provide `rule_id_or_name`.")
        return watcher.delete_rule(rule_id_or_name)
    raise ValueError("Unsupported action. Use 'list', 'add', 'enable', 'disable', 'toggle', or 'delete'.")


@mcp.tool(
    title="Manage Google Messages Watcher",
    description=(
        "Start/stop the background SMS/MMS/RCS watcher daemon (`start`, `stop`), inspect `status`, "
        "run a cheap conversation-list delta hash probe (`delta_probe`), evaluate rules once (`run_once`), "
        "inspect only brand-new messages since cursor (`check_new`), or `reset_cursor`."
    ),
    annotations=ToolAnnotations(
        title="Manage Google Messages Watcher",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=True,
    ),
)
def manage_messages_watcher(
    action: str = "status",
    account: str | None = None,
    conversation: str | None = None,
    poll_interval_seconds: float = 20.0,
    sync_first: bool = False,
    delta_probe: bool = False,
    hot_conversations: list[str] | None = None,
    force_all: bool = False,
    dry_run: bool = False,
    since: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Control or poll the live Google Messages watcher engine."""
    act = action.strip().lower()
    if act == "status":
        return watcher.status()
    if act == "start":
        return watcher.start(
            poll_interval_seconds=poll_interval_seconds,
            account=account,
            sync_first=sync_first,
            delta_probe=delta_probe,
            hot_conversations=hot_conversations,
        )
    if act == "stop":
        return watcher.stop()
    if act == "delta_probe":
        return watcher.delta_probe(
            account=account,
            hot_conversations=hot_conversations,
            force_all=force_all,
            advance_cursor=False,
        )
    if act == "run_once":
        return watcher.run_once(
            account=account,
            conversation=conversation,
            sync_first=sync_first,
            delta_probe=delta_probe,
            hot_conversations=hot_conversations,
            dry_run=dry_run,
        )
    if act == "check_new":
        return watcher.check_new_messages(
            account=account,
            conversation=conversation,
            sync_first=sync_first,
            advance_cursor=not dry_run,
            limit=limit,
        )
    if act == "reset_cursor":
        return watcher.reset_cursor(since=since)
    raise ValueError(
        "Unsupported action. Use 'status', 'start', 'stop', 'delta_probe', 'run_once', 'check_new', or 'reset_cursor'."
    )


@mcp.tool(
    title="Manage Scheduled SMS / MMS Outbox",
    description=(
        "Schedule a future SMS, MMS, or RCS message (`action='schedule'` with `send_at` ISO timestamp or `delay_minutes`), "
        "`list` scheduled jobs, `cancel` a pending job, or `process` due outbox items."
    ),
    annotations=ToolAnnotations(
        title="Manage Scheduled SMS / MMS Outbox",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=True,
    ),
)
def manage_scheduled_messages(
    action: str = "list",
    recipient: str | None = None,
    text: str = "",
    attachments: list[str] | None = None,
    account: str | None = None,
    send_at: str | None = None,
    delay_minutes: float | None = None,
    job_id: str | None = None,
    status_filter: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Manage local scheduled SMS/MMS/RCS outbox."""
    act = action.strip().lower()
    if act == "list":
        jobs = watcher.list_scheduled(status=status_filter)
        return {"count": len(jobs), "jobs": jobs}
    if act == "schedule":
        if not recipient:
            raise ValueError("Provide `recipient` for action='schedule'.")
        job = watcher.schedule_message(
            recipient=recipient,
            text=text,
            attachments=attachments,
            account=account,
            send_at=send_at,
            delay_minutes=delay_minutes,
        )
        return {"scheduled": True, "job": job}
    if act == "cancel":
        if not job_id:
            raise ValueError("Provide `job_id` for action='cancel'.")
        return {"cancelled": True, "job": watcher.cancel_scheduled(job_id)}
    if act == "process":
        return watcher.process_outbox(dry_run=dry_run)
    raise ValueError("Unsupported action. Use 'list', 'schedule', 'cancel', or 'process'.")



@mcp.tool(
    title="Manage Local / Intranet Hosting",
    description=(
        "Inspect or control Roshi's Google Messages MCP Sanctuary Status & Hosting Dashboard "
        "(https://roshi.messages.local/). Defaults strictly to `local_only` (127.0.0.1); "
        "supports opting into `intranet` (LAN) access with mandatory Bearer token authentication "
        "(`rsh_...`, masked preview only — never returns raw tokens) and Server Manager exposure sync."
    ),
    annotations=ToolAnnotations(
        title="Manage Local / Intranet Hosting",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=False,
    ),
)
def manage_hosting(
    action: str = "status",
    require_auth: bool = True,
    port: int | None = None,
) -> dict[str, Any]:
    """Manage local-only / intranet (LAN) hosting and Sanctuary Status Dashboard.

    Args:
        action: One of 'status', 'enable_intranet', 'disable_intranet', 'start', 'stop', 'rotate_token'.
        require_auth: Require Bearer token authentication on non-loopback requests in intranet mode (default True).
        port: Optional port override when starting or enabling intranet hosting (default 8789).
    """
    mgr = get_hosting_manager()
    act = action.strip().lower()
    if act == "status":
        return mgr.status()
    if act == "enable_intranet":
        return mgr.enable_intranet(require_auth=require_auth, port=port)
    if act == "disable_intranet":
        return mgr.disable_intranet()
    if act == "start":
        return mgr.start(port=port)
    if act == "stop":
        return mgr.stop()
    if act == "rotate_token":
        return mgr.rotate_token()
    raise ValueError(
        "Unsupported action. Use 'status', 'enable_intranet', 'disable_intranet', 'start', 'stop', or 'rotate_token'."
    )


@mcp.tool(
    title="Open Sanctuary Dashboard App",
    description=(
        "Start Roshi's Google Messages Sanctuary Status & Hosting Dashboard (https://roshi.messages.local/) "
        "if not already running and open it on the user's desktop. Prefers the installed local PWA / "
        "Desktop App first, falling back to a standalone chromeless Edge/Chrome desktop window."
    ),
    annotations=ToolAnnotations(
        title="Open Sanctuary Dashboard App",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def open_dashboard(
    prefer_installed: bool = True,
    port: int | None = None,
) -> dict[str, Any]:
    """Start the Sanctuary Dashboard server if needed and launch it as a native desktop app window.

    Args:
        prefer_installed: Launch the installed local PWA / desktop app shortcut first when present (default True).
        port: Optional port override for the Sanctuary Dashboard server (default 8789).
    """
    return open_dashboard_window(prefer_installed=prefer_installed, port=port)


# Roshi / TWiN ecosystem auto-registration (non-blocking; no-op if roshi-server-manager-mcp not installed)
def _register_roshi_ecosystem() -> None:
    try:
        from .roshi_ecosystem import register_async

        cfg = get_hosting_manager().load_config()
        register_async(
            server_id='roshi-google-messages-mcp',
            name="Roshi's Google Messages MCP",
            blurb='Read, search, sync, import, watch, redact, and send SMS/MMS/RCS via Google Messages.',
            local_hostname='roshi.messages.local',
            port=cfg.port,
            bind_host=cfg.bind_host,
            expected_exposure=cfg.mode,
            category='mcp',
            avatar_preset='mcp-bridge',
            health_url='https://roshi.messages.local/api/v1/health',
        )
    except Exception:
        pass

def main() -> None:
    try:
        from .process_identity import apply_current_process_identity
        apply_current_process_identity("roshi-google-messages-mcp", "Roshi's Google Messages MCP")
    except Exception:
        pass
    _register_roshi_ecosystem()
    mcp.run()


if __name__ == "__main__":
    main()
