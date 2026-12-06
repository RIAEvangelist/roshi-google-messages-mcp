"""Local SHA-256 SQLite FTS5 vault + native SMS Backup & Restore XML / Takeout importers.

Stores synced and imported Google Messages conversations, contacts, SMS/MMS/RCS messages,
reactions, and SHA-256 hashed MMS media attachments in `~/RoshiGoogleMessages/vault.db`
(override via `ROSHI_GMESSAGES_VAULT_DIR`).

Integrity guarantees:
- Non-destructive edit tracking: preserves `original_text` and appends prior versions
  to `edit_history` whenever an RCS message is edited remotely.
- Non-destructive deletion shield: never deletes vaulted messages or MMS media when they
  vanish remotely — stamps `deleted_remotely_at` for chain-of-custody and alerting.
- Anti-oracle privacy enforcement: every search query is re-verified post-redaction
  so searching for a redacted OTP/secret cannot reveal its presence.
"""

from __future__ import annotations

import base64
import contextlib
import csv
import datetime as dt
import hashlib
import json
import mimetypes
import os
import re
import sqlite3
import time
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .policy import PrivacyPolicy, normalize_phone_digits

DEFAULT_VAULT_DIR = Path(
    os.environ.get("ROSHI_GMESSAGES_VAULT_DIR") or (Path.home() / "RoshiGoogleMessages")
)
AVATAR_REFRESH_TTL_MS = 24 * 60 * 60 * 1000  # Check for avatar changes at most once per 24 hours per person
MAX_AVATAR_BYTES = 2 * 1024 * 1024  # 2 MB cap per cached avatar image

_RELATIVE_RX = re.compile(r"^(\d+(?:\.\d+)?)\s*([smhdw])$", re.IGNORECASE)
_DATE_ONLY_RX = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def format_timestamp_ms(ts_ms: int | None) -> str:
    if not ts_ms:
        return ""
    return (
        dt.datetime.fromtimestamp(ts_ms / 1000.0, tz=dt.timezone.utc)
        .astimezone()
        .isoformat(timespec="seconds")
    )


def parse_timestamp_to_ms(value: str | int | float | None) -> int:
    if value is None or value == "":
        return 0
    if isinstance(value, (int, float)):
        v = int(value)
        return v if v > 10_000_000_000 else v * 1000
    s = str(value).strip()
    if not s:
        return 0
    if s.isdigit():
        v = int(s)
        return v if v > 10_000_000_000 else v * 1000
    for fmt in (
        "%b %d, %Y %I:%M:%S %p",
        "%B %d, %Y at %I:%M:%S %p %Z",
        "%A, %B %d, %Y at %I:%M:%S %p %Z",
        "%Y-%m-%d %H:%M:%S",
        "%m/%d/%Y %I:%M %p",
    ):
        try:
            parsed = dt.datetime.strptime(s.replace("UTC", "GMT"), fmt.replace("%Z", "GMT"))
            return int(parsed.replace(tzinfo=dt.timezone.utc).timestamp() * 1000)
        except ValueError:
            continue
    try:
        iso = s.replace("Z", "+00:00")
        iso = re.sub(r"(\.\d{6})\d+", r"\1", iso)
        parsed = dt.datetime.fromisoformat(iso)
        if parsed.tzinfo is None:
            parsed = parsed.astimezone()
        return int(parsed.timestamp() * 1000)
    except ValueError:
        return 0


def parse_timestamp_filter(value: str | int | None, *, end_of_day: bool = False) -> int | None:
    """Parse ISO date/datetime, relative offset ('7d', '24h'), or epoch ms into epoch ms.

    Date-only strings (`YYYY-MM-DD`) resolve to `00:00:00.000` local time by default,
    or `23:59:59.999` local time when `end_of_day=True` (inclusive `until` range).
    """
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        v = int(value)
        return v if v > 10_000_000_000 else v * 1000
    s = str(value).strip()
    if not s:
        return None
    if s.isdigit():
        v = int(s)
        return v if v > 10_000_000_000 else v * 1000

    m = _RELATIVE_RX.match(s)
    if m:
        amt = float(m.group(1))
        unit = m.group(2).lower()
        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit]
        delta_ms = int(amt * mult * 1000)
        return int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000) - delta_ms

    if _DATE_ONLY_RX.match(s):
        y, mo, d = (int(p) for p in s.split("-"))
        local_tz = dt.datetime.now().astimezone().tzinfo
        if end_of_day:
            t = dt.datetime(y, mo, d, 23, 59, 59, 999000, tzinfo=local_tz)
        else:
            t = dt.datetime(y, mo, d, 0, 0, 0, 0, tzinfo=local_tz)
        return int(t.timestamp() * 1000)

    ms = parse_timestamp_to_ms(s)
    if ms <= 0:
        raise ValueError(f"Unrecognized date/time filter: {value!r}")
    return ms


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def format_e164_best_effort(phone: str | None) -> str:
    s = (phone or "").strip()
    if not s:
        return ""
    if s.startswith("+"):
        return "+" + re.sub(r"\D", "", s)
    digits = re.sub(r"\D", "", s)
    if len(digits) == 10:
        return f"+1{digits}"
    if len(digits) == 11 and digits.startswith("1"):
        return f"+{digits}"
    return s


class MessagesVault:
    """SQLite + FTS5 local vault for synced and imported Google Messages SMS/MMS/RCS threads."""

    def __init__(
        self,
        vault_dir: Path | str | None = None,
        policy: PrivacyPolicy | None = None,
    ) -> None:
        env_dir = os.environ.get("ROSHI_GMESSAGES_VAULT_DIR")
        self.vault_dir = (
            Path(vault_dir) if vault_dir else (Path(env_dir) if env_dir else DEFAULT_VAULT_DIR)
        )
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.vault_dir / "vault.db"
        self.media_root = self.vault_dir / "media"
        self.media_root.mkdir(parents=True, exist_ok=True)
        self.avatars_root = self.vault_dir / "avatars"
        self.avatars_root.mkdir(parents=True, exist_ok=True)
        self.policy = policy or PrivacyPolicy()
        self._init_db()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS conversations (
                    conversation_key TEXT PRIMARY KEY,
                    account TEXT NOT NULL,
                    account_email TEXT DEFAULT '',
                    conversation_id TEXT NOT NULL,
                    display_name TEXT DEFAULT '',
                    is_group INTEGER DEFAULT 0,
                    is_rcs INTEGER DEFAULT 0,
                    is_archived INTEGER DEFAULT 0,
                    is_muted INTEGER DEFAULT 0,
                    unread_count INTEGER DEFAULT 0,
                    participants_json TEXT DEFAULT '[]',
                    phone_numbers_json TEXT DEFAULT '[]',
                    snippet TEXT DEFAULT '',
                    last_read_ms INTEGER DEFAULT 0,
                    last_message_ms INTEGER DEFAULT 0,
                    last_synced_at TEXT DEFAULT '',
                    raw_json TEXT DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS contacts (
                    contact_key TEXT PRIMARY KEY,
                    account TEXT NOT NULL,
                    phone_number TEXT NOT NULL,
                    normalized_phone TEXT DEFAULT '',
                    display_name TEXT DEFAULT '',
                    conversation_id TEXT DEFAULT '',
                    notes TEXT DEFAULT '',
                    raw_json TEXT DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS messages (
                    message_key TEXT PRIMARY KEY,
                    account TEXT NOT NULL,
                    account_email TEXT DEFAULT '',
                    conversation_id TEXT NOT NULL,
                    conversation_name TEXT DEFAULT '',
                    message_id TEXT NOT NULL,
                    sender_name TEXT DEFAULT '',
                    sender_phone TEXT DEFAULT '',
                    is_outgoing INTEGER DEFAULT 0,
                    is_group INTEGER DEFAULT 0,
                    protocol TEXT DEFAULT 'SMS',
                    delivery_status TEXT DEFAULT '',
                    timestamp_iso TEXT DEFAULT '',
                    timestamp_ms INTEGER DEFAULT 0,
                    text TEXT DEFAULT '',
                    original_text TEXT DEFAULT '',
                    edit_history_json TEXT DEFAULT '[]',
                    deleted_remotely_at TEXT DEFAULT '',
                    reactions_json TEXT DEFAULT '[]',
                    attachments_json TEXT DEFAULT '[]',
                    raw_json TEXT DEFAULT '{}',
                    synced_at TEXT DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_messages_conv_ts
                    ON messages(account, conversation_id, timestamp_ms);
                CREATE INDEX IF NOT EXISTS idx_messages_ts
                    ON messages(timestamp_ms);

                CREATE TABLE IF NOT EXISTS attachments (
                    attachment_key TEXT PRIMARY KEY,
                    account TEXT NOT NULL,
                    conversation_id TEXT NOT NULL,
                    message_id TEXT NOT NULL,
                    attachment_index INTEGER DEFAULT 0,
                    file_name TEXT DEFAULT '',
                    content_type TEXT DEFAULT '',
                    local_path TEXT DEFAULT '',
                    sha256 TEXT DEFAULT '',
                    size_bytes INTEGER DEFAULT 0,
                    downloaded_at TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS avatars (
                    avatar_key TEXT PRIMARY KEY,
                    account TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    display_name TEXT DEFAULT '',
                    source_url TEXT DEFAULT '',
                    local_path TEXT DEFAULT '',
                    content_type TEXT DEFAULT '',
                    sha256 TEXT DEFAULT '',
                    size_bytes INTEGER DEFAULT 0,
                    last_checked_ms INTEGER DEFAULT 0,
                    updated_at TEXT DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_avatars_acct_type
                    ON avatars(account, entity_type);

                CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
                    message_key UNINDEXED,
                    conversation_name,
                    sender_name,
                    sender_phone,
                    text,
                    attachment_names
                );
                """
            )

    # ------------------------------------------------------------------
    # Upserts & Chain-of-Custody Preservation
    # ------------------------------------------------------------------

    def upsert_conversation(
        self, account: str, conv: dict[str, Any], *, account_email: str = ""
    ) -> None:
        conv_id = str(conv.get("conversation_id") or "")
        if not conv_id:
            return
        ckey = f"{account}::{conv_id}"
        display = str(conv.get("display_name") or conv_id)
        participants = conv.get("participants") or []
        phones = [format_e164_best_effort(p) for p in (conv.get("phone_numbers") or []) if str(p).strip()]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO conversations (
                    conversation_key, account, account_email, conversation_id, display_name,
                    is_group, is_rcs, is_archived, is_muted, unread_count,
                    participants_json, phone_numbers_json, snippet,
                    last_read_ms, last_message_ms, last_synced_at, raw_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(conversation_key) DO UPDATE SET
                    account_email = CASE WHEN excluded.account_email != '' THEN excluded.account_email ELSE conversations.account_email END,
                    display_name = CASE WHEN excluded.display_name != '' THEN excluded.display_name ELSE conversations.display_name END,
                    is_group = MAX(conversations.is_group, excluded.is_group),
                    is_rcs = MAX(conversations.is_rcs, excluded.is_rcs),
                    is_archived = excluded.is_archived,
                    is_muted = excluded.is_muted,
                    unread_count = excluded.unread_count,
                    participants_json = CASE WHEN excluded.participants_json != '[]' THEN excluded.participants_json ELSE conversations.participants_json END,
                    phone_numbers_json = CASE WHEN excluded.phone_numbers_json != '[]' THEN excluded.phone_numbers_json ELSE conversations.phone_numbers_json END,
                    snippet = CASE WHEN excluded.snippet != '' THEN excluded.snippet ELSE conversations.snippet END,
                    last_read_ms = MAX(conversations.last_read_ms, excluded.last_read_ms),
                    last_message_ms = MAX(conversations.last_message_ms, excluded.last_message_ms),
                    last_synced_at = excluded.last_synced_at,
                    raw_json = excluded.raw_json
                """,
                (
                    ckey,
                    account,
                    account_email or str(conv.get("account_email", "")),
                    conv_id,
                    display,
                    1 if conv.get("is_group") else 0,
                    1 if conv.get("is_rcs") else 0,
                    1 if conv.get("is_archived") else 0,
                    1 if conv.get("is_muted") else 0,
                    int(conv.get("unread_count") or 0),
                    json.dumps(participants, ensure_ascii=False),
                    json.dumps(phones, ensure_ascii=False),
                    str(conv.get("snippet") or ""),
                    int(conv.get("last_read_ms") or 0),
                    int(conv.get("last_message_ms") or 0),
                    now_iso(),
                    json.dumps(conv, ensure_ascii=False),
                ),
            )
            # Also index phone numbers into contacts table
            for ph in phones:
                norm = normalize_phone_digits(ph)
                if not norm:
                    continue
                contact_key = f"{account}::{norm}"
                cname = display if not conv.get("is_group") else ""
                conn.execute(
                    """
                    INSERT INTO contacts (
                        contact_key, account, phone_number, normalized_phone, display_name, conversation_id
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(contact_key) DO UPDATE SET
                        display_name = CASE WHEN excluded.display_name != '' AND excluded.display_name != excluded.phone_number THEN excluded.display_name ELSE contacts.display_name END,
                        conversation_id = CASE WHEN contacts.conversation_id = '' THEN excluded.conversation_id ELSE contacts.conversation_id END
                    """,
                    (contact_key, account, ph, norm, cname, conv_id),
                )

    def upsert_contact(
        self,
        account: str,
        phone_number: str,
        *,
        display_name: str = "",
        conversation_id: str = "",
        notes: str = "",
    ) -> None:
        cleaned = format_e164_best_effort(phone_number)
        norm = normalize_phone_digits(cleaned)
        if not norm:
            return
        ckey = f"{account}::{norm}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO contacts (
                    contact_key, account, phone_number, normalized_phone, display_name, conversation_id, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(contact_key) DO UPDATE SET
                    phone_number = excluded.phone_number,
                    display_name = CASE WHEN excluded.display_name != '' THEN excluded.display_name ELSE contacts.display_name END,
                    conversation_id = CASE WHEN excluded.conversation_id != '' THEN excluded.conversation_id ELSE contacts.conversation_id END,
                    notes = CASE WHEN excluded.notes != '' THEN excluded.notes ELSE contacts.notes END
                """,
                (ckey, account, cleaned, norm, display_name.strip(), conversation_id, notes.strip()),
            )

    def upsert_message(
        self,
        account: str,
        msg: dict[str, Any],
        *,
        account_email: str = "",
    ) -> dict[str, Any]:
        """Upsert a message while preserving `original_text` and `edit_history` if edited remotely."""
        conv_id = str(msg.get("conversation_id") or "")
        message_id = str(msg.get("message_id") or "")
        if not conv_id or not message_id:
            return {"status": "skipped", "message_key": ""}

        mkey = f"{account}::{message_id}"
        text = str(msg.get("text") or "")
        ts_ms = int(msg.get("timestamp_ms") or parse_timestamp_to_ms(msg.get("timestamp_iso")))
        ts_iso = str(msg.get("timestamp_iso") or format_timestamp_ms(ts_ms))
        conv_name = str(msg.get("conversation_name") or conv_id)
        attachments = msg.get("attachments") or []
        reactions = msg.get("reactions") or []
        protocol = str(msg.get("protocol") or ("MMS" if attachments else "SMS")).upper()
        att_names = " ".join(
            f"{a.get('file_name', '')} {a.get('name', '')} {a.get('caption', '')}"
            for a in attachments
            if isinstance(a, dict)
        ).strip()

        status = "added"
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT text, original_text, edit_history_json, deleted_remotely_at FROM messages WHERE message_key = ?",
                (mkey,),
            ).fetchone()

            original_text = text
            edit_history: list[dict[str, Any]] = []
            deleted_remotely_at = ""

            if existing is not None:
                prev_text = str(existing["text"] or "")
                original_text = str(existing["original_text"] or prev_text)
                deleted_remotely_at = str(existing["deleted_remotely_at"] or "")
                try:
                    edit_history = json.loads(existing["edit_history_json"] or "[]")
                except Exception:
                    edit_history = []
                if prev_text != text:
                    status = "edited"
                    edit_history.append({"text": prev_text, "captured_at": now_iso()})
                else:
                    status = "unchanged"

            conn.execute(
                """
                INSERT INTO messages (
                    message_key, account, account_email, conversation_id, conversation_name, message_id,
                    sender_name, sender_phone, is_outgoing, is_group, protocol, delivery_status,
                    timestamp_iso, timestamp_ms, text, original_text, edit_history_json,
                    deleted_remotely_at, reactions_json, attachments_json, raw_json, synced_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(message_key) DO UPDATE SET
                    conversation_name = CASE WHEN excluded.conversation_name != '' THEN excluded.conversation_name ELSE messages.conversation_name END,
                    sender_name = CASE WHEN excluded.sender_name != '' THEN excluded.sender_name ELSE messages.sender_name END,
                    sender_phone = CASE WHEN excluded.sender_phone != '' THEN excluded.sender_phone ELSE messages.sender_phone END,
                    is_outgoing = excluded.is_outgoing,
                    is_group = excluded.is_group,
                    protocol = excluded.protocol,
                    delivery_status = CASE WHEN excluded.delivery_status != '' THEN excluded.delivery_status ELSE messages.delivery_status END,
                    text = excluded.text,
                    original_text = excluded.original_text,
                    edit_history_json = excluded.edit_history_json,
                    reactions_json = excluded.reactions_json,
                    attachments_json = CASE WHEN excluded.attachments_json != '[]' THEN excluded.attachments_json ELSE messages.attachments_json END,
                    raw_json = excluded.raw_json,
                    synced_at = excluded.synced_at
                """,
                (
                    mkey,
                    account,
                    account_email or str(msg.get("account_email", "")),
                    conv_id,
                    conv_name,
                    message_id,
                    str(msg.get("sender_name") or ""),
                    format_e164_best_effort(str(msg.get("sender_phone") or "")),
                    1 if msg.get("is_outgoing") else 0,
                    1 if msg.get("is_group") else 0,
                    protocol,
                    str(msg.get("delivery_status") or ""),
                    ts_iso,
                    ts_ms,
                    text,
                    original_text,
                    json.dumps(edit_history, ensure_ascii=False),
                    deleted_remotely_at,
                    json.dumps(reactions, ensure_ascii=False),
                    json.dumps(attachments, ensure_ascii=False),
                    json.dumps(msg, ensure_ascii=False),
                    now_iso(),
                ),
            )

            conn.execute("DELETE FROM messages_fts WHERE message_key = ?", (mkey,))
            conn.execute(
                "INSERT INTO messages_fts (message_key, conversation_name, sender_name, sender_phone, text, attachment_names) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    mkey,
                    conv_name,
                    str(msg.get("sender_name") or ""),
                    str(msg.get("sender_phone") or ""),
                    f"{text}\n{original_text}" if original_text != text else text,
                    att_names,
                ),
            )

            conn.execute(
                "UPDATE conversations SET last_message_ms = MAX(last_message_ms, ?) WHERE conversation_key = ?",
                (ts_ms, f"{account}::{conv_id}"),
            )

        return {"status": status, "message_key": mkey}

    def mark_deleted_remotely(
        self,
        account: str,
        conversation_id: str,
        live_message_ids: set[str],
        *,
        window_min_ms: int | None = None,
    ) -> list[dict[str, Any]]:
        """Stamp `deleted_remotely_at` on vaulted messages that vanished from a live window (never deletes)."""
        deleted: list[dict[str, Any]] = []
        stamp = now_iso()
        with self._connect() as conn:
            sql = (
                "SELECT * FROM messages WHERE account = ? AND conversation_id = ? "
                "AND (deleted_remotely_at IS NULL OR deleted_remotely_at = '')"
            )
            params: list[Any] = [account, conversation_id]
            if window_min_ms is not None:
                sql += " AND timestamp_ms >= ?"
                params.append(int(window_min_ms))
            rows = conn.execute(sql, params).fetchall()
            for row in rows:
                if row["message_id"] not in live_message_ids:
                    conn.execute(
                        "UPDATE messages SET deleted_remotely_at = ? WHERE message_key = ?",
                        (stamp, row["message_key"]),
                    )
                    d = self._row_to_message(row)
                    d["deleted_remotely_at"] = stamp
                    deleted.append(d)
        return deleted

    def record_attachment_file(
        self,
        *,
        account: str,
        conversation_id: str,
        message_id: str,
        attachment_index: int,
        file_name: str,
        content_type: str,
        data: bytes,
    ) -> dict[str, Any]:
        """Atomically save MMS/RCS attachment bytes into the SHA-256 vault media store."""
        digest = sha256_bytes(data)
        safe_conv = re.sub(r"[^A-Za-z0-9._-]+", "_", conversation_id).strip("_") or "thread"
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", file_name or "attachment.bin").strip("_") or "file.bin"
        dest_dir = self.media_root / account / safe_conv
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / f"{digest[:16]}_{safe_name}"
        if not dest.exists() or dest.stat().st_size != len(data):
            tmp = dest.with_name(dest.name + ".part")
            tmp.write_bytes(data)
            os.replace(tmp, dest)

        akey = f"{account}::{message_id}::{attachment_index}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO attachments (
                    attachment_key, account, conversation_id, message_id, attachment_index,
                    file_name, content_type, local_path, sha256, size_bytes, downloaded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(attachment_key) DO UPDATE SET
                    local_path = excluded.local_path,
                    sha256 = excluded.sha256,
                    size_bytes = excluded.size_bytes,
                    downloaded_at = excluded.downloaded_at
                """,
                (
                    akey,
                    account,
                    conversation_id,
                    message_id,
                    int(attachment_index),
                    file_name,
                    content_type,
                    str(dest),
                    digest,
                    len(data),
                    now_iso(),
                ),
            )
        return {
            "attachment_key": akey,
            "local_path": str(dest),
            "sha256": digest,
            "size_bytes": len(data),
            "file_name": file_name,
            "content_type": content_type,
        }

    def get_attachment_record(
        self, message_id: str, attachment_index: int = 0, account: str | None = None
    ) -> dict[str, Any] | None:
        with self._connect() as conn:
            if account:
                row = conn.execute(
                    "SELECT * FROM attachments WHERE account = ? AND message_id = ? AND attachment_index = ?",
                    (account, message_id, int(attachment_index)),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM attachments WHERE message_id = ? AND attachment_index = ? LIMIT 1",
                    (message_id, int(attachment_index)),
                ).fetchone()
            return dict(row) if row else None

    # ------------------------------------------------------------------
    # Local SHA-256 Avatar Cache (Interaction-Gated, <= 1 Check / 24h)
    # ------------------------------------------------------------------

    @staticmethod
    def make_avatar_key(account: str, entity_type: str, entity_id: str) -> str:
        acct = (account or "default").strip().lower()
        etype = (entity_type or "conversation").strip().lower()
        eid = (entity_id or "").strip().lower()
        return f"{acct}::{etype}::{eid}"

    def needs_avatar_check(
        self,
        account: str,
        entity_type: str,
        entity_id: str,
        *,
        ttl_ms: int = AVATAR_REFRESH_TTL_MS,
        now_ms: int | None = None,
    ) -> bool:
        """Return True only if this person/account has never been checked or >= 24h have elapsed."""
        if not (entity_id or "").strip():
            return False
        akey = self.make_avatar_key(account, entity_type, entity_id)
        cur_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT last_checked_ms, local_path FROM avatars WHERE avatar_key = ?",
                (akey,),
            ).fetchone()
        if row is None:
            return True
        last_checked = int(row["last_checked_ms"] or 0)
        if last_checked <= 0:
            return True
        lp = str(row["local_path"] or "")
        if lp and not Path(lp).is_file():
            return True
        return (cur_ms - last_checked) >= int(ttl_ms)

    def save_avatar(
        self,
        account: str,
        entity_type: str,
        entity_id: str,
        *,
        display_name: str = "",
        source_url: str = "",
        content_type: str = "image/jpeg",
        data: bytes | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Save or refresh a local SHA-256 avatar file and stamp `last_checked_ms` (24h throttle)."""
        akey = self.make_avatar_key(account, entity_type, entity_id)
        cur_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
        stamp = now_iso()

        with self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM avatars WHERE avatar_key = ?",
                (akey,),
            ).fetchone()

            local_path = str(existing["local_path"] or "") if existing else ""
            digest = str(existing["sha256"] or "") if existing else ""
            size_bytes = int(existing["size_bytes"] or 0) if existing else 0
            ct_clean = (
                content_type or (str(existing["content_type"]) if existing else "image/jpeg")
            ).split(";")[0].strip().lower()
            if not ct_clean.startswith("image/"):
                ct_clean = "image/jpeg"

            changed = False
            if data is not None and 0 < len(data) <= MAX_AVATAR_BYTES:
                new_digest = sha256_bytes(data)
                if new_digest != digest or not local_path or not Path(local_path).is_file():
                    ext_map = {
                        "image/png": ".png",
                        "image/webp": ".webp",
                        "image/gif": ".gif",
                        "image/svg+xml": ".svg",
                        "image/jpeg": ".jpg",
                        "image/jpg": ".jpg",
                    }
                    ext = ext_map.get(ct_clean, ".jpg")
                    safe_acct = re.sub(r"[^A-Za-z0-9._-]+", "_", (account or "default").strip()).strip("_") or "default"
                    safe_eid = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{entity_type}_{entity_id}").strip("_") or "avatar"
                    if len(safe_eid) > 48:
                        safe_eid = safe_eid[:48]
                    dest_dir = self.avatars_root / safe_acct
                    dest_dir.mkdir(parents=True, exist_ok=True)
                    dest = dest_dir / f"{safe_eid}_{new_digest[:12]}{ext}"
                    tmp = dest.with_name(dest.name + ".part")
                    tmp.write_bytes(data)
                    os.replace(tmp, dest)
                    if local_path and local_path != str(dest):
                        try:
                            old_p = Path(local_path)
                            if old_p.is_file() and self.avatars_root.resolve() in old_p.resolve().parents:
                                old_p.unlink(missing_ok=True)
                        except OSError:
                            pass
                    local_path = str(dest)
                    digest = new_digest
                    size_bytes = len(data)
                    changed = True

            conn.execute(
                """
                INSERT INTO avatars (
                    avatar_key, account, entity_type, entity_id, display_name,
                    source_url, local_path, content_type, sha256, size_bytes,
                    last_checked_ms, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(avatar_key) DO UPDATE SET
                    display_name = CASE WHEN excluded.display_name != '' THEN excluded.display_name ELSE avatars.display_name END,
                    source_url = CASE WHEN excluded.source_url != '' THEN excluded.source_url ELSE avatars.source_url END,
                    local_path = excluded.local_path,
                    content_type = excluded.content_type,
                    sha256 = excluded.sha256,
                    size_bytes = excluded.size_bytes,
                    last_checked_ms = excluded.last_checked_ms,
                    updated_at = excluded.updated_at
                """,
                (
                    akey,
                    account,
                    entity_type.strip().lower(),
                    entity_id.strip(),
                    display_name or (str(existing["display_name"]) if existing else ""),
                    source_url or (str(existing["source_url"]) if existing else ""),
                    local_path,
                    ct_clean,
                    digest,
                    size_bytes,
                    cur_ms,
                    stamp,
                ),
            )

        return {
            "avatar_key": akey,
            "account": account,
            "entity_type": entity_type.strip().lower(),
            "entity_id": entity_id.strip(),
            "local_path": local_path,
            "content_type": ct_clean,
            "sha256": digest,
            "size_bytes": size_bytes,
            "has_file": bool(local_path and Path(local_path).is_file()),
            "changed": changed,
            "last_checked_ms": cur_ms,
            "updated_at": stamp,
        }

    def touch_avatar_checked(
        self,
        account: str,
        entity_type: str,
        entity_id: str,
        *,
        display_name: str = "",
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Record that we checked this person's avatar today (even if they only have initials / no photo)."""
        return self.save_avatar(
            account,
            entity_type,
            entity_id,
            display_name=display_name,
            data=None,
            now_ms=now_ms,
        )

    def get_avatar(
        self, account: str, entity_type: str, entity_id: str
    ) -> dict[str, Any] | None:
        akey = self.make_avatar_key(account, entity_type, entity_id)
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM avatars WHERE avatar_key = ?", (akey,)).fetchone()
        if row is None:
            return None
        d = dict(row)
        lp = str(d.get("local_path") or "")
        d["has_file"] = bool(lp and Path(lp).is_file())
        return d

    def list_avatars(self, *, account: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if account:
                rows = conn.execute(
                    "SELECT * FROM avatars WHERE account = ?", (account,)
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM avatars").fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            lp = str(d.get("local_path") or "")
            d["has_file"] = bool(lp and Path(lp).is_file())
            out.append(d)
        return out

    # ------------------------------------------------------------------
    # Queries (Privacy-Enforced & Anti-Oracle)
    # ------------------------------------------------------------------

    def _row_to_conversation(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "account": row["account"],
            "account_email": row["account_email"],
            "conversation_id": row["conversation_id"],
            "display_name": row["display_name"],
            "is_group": bool(row["is_group"]),
            "is_rcs": bool(row["is_rcs"]),
            "is_archived": bool(row["is_archived"]),
            "is_muted": bool(row["is_muted"]),
            "unread_count": int(row["unread_count"] or 0),
            "participants": json.loads(row["participants_json"] or "[]"),
            "phone_numbers": json.loads(row["phone_numbers_json"] or "[]"),
            "snippet": row["snippet"],
            "last_read_ms": int(row["last_read_ms"] or 0),
            "last_message_ms": int(row["last_message_ms"] or 0),
            "last_message_at": format_timestamp_ms(row["last_message_ms"]),
            "last_synced_at": row["last_synced_at"],
        }

    def _row_to_message(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "message_key": row["message_key"],
            "account": row["account"],
            "account_email": row["account_email"],
            "conversation_id": row["conversation_id"],
            "conversation_name": row["conversation_name"],
            "message_id": row["message_id"],
            "sender_name": row["sender_name"],
            "sender_phone": row["sender_phone"],
            "is_outgoing": bool(row["is_outgoing"]),
            "is_group": bool(row["is_group"]),
            "protocol": row["protocol"],
            "delivery_status": row["delivery_status"],
            "timestamp_iso": row["timestamp_iso"],
            "timestamp_ms": int(row["timestamp_ms"] or 0),
            "timestamp": format_timestamp_ms(row["timestamp_ms"]),
            "text": row["text"],
            "original_text": row["original_text"],
            "edit_history": json.loads(row["edit_history_json"] or "[]"),
            "deleted_remotely_at": row["deleted_remotely_at"],
            "reactions": json.loads(row["reactions_json"] or "[]"),
            "attachments": json.loads(row["attachments_json"] or "[]"),
        }

    def resolve_conversation(
        self, query: str, *, account: str | None = None
    ) -> dict[str, Any] | None:
        q = query.strip().lower()
        q_digits = normalize_phone_digits(q)
        with self._connect() as conn:
            sql = "SELECT * FROM conversations"
            params: list[Any] = []
            if account:
                sql += " WHERE account = ?"
                params.append(account)
            rows = conn.execute(sql, params).fetchall()

        exact = None
        partial = None
        for r in rows:
            conv = self._row_to_conversation(r)
            if self.policy.is_account_ignored(conv["account"], conv.get("account_email")):
                continue
            cid = conv["conversation_id"].lower()
            dname = conv["display_name"].lower()
            phones_digits = [normalize_phone_digits(p) for p in conv["phone_numbers"]]
            if q in (cid, dname) or (len(q_digits) >= 7 and q_digits in phones_digits):
                exact = conv
                break
            if q in dname or q in cid or any(q_digits and len(q_digits) >= 4 and q_digits in pd for pd in phones_digits):
                partial = partial or conv

        found = exact or partial
        if found:
            self.policy.ensure_conversation_allowed(found, account=found["account"])
        return found

    def list_conversations(
        self,
        *,
        account: str | None = None,
        search: str | None = None,
        unread_only: bool = False,
        groups_only: bool = False,
        include_archived: bool = False,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            sql = """
                SELECT c.*,
                       (SELECT COUNT(*) FROM messages m WHERE m.account = c.account AND m.conversation_id = c.conversation_id) AS message_count,
                       (SELECT COUNT(*) FROM attachments a WHERE a.account = c.account AND a.conversation_id = c.conversation_id) AS local_attachment_count
                FROM conversations c
                WHERE 1=1
            """
            params: list[Any] = []
            if account:
                sql += " AND c.account = ?"
                params.append(account)
            if not include_archived:
                sql += " AND c.is_archived = 0"
            if groups_only:
                sql += " AND c.is_group = 1"
            sql += " ORDER BY c.last_message_ms DESC, c.display_name ASC"
            rows = conn.execute(sql, params).fetchall()

        q = (search or "").strip().lower()
        q_digits = normalize_phone_digits(q)
        avatar_index = {
            av["avatar_key"]: av
            for av in self.list_avatars(account=account)
            if av.get("has_file")
        }
        out: list[dict[str, Any]] = []
        for r in rows:
            conv = self._row_to_conversation(r)
            if self.policy.is_account_ignored(conv["account"], conv.get("account_email")):
                continue
            if self.policy.is_conversation_ignored(conv):
                continue
            is_unread = conv["unread_count"] > 0 or (
                conv["last_message_ms"] > 0 and conv["last_read_ms"] > 0 and conv["last_message_ms"] > conv["last_read_ms"]
            )
            if unread_only and not is_unread:
                continue

            red_name = self.policy.redact_text(conv["display_name"])
            red_snippet = self.policy.redact_text(conv["snippet"])
            red_phones = [self.policy.redact_text(p) for p in conv["phone_numbers"]]
            if q:
                hay = f"{red_name} {conv['conversation_id']} {' '.join(red_phones)} {red_snippet}".lower()
                digit_match = bool(
                    len(q_digits) >= 4
                    and any(q_digits in normalize_phone_digits(p) for p in red_phones)
                )
                if q not in hay and not digit_match:
                    continue

            av_key = self.make_avatar_key(conv["account"], "conversation", conv["conversation_id"])
            av_rec = avatar_index.get(av_key)
            out.append(
                {
                    **conv,
                    "display_name": red_name,
                    "snippet": red_snippet,
                    "phone_numbers": red_phones,
                    "unread": is_unread,
                    "message_count": int(r["message_count"] or 0),
                    "local_attachment_count": int(r["local_attachment_count"] or 0),
                    "has_avatar": bool(av_rec),
                    "avatar_sha256": str(av_rec.get("sha256") or "") if av_rec else "",
                }
            )
            if len(out) >= limit:
                break
        return out

    def list_contacts(
        self,
        *,
        account: str | None = None,
        search: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            sql = "SELECT * FROM contacts"
            params: list[Any] = []
            if account:
                sql += " WHERE account = ?"
                params.append(account)
            sql += " ORDER BY display_name ASC, phone_number ASC"
            rows = conn.execute(sql, params).fetchall()

        q = (search or "").strip().lower()
        q_digits = normalize_phone_digits(q)
        avatar_index = {
            av["avatar_key"]: av
            for av in self.list_avatars(account=account)
            if av.get("has_file")
        }
        out: list[dict[str, Any]] = []
        for r in rows:
            c = dict(r)
            if self.policy.is_account_ignored(c["account"]):
                continue
            if self.policy.is_contact_ignored([c["display_name"], c["phone_number"]]):
                continue
            red_name = self.policy.redact_text(c["display_name"])
            red_phone = self.policy.redact_text(c["phone_number"])
            if q:
                if (
                    q not in red_name.lower()
                    and q not in red_phone.lower()
                    and not (len(q_digits) >= 4 and q_digits in normalize_phone_digits(red_phone))
                ):
                    continue
            out.append(
                {
                    "account": c["account"],
                    "display_name": red_name,
                    "phone_number": red_phone,
                    "conversation_id": c["conversation_id"],
                    "notes": self.policy.redact_text(c["notes"]),
                }
            )
            if len(out) >= limit:
                break
        return out

    def get_messages(
        self,
        conversation: str,
        *,
        account: str | None = None,
        since: str | int | None = None,
        until: str | int | None = None,
        sender: str | None = None,
        protocol: str | None = None,
        has_media: bool = False,
        include_deleted_remotely: bool = True,
        search: str | None = None,
        ascending: bool = False,
        limit: int | None = 50,
    ) -> dict[str, Any]:
        conv = self.resolve_conversation(conversation, account=account)
        if not conv:
            self.policy.ensure_conversation_allowed(conversation, account=account)
            raise LookupError(f"Conversation {conversation!r} not found in local vault.")

        since_ms = parse_timestamp_filter(since, end_of_day=False)
        until_ms = parse_timestamp_filter(until, end_of_day=True)

        sql = "SELECT * FROM messages WHERE account = ? AND conversation_id = ?"
        params: list[Any] = [conv["account"], conv["conversation_id"]]
        if since_ms is not None:
            sql += " AND timestamp_ms >= ?"
            params.append(since_ms)
        if until_ms is not None:
            sql += " AND timestamp_ms <= ?"
            params.append(until_ms)
        if protocol:
            sql += " AND UPPER(protocol) = ?"
            params.append(protocol.strip().upper())
        if not include_deleted_remotely:
            sql += " AND (deleted_remotely_at IS NULL OR deleted_remotely_at = '')"
        sql += " ORDER BY timestamp_ms ASC" if ascending else " ORDER BY timestamp_ms DESC"

        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()

        sender_q = (sender or "").strip().lower()
        sender_digits = normalize_phone_digits(sender_q)
        search_q = (search or "").strip().lower()
        kept: list[dict[str, Any]] = []
        omitted = 0
        total_redactions = 0

        for r in rows:
            raw = self._row_to_message(r)
            if self.policy.is_message_ignored(raw):
                omitted += 1
                continue
            red, rcount = self.policy.redact_message(raw)
            total_redactions += rcount

            if has_media and not red.get("attachments"):
                continue
            if sender_q:
                sn = f"{red.get('sender_name', '')} {red.get('sender_phone', '')}".lower()
                dmatch = bool(
                    len(sender_digits) >= 4
                    and sender_digits in normalize_phone_digits(red.get("sender_phone"))
                )
                if sender_q not in sn and not dmatch:
                    continue
            if search_q:
                hay = (
                    f"{red.get('text', '')} {red.get('sender_name', '')} "
                    + " ".join(
                        str(a.get("file_name") or a.get("name") or "") for a in red.get("attachments") or []
                    )
                ).lower()
                if search_q not in hay:
                    continue

            kept.append(red)
            if limit is not None and len(kept) >= limit:
                break

        red_conv = {
            **conv,
            "display_name": self.policy.redact_text(conv["display_name"]),
            "snippet": self.policy.redact_text(conv["snippet"]),
            "phone_numbers": [self.policy.redact_text(p) for p in conv["phone_numbers"]],
        }
        return {
            "conversation": red_conv,
            "count": len(kept),
            "messages": kept,
            "privacy": {
                "ignoredMessagesOmitted": omitted,
                "redactionsApplied": total_redactions,
            },
        }

    def search_messages(
        self,
        query: str = "",
        *,
        account: str | None = None,
        conversation: str | None = None,
        sender: str | None = None,
        protocol: str | None = None,
        since: str | int | None = None,
        until: str | int | None = None,
        has_media: bool = False,
        regex: str | None = None,
        context_messages: int = 0,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Direct FTS5 + regex search with inclusive `until`, ±N context, and anti-oracle redaction."""
        since_ms = parse_timestamp_filter(since, end_of_day=False)
        until_ms = parse_timestamp_filter(until, end_of_day=True)
        compiled_rx = re.compile(regex, re.IGNORECASE) if regex else None

        target_conv_id = None
        target_account = account
        if conversation:
            resolved = self.resolve_conversation(conversation, account=account)
            if not resolved:
                self.policy.ensure_conversation_allowed(conversation, account=account)
                return []
            target_conv_id = resolved["conversation_id"]
            target_account = resolved["account"]

        q_clean = (query or "").strip()
        with self._connect() as conn:
            if q_clean and not compiled_rx:
                tokens = re.findall(r"[A-Za-z0-9_@.+/-]+", q_clean)
                fts_q = " ".join(f'"{t.replace(chr(34), "")}"' for t in tokens) if tokens else ""
                if fts_q:
                    sql = """
                        SELECT m.*
                        FROM messages m
                        JOIN messages_fts f ON f.message_key = m.message_key
                        WHERE messages_fts MATCH ?
                    """
                    params: list[Any] = [fts_q]
                else:
                    sql = "SELECT * FROM messages m WHERE 1=1"
                    params = []
            else:
                sql = "SELECT * FROM messages m WHERE 1=1"
                params = []

            if target_account:
                sql += " AND m.account = ?"
                params.append(target_account)
            if target_conv_id:
                sql += " AND m.conversation_id = ?"
                params.append(target_conv_id)
            if protocol:
                sql += " AND UPPER(m.protocol) = ?"
                params.append(protocol.strip().upper())
            if since_ms is not None:
                sql += " AND m.timestamp_ms >= ?"
                params.append(since_ms)
            if until_ms is not None:
                sql += " AND m.timestamp_ms <= ?"
                params.append(until_ms)
            sql += " ORDER BY m.timestamp_ms DESC"
            rows = conn.execute(sql, params).fetchall()

        sender_q = (sender or "").strip().lower()
        sender_digits = normalize_phone_digits(sender_q)
        q_low = q_clean.lower()
        results: list[dict[str, Any]] = []

        for r in rows:
            raw = self._row_to_message(r)
            if self.policy.is_message_ignored(raw):
                continue
            red, _ = self.policy.redact_message(raw)

            if has_media and not red.get("attachments"):
                continue
            if sender_q:
                sn = f"{red.get('sender_name', '')} {red.get('sender_phone', '')}".lower()
                dmatch = bool(
                    len(sender_digits) >= 4
                    and sender_digits in normalize_phone_digits(red.get("sender_phone"))
                )
                if sender_q not in sn and not dmatch:
                    continue

            # Anti-oracle post-redaction verification!
            hay = (
                f"{red.get('conversation_name', '')}\n{red.get('sender_name', '')}\n"
                f"{red.get('sender_phone', '')}\n{red.get('text', '')}\n"
                + " ".join(
                    str(a.get("file_name") or a.get("name") or "") for a in red.get("attachments") or []
                )
            )
            if q_low and q_low not in hay.lower():
                continue
            if compiled_rx and not compiled_rx.search(hay):
                continue

            if context_messages > 0:
                red["context"] = self._fetch_context_window(
                    red["account"],
                    red["conversation_id"],
                    red["timestamp_ms"],
                    red["message_id"],
                    radius=int(context_messages),
                )
            results.append(red)
            if len(results) >= limit:
                break

        return results

    def _fetch_context_window(
        self,
        account: str,
        conversation_id: str,
        anchor_ts_ms: int,
        anchor_msg_id: str,
        *,
        radius: int = 2,
    ) -> dict[str, list[dict[str, Any]]]:
        before: list[dict[str, Any]] = []
        after: list[dict[str, Any]] = []
        with self._connect() as conn:
            b_rows = conn.execute(
                "SELECT * FROM messages WHERE account = ? AND conversation_id = ? "
                "AND timestamp_ms <= ? AND message_id != ? ORDER BY timestamp_ms DESC LIMIT ?",
                (account, conversation_id, anchor_ts_ms, anchor_msg_id, radius * 3),
            ).fetchall()
            a_rows = conn.execute(
                "SELECT * FROM messages WHERE account = ? AND conversation_id = ? "
                "AND timestamp_ms >= ? AND message_id != ? ORDER BY timestamp_ms ASC LIMIT ?",
                (account, conversation_id, anchor_ts_ms, anchor_msg_id, radius * 3),
            ).fetchall()

        for r in b_rows:
            raw = self._row_to_message(r)
            if self.policy.is_message_ignored(raw):
                continue
            before.append(self.policy.redact_message(raw)[0])
            if len(before) >= radius:
                break
        before.reverse()

        for r in a_rows:
            raw = self._row_to_message(r)
            if self.policy.is_message_ignored(raw):
                continue
            after.append(self.policy.redact_message(raw)[0])
            if len(after) >= radius:
                break

        return {"before": before, "after": after}

    def get_unread_digest(
        self,
        *,
        account: str | None = None,
        since: str | int | None = "24h",
        limit_per_conversation: int = 10,
    ) -> dict[str, Any]:
        """Return a calm cross-account digest of unread conversations, recent MMS media, and preserved deletions."""
        since_ms = parse_timestamp_filter(since, end_of_day=False)
        convs = self.list_conversations(account=account, limit=200)
        unread_convs = [c for c in convs if c.get("unread")]
        recent_msgs = self.search_messages(query="", account=account, since=since_ms, limit=200)
        recent_mms = [m for m in recent_msgs if m.get("attachments")]
        deleted_preserved = [m for m in recent_msgs if m.get("deleted_remotely_at")]

        highlights: list[dict[str, Any]] = []
        for c in unread_convs[:25]:
            msgs = self.get_messages(
                c["conversation_id"],
                account=c["account"],
                since=since_ms,
                limit=limit_per_conversation,
            )["messages"]
            highlights.append(
                {
                    "account": c["account"],
                    "conversation_id": c["conversation_id"],
                    "display_name": c["display_name"],
                    "is_group": c["is_group"],
                    "unread_count": c["unread_count"],
                    "recent_messages": msgs,
                }
            )

        return {
            "generated_at": now_iso(),
            "since": format_timestamp_ms(since_ms),
            "unread_conversation_count": len(unread_convs),
            "recent_message_count": len(recent_msgs),
            "recent_mms_media_count": len(recent_mms),
            "deleted_remotely_preserved_count": len(deleted_preserved),
            "unread_conversations": highlights,
            "recent_mms": recent_mms[:20],
            "deleted_remotely_preserved": deleted_preserved[:20],
        }

    def stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            convs = conn.execute("SELECT COUNT(*) FROM conversations").fetchone()[0]
            contacts = conn.execute("SELECT COUNT(*) FROM contacts").fetchone()[0]
            msgs = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
            atts = conn.execute("SELECT COUNT(*) FROM attachments").fetchone()[0]
            edited = conn.execute(
                "SELECT COUNT(*) FROM messages WHERE edit_history_json != '[]'"
            ).fetchone()[0]
            deleted = conn.execute(
                "SELECT COUNT(*) FROM messages WHERE deleted_remotely_at != ''"
            ).fetchone()[0]
            by_proto = {
                row["protocol"]: row["cnt"]
                for row in conn.execute(
                    "SELECT protocol, COUNT(*) AS cnt FROM messages GROUP BY protocol"
                ).fetchall()
            }
        return {
            "vault_dir": str(self.vault_dir),
            "db_path": str(self.db_path),
            "conversations": int(convs),
            "contacts": int(contacts),
            "messages": int(msgs),
            "attachments": int(atts),
            "edited_preserved": int(edited),
            "deleted_remotely_preserved": int(deleted),
            "by_protocol": by_proto,
        }

    # ------------------------------------------------------------------
    # Native Importers: SMS Backup & Restore XML + Google Takeout / JSON / CSV
    # ------------------------------------------------------------------

    def import_sms_backup_xml(
        self,
        xml_path: str | Path,
        *,
        account: str = "sms_backup",
        extract_media: bool = True,
    ) -> dict[str, Any]:
        """Stream-parse an Android 'SMS Backup & Restore' XML file (`sms-*.xml`) into the local vault.

        Handles both `<sms>` and `<mms>` (with `<parts>` Base64-decoded images/audio/video/vCard
        stored atomically in the SHA-256 media store, plus `<addrs>` for group MMS participants).
        """
        src = Path(xml_path).expanduser().resolve()
        if not src.exists() or not src.is_file():
            raise FileNotFoundError(f"SMS Backup XML file not found: {src}")

        sms_imported = 0
        mms_imported = 0
        media_saved = 0
        omitted = 0
        conversations_seen: set[str] = set()

        for _event, elem in ET.iterparse(str(src), events=("end",)):
            tag = elem.tag.split("}")[-1].lower()

            if tag == "sms":
                address = format_e164_best_effort(elem.attrib.get("address", ""))
                contact_name = (elem.attrib.get("contact_name") or "").strip()
                if contact_name in ("(Unknown)", "null"):
                    contact_name = ""
                display = contact_name or address or "Unknown"
                ts_ms = parse_timestamp_to_ms(elem.attrib.get("date"))
                body = elem.attrib.get("body") or ""
                msg_type = str(elem.attrib.get("type") or "1")
                is_outgoing = msg_type in ("2", "4", "5", "6")
                norm_addr = normalize_phone_digits(address) or re.sub(r"[^a-zA-Z0-9]+", "_", display.lower())
                conv_id = f"sms_{norm_addr}"
                msg_hash = sha256_bytes(f"sms|{conv_id}|{ts_ms}|{is_outgoing}|{body}".encode("utf-8"))[:20]
                msg_id = f"sms_{ts_ms}_{msg_hash}"

                conv_obj = {
                    "conversation_id": conv_id,
                    "display_name": display,
                    "is_group": False,
                    "phone_numbers": [address] if address else [],
                    "participants": [{"name": display, "phone": address}],
                    "snippet": body[:160],
                    "last_message_ms": ts_ms,
                }
                msg_obj = {
                    "account": account,
                    "conversation_id": conv_id,
                    "conversation_name": display,
                    "message_id": msg_id,
                    "sender_name": "Me" if is_outgoing else display,
                    "sender_phone": "" if is_outgoing else address,
                    "is_outgoing": is_outgoing,
                    "is_group": False,
                    "protocol": "SMS",
                    "delivery_status": "sent" if is_outgoing else "received",
                    "timestamp_iso": format_timestamp_ms(ts_ms),
                    "timestamp_ms": ts_ms,
                    "text": body,
                    "reactions": [],
                    "attachments": [],
                }
                if self.policy.is_message_ignored(msg_obj):
                    omitted += 1
                else:
                    if conv_id not in conversations_seen:
                        self.upsert_conversation(account, conv_obj)
                        conversations_seen.add(conv_id)
                    if address:
                        self.upsert_contact(account, address, display_name=display, conversation_id=conv_id)
                    self.upsert_message(account, msg_obj)
                    sms_imported += 1
                elem.clear()

            elif tag == "mms":
                raw_addr = elem.attrib.get("address", "")
                contact_name = (elem.attrib.get("contact_name") or "").strip()
                if contact_name in ("(Unknown)", "null"):
                    contact_name = ""
                ts_ms = parse_timestamp_to_ms(elem.attrib.get("date"))
                msg_box = str(elem.attrib.get("msg_box") or "1")
                is_outgoing = msg_box in ("2", "4")

                # Collect participants from <addrs> and address attribute
                phones: list[str] = []
                sender_phone = ""
                for piece in re.split(r"[~,;]+", raw_addr):
                    fp = format_e164_best_effort(piece)
                    if fp and fp not in phones:
                        phones.append(fp)

                addrs_node = elem.find("addrs")
                if addrs_node is not None:
                    for addr_el in addrs_node.findall("addr"):
                        a_val = format_e164_best_effort(addr_el.attrib.get("address", ""))
                        a_type = str(addr_el.attrib.get("type") or "")
                        if not a_val or a_val.lower() == "insert-address-token":
                            continue
                        if a_type == "137":  # PduHeaders.FROM
                            sender_phone = a_val
                        if a_val not in phones:
                            phones.append(a_val)

                is_group = len(phones) > 1
                sorted_norms = sorted({normalize_phone_digits(p) for p in phones if normalize_phone_digits(p)})
                if is_group and sorted_norms:
                    conv_id = "mms_group_" + sha256_bytes(",".join(sorted_norms).encode("utf-8"))[:12]
                elif sorted_norms:
                    conv_id = f"sms_{sorted_norms[0]}"
                else:
                    conv_id = "mms_" + sha256_bytes(f"{contact_name}|{raw_addr}".encode("utf-8"))[:12]

                display = contact_name or (", ".join(phones[:3]) if phones else "MMS Thread")

                # Parse <parts> for text and Base64 media attachments
                text_chunks: list[str] = []
                attachments: list[dict[str, Any]] = []
                parts_node = elem.find("parts")
                att_idx = 0
                raw_blobs: list[tuple[int, str, str, bytes]] = []
                if parts_node is not None:
                    for part_el in parts_node.findall("part"):
                        ct = str(part_el.attrib.get("ct") or "").strip().lower()
                        if ct == "application/smil":
                            continue
                        if ct == "text/plain":
                            t = part_el.attrib.get("text") or ""
                            if t and t != "null":
                                text_chunks.append(t)
                            continue
                        b64_data = part_el.attrib.get("data") or ""
                        fname = part_el.attrib.get("cl") or part_el.attrib.get("name") or ""
                        if fname in ("", "null"):
                            ext = mimetypes.guess_extension(ct.split(";")[0]) or ".bin"
                            fname = f"mms_{att_idx}{ext}"
                        att_entry: dict[str, Any] = {
                            "index": att_idx,
                            "file_name": fname,
                            "name": fname,
                            "content_type": ct or "application/octet-stream",
                        }
                        if extract_media and b64_data:
                            try:
                                blob = base64.b64decode(b64_data)
                                raw_blobs.append((att_idx, fname, ct or "application/octet-stream", blob))
                            except Exception:
                                pass
                        attachments.append(att_entry)
                        att_idx += 1

                body = "\n".join(text_chunks).strip()
                msg_hash = sha256_bytes(f"mms|{conv_id}|{ts_ms}|{is_outgoing}|{body}|{len(attachments)}".encode("utf-8"))[:20]
                msg_id = f"mms_{ts_ms}_{msg_hash}"

                msg_obj = {
                    "account": account,
                    "conversation_id": conv_id,
                    "conversation_name": display,
                    "message_id": msg_id,
                    "sender_name": "Me" if is_outgoing else (display if not is_group else (sender_phone or display)),
                    "sender_phone": "" if is_outgoing else (sender_phone or (phones[0] if phones else "")),
                    "is_outgoing": is_outgoing,
                    "is_group": is_group,
                    "protocol": "MMS",
                    "delivery_status": "sent" if is_outgoing else "received",
                    "timestamp_iso": format_timestamp_ms(ts_ms),
                    "timestamp_ms": ts_ms,
                    "text": body,
                    "reactions": [],
                    "attachments": attachments,
                }

                if self.policy.is_message_ignored(msg_obj):
                    omitted += 1
                else:
                    if conv_id not in conversations_seen:
                        self.upsert_conversation(
                            account,
                            {
                                "conversation_id": conv_id,
                                "display_name": display,
                                "is_group": is_group,
                                "phone_numbers": phones,
                                "participants": [{"phone": p} for p in phones],
                                "snippet": body[:160] or (f"[{len(attachments)} MMS attachment(s)]" if attachments else ""),
                                "last_message_ms": ts_ms,
                            },
                        )
                        conversations_seen.add(conv_id)

                    _, rcount = self.policy.redact_message(msg_obj)
                    if not (rcount > 0 and self.policy.block_media_on_redacted):
                        for b_idx, b_name, b_ct, blob in raw_blobs:
                            rec = self.record_attachment_file(
                                account=account,
                                conversation_id=conv_id,
                                message_id=msg_id,
                                attachment_index=b_idx,
                                file_name=b_name,
                                content_type=b_ct,
                                data=blob,
                            )
                            attachments[b_idx]["local_path"] = rec["local_path"]
                            attachments[b_idx]["sha256"] = rec["sha256"]
                            attachments[b_idx]["size_bytes"] = rec["size_bytes"]
                            media_saved += 1

                    self.upsert_message(account, msg_obj)
                    mms_imported += 1
                elem.clear()

        return {
            "status": "imported",
            "format": "sms_backup_xml",
            "source": str(src),
            "account": account,
            "conversations_imported": len(conversations_seen),
            "sms_imported": sms_imported,
            "mms_imported": mms_imported,
            "media_saved": media_saved,
            "ignored_omitted": omitted,
            "vault_stats": self.stats(),
        }

    def import_takeout(
        self,
        source_path: str | Path,
        *,
        account: str = "takeout",
    ) -> dict[str, Any]:
        """Import JSON, NDJSON, CSV, or folder archives of SMS/MMS/Google Messages into the local vault."""
        src = Path(source_path).expanduser().resolve()
        if not src.exists():
            raise FileNotFoundError(f"Import path not found: {src}")

        files: list[Path] = []
        if src.is_file():
            files = [src]
        else:
            for ext in ("*.json", "*.ndjson", "*.csv", "*.xml"):
                files.extend(sorted(src.rglob(ext)))

        imported = 0
        omitted = 0
        convs_seen: set[str] = set()
        xml_reports: list[dict[str, Any]] = []

        for f in files:
            suf = f.suffix.lower()
            if suf == ".xml":
                rep = self.import_sms_backup_xml(f, account=account)
                xml_reports.append(rep)
                imported += rep["sms_imported"] + rep["mms_imported"]
                omitted += rep["ignored_omitted"]
                continue

            records: list[dict[str, Any]] = []
            if suf == ".json":
                try:
                    raw = json.loads(f.read_text(encoding="utf-8"))
                    if isinstance(raw, list):
                        records = [r for r in raw if isinstance(r, dict)]
                    elif isinstance(raw, dict):
                        for key in ("messages", "items", "records"):
                            if isinstance(raw.get(key), list):
                                records = [r for r in raw[key] if isinstance(r, dict)]
                                break
                except Exception:
                    continue
            elif suf == ".ndjson":
                for line in f.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        try:
                            obj = json.loads(line)
                            if isinstance(obj, dict):
                                records.append(obj)
                        except Exception:
                            continue
            elif suf == ".csv":
                with f.open("r", encoding="utf-8-sig", newline="") as fh:
                    for row in csv.DictReader(fh):
                        records.append(dict(row))

            for idx, rec in enumerate(records):
                text = str(rec.get("text") or rec.get("body") or rec.get("message") or "")
                phone = format_e164_best_effort(
                    str(rec.get("sender_phone") or rec.get("phone") or rec.get("address") or rec.get("from") or "")
                )
                conv_name = str(
                    rec.get("conversation_name") or rec.get("contact_name") or rec.get("sender_name") or phone or f.stem
                )
                conv_id = str(
                    rec.get("conversation_id")
                    or (f"sms_{normalize_phone_digits(phone)}" if normalize_phone_digits(phone) else f"imp_{f.stem}")
                )
                ts_ms = parse_timestamp_to_ms(
                    rec.get("timestamp_ms") or rec.get("timestamp") or rec.get("date") or rec.get("create_time")
                )
                direction = str(rec.get("direction") or rec.get("type") or "").lower()
                is_out = bool(rec.get("is_outgoing")) or direction in ("out", "outgoing", "sent", "2")
                msg_id = str(
                    rec.get("message_id")
                    or f"imp_{ts_ms}_{sha256_bytes(f'{conv_id}|{ts_ms}|{idx}|{text}'.encode('utf-8'))[:14]}"
                )
                protocol = str(rec.get("protocol") or "SMS").upper()
                msg_obj = {
                    "account": account,
                    "conversation_id": conv_id,
                    "conversation_name": conv_name,
                    "message_id": msg_id,
                    "sender_name": "Me" if is_out else str(rec.get("sender_name") or conv_name),
                    "sender_phone": "" if is_out else phone,
                    "is_outgoing": is_out,
                    "is_group": bool(rec.get("is_group", False)),
                    "protocol": protocol,
                    "timestamp_iso": format_timestamp_ms(ts_ms),
                    "timestamp_ms": ts_ms,
                    "text": text,
                    "reactions": rec.get("reactions") or [],
                    "attachments": rec.get("attachments") or [],
                }
                if self.policy.is_message_ignored(msg_obj):
                    omitted += 1
                    continue
                if conv_id not in convs_seen:
                    self.upsert_conversation(
                        account,
                        {
                            "conversation_id": conv_id,
                            "display_name": conv_name,
                            "is_group": bool(rec.get("is_group", False)),
                            "phone_numbers": [phone] if phone else [],
                            "snippet": text[:160],
                            "last_message_ms": ts_ms,
                        },
                    )
                    convs_seen.add(conv_id)
                self.upsert_message(account, msg_obj)
                imported += 1

        return {
            "status": "imported",
            "source": str(src),
            "account": account,
            "files_scanned": len(files),
            "messages_imported": imported,
            "ignored_omitted": omitted,
            "xml_files_imported": len(xml_reports),
            "vault_stats": self.stats(),
        }
