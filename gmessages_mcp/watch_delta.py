"""Pure-stdlib, Zero-PII delta-watch snapshot hashing, diffing, optional Emissary cadence
registration, and Antigravity conversation auto-star helpers for Roshi's Google Messages MCP.

Design invariants:
- Pure Python standard library only (zero external deps, zero background threads).
- Crash-safe atomic JSON writes (`O_CREAT | O_EXCL` unique temp + `os.fsync` + `os.replace`,
  symlink refusal, Windows reserved device-name refusal, mode `0o600` on POSIX).
- Normalizes volatile UI chrome and relative timestamps before SHA-256 delta hashing so
  1-minute adaptive burst probes avoid false positives.
- Optionally registers adaptive burst channels with `roshi-emissary-mcp`
  (`https://roshi.emissary.local/api/v1/cadence/channel`) and optionally stars/unstars
  the owning Antigravity conversation (`ConversationService/UpdateConversation`). Both degrade
  gracefully when offline or running standalone.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

DEFAULT_BURST_OFFSETS: list[int] = [60 * i for i in range(1, 11)] + [900, 1200, 3000]
DEFAULT_BASELINE_SECONDS: int = 3600
DEFAULT_MIN_DELAY_SECONDS: int = 15

_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _is_windows_reserved_component(name: str) -> bool:
    if not name or name in (".", ".."):
        return False
    if name.endswith(".") or name.endswith(" "):
        return True
    stem = name.split(".", 1)[0].strip().upper()
    return stem in _WINDOWS_RESERVED_NAMES


def atomic_write_json(
    path: Path | str,
    data: Any,
    *,
    indent: int = 2,
    ensure_ascii: bool = False,
    mode: int = 0o600,
) -> Path:
    """Crash-safe atomic JSON write refusing symlinks and Windows reserved names."""
    target = Path(path).expanduser()
    if _is_windows_reserved_component(target.name):
        raise ValueError(f"Refusing unsafe Windows reserved filename: {target.name!r}")
    if os.path.islink(target):
        raise ValueError(f"Refusing to write through symlink target: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(data, indent=indent, ensure_ascii=ensure_ascii) + "\n").encode("utf-8")
    tmp = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(str(tmp), flags, mode)
    try:
        try:
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError(f"Short write while writing {tmp}")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)
        if os.name != "nt":
            try:
                os.chmod(tmp, mode)
            except OSError:
                pass
        os.replace(tmp, target)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    if os.name != "nt":
        try:
            os.chmod(target, mode)
        except OSError:
            pass
    return target


def read_json_file(path: Path | str) -> Any:
    """Read UTF-8 JSON file, stripping an optional UTF-8 BOM."""
    raw = Path(path).read_text(encoding="utf-8")
    if raw.startswith("\ufeff"):
        raw = raw[1:]
    return json.loads(raw)


def normalize_delta_text(text: str) -> str:
    """Strip volatile relative timestamps and unread/typing UI chrome before hashing."""
    s = str(text or "")
    s = re.sub(r"\bUnread(?=[A-Za-z_])|\bUnread\b", "", s)
    s = re.sub(r"(?:_+|[^\n,]{1,40})\s+is typing\b", "", s, flags=re.IGNORECASE)
    s = re.sub(r"\b\d{1,2}:\d{2}\s*(?:AM|PM)\b", "<T>", s, flags=re.IGNORECASE)
    s = re.sub(
        r"\b\d+\s*(?:s|sec|secs|m|min|mins|h|hr|hrs|hour|hours|d|day|days)\s*(?:ago)?\b",
        "<T>",
        s,
        flags=re.IGNORECASE,
    )
    s = re.sub(r"\b(?:Just now|Now)\b", "<T>", s, flags=re.IGNORECASE)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def compute_delta_hash(value: Any, *, window_chars: int = 600) -> str:
    """Compute a stable 16-hex SHA-256 delta hash over normalized text or structured fields."""
    if isinstance(value, (dict, list, tuple)):
        canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        norm = normalize_delta_text(canonical)
    else:
        norm = normalize_delta_text(str(value or ""))
    if window_chars > 0 and len(norm) > window_chars:
        norm = norm[-window_chars:]
    return hashlib.sha256(norm.encode("utf-8", errors="ignore")).hexdigest()[:16]


def default_delta_snapshot_path(state_dir: Path | str, account: str = "default") -> Path:
    safe_acct = re.sub(r"[^A-Za-z0-9._-]+", "_", (account or "default").strip()).strip("_") or "default"
    return Path(state_dir).expanduser() / f"delta_probe_snapshots_{safe_acct}.json"


def load_delta_snapshots(path: Path | str) -> dict[str, dict[str, Any]]:
    p = Path(path).expanduser()
    if not p.is_file():
        return {}
    try:
        raw = read_json_file(p)
        if isinstance(raw, dict):
            return {str(k): dict(v) for k, v in raw.items() if isinstance(v, dict)}
    except Exception:
        pass
    return {}


def save_delta_snapshots(path: Path | str, snapshots: dict[str, dict[str, Any]]) -> Path:
    return atomic_write_json(path, snapshots, indent=2, ensure_ascii=False, mode=0o600)


def diff_delta_snapshots(
    prev_snapshots: dict[str, dict[str, Any]] | None,
    current_items: Iterable[dict[str, Any]],
    *,
    key_field: str = "conversation_id",
    hash_field: str = "hash",
    unread_field: str = "unread_count",
    hot_ids: Iterable[str] = (),
    force_all: bool = False,
    unmapped_unread: bool = False,
) -> dict[str, Any]:
    """Compare lightweight item descriptors against saved hashes to skip dormant unchanged items.

    Safety invariants:
    - Cold-cache items (missing previous hash) are always fetched once.
    - Hot items and unread items are always selected.
    - Sets `full_sweep=True` when `force_all=True`, `unmapped_unread=True`, or when an unread
      item has no prior snapshot entry.
    """
    prev = prev_snapshots if isinstance(prev_snapshots, dict) else {}
    items = [dict(x) for x in current_items if str(x.get(key_field) or "").strip()]
    hot_low = {str(h).strip().lower() for h in (hot_ids or ()) if str(h).strip()}

    fallback_reason = ""
    if force_all:
        fallback_reason = "force_all"
    elif unmapped_unread:
        fallback_reason = "unmapped_unread"
    else:
        for item in items:
            iid = str(item.get(key_field) or "").strip()
            is_unread = bool(item.get(unread_field))
            old_hash = str((prev.get(iid) or {}).get("hash") or "")
            if is_unread and not old_hash:
                fallback_reason = "unmapped_unread"
                break

    to_fetch_ids: list[str] = []
    skipped_ids: list[str] = []
    changed_ids: list[str] = []
    cold_ids: list[str] = []
    unread_ids: list[str] = []
    matched_hot_ids: list[str] = []
    reasons_by_id: dict[str, list[str]] = {}
    next_snapshots: dict[str, dict[str, Any]] = {k: dict(v) for k, v in prev.items()}
    checked_at = utc_now_iso()

    for item in items:
        iid = str(item.get(key_field) or "").strip()
        cur_hash = str(item.get(hash_field) or "")
        if not cur_hash:
            cur_hash = compute_delta_hash(
                {
                    "label": item.get("display_name") or item.get("name") or iid,
                    "snippet": item.get("snippet") or "",
                    "unread": int(bool(item.get(unread_field))),
                }
            )
        prev_entry = prev.get(iid) or {}
        old_hash = str(prev_entry.get("hash") or "")
        is_cold = not bool(old_hash)
        is_changed = bool(old_hash and cur_hash and cur_hash != old_hash)
        is_unread = bool(item.get(unread_field))
        label_low = str(item.get("display_name") or item.get("name") or "").strip().lower()
        is_hot = (iid.lower() in hot_low) or (bool(label_low) and label_low in hot_low)

        if is_cold:
            cold_ids.append(iid)
        if is_changed:
            changed_ids.append(iid)
        if is_unread:
            unread_ids.append(iid)
        if is_hot:
            matched_hot_ids.append(iid)

        reasons = [
            r
            for r, flag in (
                (fallback_reason, bool(fallback_reason)),
                ("hot", is_hot),
                ("unread", is_unread),
                ("cold_cache", is_cold),
                ("changed", is_changed),
            )
            if flag
        ]
        if reasons:
            to_fetch_ids.append(iid)
            reasons_by_id[iid] = reasons
        else:
            skipped_ids.append(iid)

        next_snapshots[iid] = {
            **prev_entry,
            "hash": cur_hash,
            "unread": is_unread,
            "changed": is_changed,
            "cold_cache": is_cold,
            "skipped_dormant": not bool(reasons),
            "checked_at": checked_at,
        }

    return {
        "full_sweep": bool(fallback_reason),
        "fallback_reason": fallback_reason,
        "to_fetch_ids": to_fetch_ids,
        "skipped_ids": skipped_ids,
        "changed_ids": changed_ids,
        "cold_ids": cold_ids,
        "unread_ids": unread_ids,
        "hot_ids": matched_hot_ids,
        "reasons_by_id": reasons_by_id,
        "next_snapshots": next_snapshots,
        "checked_at": checked_at,
    }


def build_default_probe_command(
    *,
    account: str | None = None,
    hot_items: Iterable[str] = (),
    hot_flag: str = "--hot-conversation",
    module_cli: str = "gmessages_mcp.cli",
) -> list[str]:
    cmd = [sys.executable, "-m", module_cli, "watch", "probe"]
    if account:
        cmd.extend(["--account", str(account).strip()])
    for item in hot_items:
        s = str(item or "").strip()
        if s:
            cmd.extend([hot_flag, s])
    return cmd


def maybe_register_emissary_cadence(
    cadence_spec: bool | dict[str, Any] | None,
    *,
    account: str | None = None,
    conversation: str | None = None,
    rule_name: str = "",
    channel: str = "sms",
    label_prefix: str = "Google Messages",
    module_cli: str = "gmessages_mcp.cli",
    hot_flag: str = "--hot-conversation",
) -> dict[str, Any]:
    """Optionally register an adaptive burst channel in `roshi-emissary-mcp`."""
    if not cadence_spec:
        return {"requested": False, "registered": False}

    from .roshi_ecosystem import register_emissary_cadence_channel

    cfg: dict[str, Any] = dict(cadence_spec) if isinstance(cadence_spec, dict) else {}
    eff_channel = str(cfg.get("channel") or channel).strip().lower() or channel
    eff_label = str(
        cfg.get("label") or (f"{label_prefix} ({rule_name})" if rule_name else label_prefix)
    ).strip()
    offsets = cfg.get("burst_offsets")
    if offsets is None:
        burst_offsets = list(DEFAULT_BURST_OFFSETS)
    else:
        burst_offsets = [int(x) for x in offsets if int(x) > 0]
    baseline_seconds = int(cfg.get("baseline_seconds") or DEFAULT_BASELINE_SECONDS)
    min_delay_seconds = int(cfg.get("min_delay_seconds") or DEFAULT_MIN_DELAY_SECONDS)
    probe_timeout_seconds = (
        int(cfg["probe_timeout_seconds"]) if cfg.get("probe_timeout_seconds") is not None else 90
    )
    hot_list = [conversation] if conversation else []
    probe_command = cfg.get("probe_command")
    if probe_command is None:
        probe_command = build_default_probe_command(
            account=account,
            hot_items=hot_list,
            hot_flag=hot_flag,
            module_cli=module_cli,
        )
    elif isinstance(probe_command, list):
        probe_command = [str(x) for x in probe_command if str(x).strip()]
    else:
        probe_command = []

    res = register_emissary_cadence_channel(
        channel=eff_channel,
        label=eff_label,
        account=str(account or cfg.get("account") or ""),
        burst_offsets=burst_offsets,
        baseline_seconds=baseline_seconds,
        min_delay_seconds=min_delay_seconds,
        enabled=bool(cfg.get("enabled", True)),
        probe_command=probe_command,
        probe_timeout_seconds=probe_timeout_seconds,
    )
    return {
        "requested": True,
        "channel": eff_channel,
        "baseline_seconds": baseline_seconds,
        "burst_offsets": burst_offsets,
        "min_delay_seconds": min_delay_seconds,
        "probe_command": probe_command,
        **res,
    }


def _call_conversation_service(
    method: str,
    payload: dict[str, Any],
    *,
    ls_address: str = "",
    csrf_token: str = "",
) -> dict[str, Any] | None:
    addr = (ls_address or os.environ.get("ANTIGRAVITY_LS_ADDRESS") or "").strip()
    csrf = (csrf_token or os.environ.get("ANTIGRAVITY_CSRF_TOKEN") or "").strip()
    if not addr or not csrf:
        return None
    host = addr.split(":", 1)[0].strip().lower()
    if host not in ("127.0.0.1", "localhost", "::1", "[::1]"):
        return None
    url = f"http://{addr}/product.v1.ConversationService/{method}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Connect-Protocol-Version": "1",
            "x-antigravity-csrf-token": csrf,
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=5.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def maybe_star_conversation(
    conversation_id: str | None = None,
    *,
    starred: bool = True,
    ls_address: str = "",
    csrf_token: str = "",
) -> dict[str, Any]:
    """Star or unstar an Antigravity conversation via `ConversationService/UpdateConversation`.

    Degrades gracefully outside Antigravity (`status='skipped'`). Preserves `was_already_starred`
    when starring so disabling/deleting a watch rule never removes a pre-existing user star.
    """
    cid = str(conversation_id or os.environ.get("ANTIGRAVITY_CONVERSATION_ID") or "").strip()
    if not cid:
        return {"status": "skipped", "reason": "missing_conversation_id"}
    try:
        if starred:
            current = _call_conversation_service(
                "GetConversation",
                {"conversationId": cid},
                ls_address=ls_address,
                csrf_token=csrf_token,
            )
            if current is None:
                return {"status": "skipped", "reason": "no_ls_env", "conversation_id": cid}
            was_starred = bool((current.get("annotations") or {}).get("starred"))
            if not was_starred:
                _call_conversation_service(
                    "UpdateConversation",
                    {"conversationId": cid, "annotations": {"starred": True}},
                    ls_address=ls_address,
                    csrf_token=csrf_token,
                )
            return {
                "status": "starred",
                "conversation_id": cid,
                "was_already_starred": was_starred,
                "changed": not was_starred,
            }

        res = _call_conversation_service(
            "UpdateConversation",
            {"conversationId": cid, "annotations": {"starred": False}},
            ls_address=ls_address,
            csrf_token=csrf_token,
        )
        if res is None:
            return {"status": "skipped", "reason": "no_ls_env", "conversation_id": cid}
        return {"status": "unstarred", "conversation_id": cid, "changed": True}
    except Exception as exc:
        return {"status": "error", "conversation_id": cid, "error": str(exc)}


def should_unstar_for_rule(
    rules: Iterable[dict[str, Any]],
    target: dict[str, Any],
    *,
    id_key: str = "id",
) -> str:
    """Return `conversationId` to unstar only when this rule added the star and no other enabled rule shares it."""
    meta = target.get("autoStar") if isinstance(target.get("autoStar"), dict) else {}
    if not meta.get("enabled") or not meta.get("autoStarred") or meta.get("wasAlreadyStarred"):
        return ""
    cid = str(meta.get("conversationId") or "").strip()
    if not cid:
        return ""
    target_id = target.get(id_key)
    for other in rules:
        if other.get(id_key) == target_id:
            continue
        if not other.get("enabled", True):
            continue
        ometa = other.get("autoStar") if isinstance(other.get("autoStar"), dict) else {}
        if ometa.get("enabled") and str(ometa.get("conversationId") or "").strip() == cid:
            return ""
    return cid


def build_probe_envelope(
    *,
    status: str,
    checked_at: str,
    elapsed_seconds: float,
    checked_items: list[str],
    skipped_items: list[str],
    changed_items: list[str],
    unseen_incoming: list[dict[str, Any]],
    unseen_ids: list[str],
    any_changed: bool,
    new_activity: bool | None = None,
    errors: list[dict[str, Any]] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Build the canonical Emissary-compatible probe response payload."""
    out: dict[str, Any] = {
        "status": status,
        "checked_at": checked_at,
        "elapsed_seconds": round(float(elapsed_seconds), 2),
        "checked_items": list(checked_items),
        "skipped_items": list(skipped_items),
        "changed_items": list(changed_items),
        "unseen_incoming": list(unseen_incoming),
        "unseen_ids": list(unseen_ids),
        "any_changed": bool(any_changed),
        "new_activity": bool(any_changed or unseen_incoming) if new_activity is None else bool(new_activity),
        "errors": list(errors or []),
    }
    out.update(extra)
    return out
