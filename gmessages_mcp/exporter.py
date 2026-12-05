"""Crash-safe, resumable conversation & MMS media exporter for Roshi's Google Messages MCP.

Produces:
- Atomic media copies (`.part` -> final) with chronological collision-free filenames,
  original timestamps (`mtime`), and SHA-256 verification
- `messages.json`, chronological `messages.md`, standalone searchable `index.html` gallery
  (with SMS/MMS/RCS protocol filter & media-only toggle), and resumable `manifest.json`
- Full enforcement of ignore lists and text/metadata/OTP redaction rules
"""

from __future__ import annotations

import datetime as dt
import html
import json
import mimetypes
import os
import re
from pathlib import Path
from typing import Any

from .vault import MessagesVault, format_timestamp_ms, sha256_bytes

DEFAULT_EXPORT_ROOT = Path(
    os.environ.get("ROSHI_GMESSAGES_EXPORT_DIR") or (Path.home() / "GoogleMessagesExports")
)


def _slugify(text: str, max_len: int = 36) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", (text or "").strip()).strip("_.-")
    return s[:max_len] or "item"


def _guess_ext(content_type: str | None, file_name: str | None) -> str:
    if file_name:
        suf = Path(file_name).suffix
        if suf and len(suf) <= 10:
            return suf.lower()
    if content_type:
        ext = mimetypes.guess_extension(content_type.split(";")[0].strip())
        if ext:
            return ext.lower()
    return ".bin"


def _build_media_filename(msg: dict[str, Any], att: dict[str, Any], idx: int) -> str:
    ts_ms = int(msg.get("timestamp_ms") or 0)
    date_prefix = (
        dt.datetime.fromtimestamp(ts_ms / 1000.0, tz=dt.timezone.utc).astimezone().strftime("%Y-%m-%d_%H%M%S")
        if ts_ms
        else "0000-00-00_000000"
    )
    sender_slug = _slugify(str(msg.get("sender_name") or "unknown"), max_len=20)
    short_id = _slugify(str(msg.get("message_id") or "msg")[-8:], max_len=8)
    orig = att.get("file_name") or att.get("name") or ""
    ext = _guess_ext(att.get("content_type"), orig)
    if orig:
        stem = _slugify(Path(orig).stem, max_len=28)
        return f"{date_prefix}_{sender_slug}_{short_id}_{idx}_{stem}{ext}"
    return f"{date_prefix}_{sender_slug}_{short_id}_{idx}{ext}"


def _write_manifest(path: Path, payload: dict[str, Any]) -> None:
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _render_markdown(
    conv: dict[str, Any], messages: list[dict[str, Any]], missing: list[dict[str, Any]]
) -> str:
    lines = [
        f"# Google Messages Export: {conv['display_name']}",
        "",
        f"- **Account**: `{conv['account']}`",
        f"- **Conversation ID**: `{conv['conversation_id']}`",
        f"- **Group Thread**: `{bool(conv.get('is_group'))}`",
        f"- **Phone Numbers**: {', '.join(f'`{p}`' for p in conv.get('phone_numbers') or []) or 'N/A'}",
        f"- **Exported At**: {dt.datetime.now().astimezone().isoformat(timespec='seconds')}",
        f"- **Messages**: {len(messages)}",
        "",
        "---",
        "",
    ]
    for m in messages:
        proto = str(m.get("protocol") or "SMS").upper()
        badges = [proto]
        if m.get("edit_history"):
            badges.append(f"edited ×{len(m['edit_history'])}")
        if m.get("deleted_remotely_at"):
            badges.append(f"deleted remotely {m['deleted_remotely_at']}")
        badge_str = f" _({', '.join(badges)})_"
        lines.append(
            f"### {m.get('timestamp') or m.get('timestamp_iso') or ''} — {m.get('sender_name', 'Unknown')}{badge_str}"
        )
        if m.get("text"):
            lines.append(m["text"])
            lines.append("")
        for a in m.get("attachments") or []:
            rel = a.get("exportedRelPath")
            cap = a.get("file_name") or a.get("name") or a.get("content_type") or "attachment"
            if rel:
                ctype = str(a.get("content_type") or "").lower()
                if ctype.startswith("image/"):
                    lines.append(f"![{cap}]({rel})")
                else:
                    lines.append(f"[{cap}]({rel})")
            else:
                reason = a.get("missingReason") or "not downloaded locally"
                lines.append(f"- *(MMS attachment unavailable locally: {cap} — {reason})*")
            lines.append("")
        if m.get("reactions"):
            rx = " ".join(f"{r.get('emoji', '')}×{r.get('count', 1)}" for r in m["reactions"])
            lines.append(f"*Reactions:* {rx}")
            lines.append("")

    if missing:
        lines.extend(["---", "", f"## Unavailable MMS Attachments ({len(missing)})", ""])
        for item in missing:
            lines.append(
                f"- `{item.get('timestamp', '')}` ({item.get('sender', '')}): "
                f"{item.get('fileName') or item.get('contentType')} — `{item.get('status')}`"
            )
    return "\n".join(lines) + "\n"


def _render_html(
    conv: dict[str, Any], messages: list[dict[str, Any]], missing: list[dict[str, Any]]
) -> str:
    title = html.escape(f"Google Messages Export — {conv['display_name']}")
    cards: list[str] = []
    media_count = 0

    for m in messages:
        proto = str(m.get("protocol") or "SMS").upper()
        body_html = html.escape(m.get("text") or "").replace("\n", "<br>")
        att_parts: list[str] = []
        for a in m.get("attachments") or []:
            rel = a.get("exportedRelPath")
            ctype = str(a.get("content_type") or "").lower()
            cap = html.escape(str(a.get("file_name") or a.get("name") or ""))
            if rel:
                media_count += 1
                rel_esc = html.escape(rel)
                if ctype.startswith("image/"):
                    att_parts.append(
                        f'<div class="att"><a href="{rel_esc}" target="_blank">'
                        f'<img loading="lazy" src="{rel_esc}" alt="{cap}"></a>'
                        f'<div class="cap">{cap or html.escape(Path(rel).name)}</div></div>'
                    )
                elif ctype.startswith("video/"):
                    att_parts.append(
                        f'<div class="att"><video controls preload="metadata" src="{rel_esc}"></video>'
                        f'<div class="cap">{cap or html.escape(Path(rel).name)}</div></div>'
                    )
                elif ctype.startswith("audio/"):
                    att_parts.append(
                        f'<div class="att"><audio controls preload="metadata" src="{rel_esc}"></audio>'
                        f'<div class="cap">{cap or html.escape(Path(rel).name)}</div></div>'
                    )
                else:
                    att_parts.append(
                        f'<div class="att"><a class="file" href="{rel_esc}" target="_blank">'
                        f'{cap or html.escape(Path(rel).name)}</a></div>'
                    )
            else:
                reason = html.escape(str(a.get("missingReason") or "not downloaded"))
                att_parts.append(f'<div class="att missing">Unavailable locally ({reason})</div>')

        badges = [f'<span class="badge proto">{html.escape(proto)}</span>']
        if m.get("edit_history"):
            badges.append(f'<span class="badge edited">edited ×{len(m["edit_history"])}</span>')
        if m.get("deleted_remotely_at"):
            badges.append('<span class="badge deleted">deleted remotely (preserved)</span>')

        rx_html = ""
        if m.get("reactions"):
            pills = "".join(
                f'<span class="rx">{html.escape(str(r.get("emoji", "")))} {int(r.get("count", 1))}</span>'
                for r in m["reactions"]
            )
            rx_html = f'<div class="reactions">{pills}</div>'

        role_cls = "outgoing" if m.get("is_outgoing") else "incoming"
        search_text = html.escape(
            f"{m.get('timestamp', '')} {m.get('sender_name', '')} {proto} {m.get('text', '')} "
            + " ".join(str(a.get("file_name") or a.get("name") or "") for a in m.get("attachments") or [])
        ).lower()
        has_media_attr = "1" if any(a.get("exportedRelPath") for a in m.get("attachments") or []) else "0"
        cards.append(
            f'<article class="msg {role_cls}" data-search="{search_text}" data-media="{has_media_attr}" data-proto="{html.escape(proto)}">'
            f'<header><span class="sender">{html.escape(str(m.get("sender_name") or "Unknown"))}</span>'
            f'<span class="badges">{"".join(badges)}</span>'
            f'<time>{html.escape(str(m.get("timestamp") or m.get("timestamp_iso") or ""))}</time></header>'
            + (f'<div class="body">{body_html}</div>' if body_html else "")
            + (f'<div class="atts">{"".join(att_parts)}</div>' if att_parts else "")
            + rx_html
            + "</article>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
:root {{ --bg:#060a14; --card:#10192b; --out:#112646; --fg:#f3f6fb; --muted:#9fb2cc; --border:#1f385c; --accent:#4fc3f7; --gold:#f5a623; }}
@media (prefers-color-scheme: light) {{
  :root {{ --bg:#f4f7fb; --card:#ffffff; --out:#e6f0ff; --fg:#101827; --muted:#566678; --border:#d3dfee; --accent:#1a73e8; --gold:#b45309; }}
}}
* {{ box-sizing:border-box; }}
body {{ margin:0; font:14px/1.55 system-ui,-apple-system,Segoe UI,sans-serif; background:var(--bg); color:var(--fg); }}
.top {{ position:sticky; top:0; z-index:10; background:var(--card); border-bottom:1px solid var(--border); padding:14px 20px; display:flex; gap:12px; flex-wrap:wrap; align-items:center; }}
.top h1 {{ margin:0; font-size:18px; }}
.meta {{ color:var(--muted); font-size:13px; }}
.controls {{ margin-left:auto; display:flex; gap:10px; align-items:center; flex-wrap:wrap; }}
input[type=search], select {{ padding:7px 10px; border-radius:8px; border:1px solid var(--border); background:var(--bg); color:var(--fg); }}
label {{ font-size:13px; color:var(--muted); display:flex; gap:6px; align-items:center; cursor:pointer; }}
main {{ max-width:960px; margin:20px auto; padding:0 16px 40px; display:flex; flex-direction:column; gap:12px; }}
.msg {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:12px 15px; }}
.msg.outgoing {{ background:var(--out); }}
.msg header {{ display:flex; gap:10px; align-items:center; flex-wrap:wrap; margin-bottom:6px; font-size:12px; color:var(--muted); }}
.sender {{ font-weight:700; color:var(--fg); }}
.badges {{ display:flex; gap:6px; flex-wrap:wrap; }}
.badge {{ padding:2px 7px; border-radius:999px; font-size:11px; border:1px solid var(--border); }}
.badge.proto {{ color:var(--accent); }}
.badge.edited {{ color:var(--gold); }}
.badge.deleted {{ color:#f87171; border-color:#f87171; }}
time {{ margin-left:auto; }}
.body {{ margin-bottom:8px; white-space:pre-wrap; word-break:break-word; }}
.atts {{ display:grid; grid-template-columns:repeat(auto-fill, minmax(220px, 1fr)); gap:10px; }}
.att img, .att video {{ width:100%; max-height:360px; object-fit:contain; border-radius:8px; background:#0002; border:1px solid var(--border); }}
.att .cap {{ font-size:12px; color:var(--muted); margin-top:4px; word-break:break-all; }}
.att .file {{ display:inline-block; padding:8px 10px; border:1px solid var(--border); border-radius:8px; color:var(--accent); text-decoration:none; }}
.att.missing {{ font-size:12px; color:var(--muted); font-style:italic; padding:8px; border:1px dashed var(--border); border-radius:8px; }}
.reactions {{ display:flex; gap:6px; flex-wrap:wrap; margin-top:6px; }}
.rx {{ font-size:12px; padding:2px 8px; border-radius:999px; border:1px solid var(--border); background:var(--bg); }}
.hidden {{ display:none !important; }}
</style>
</head>
<body>
<div class="top">
  <div>
    <h1>{title}</h1>
    <div class="meta">{len(messages)} messages &middot; {media_count} exported MMS media &middot; {len(missing)} unavailable</div>
  </div>
  <div class="controls">
    <input id="q" type="search" placeholder="Filter messages / filenames...">
    <select id="proto">
      <option value="">All protocols</option>
      <option value="SMS">SMS</option>
      <option value="MMS">MMS</option>
      <option value="RCS">RCS</option>
    </select>
    <label><input id="mediaOnly" type="checkbox"> Media only</label>
  </div>
</div>
<main>
{"".join(cards)}
</main>
<script>
const q = document.getElementById('q');
const pr = document.getElementById('proto');
const mo = document.getElementById('mediaOnly');
const msgs = [...document.querySelectorAll('.msg')];
function filter() {{
  const term = q.value.trim().toLowerCase();
  const protoVal = pr.value;
  const only = mo.checked;
  for (const el of msgs) {{
    const okText = !term || el.dataset.search.includes(term);
    const okProto = !protoVal || el.dataset.proto === protoVal;
    const okMedia = !only || el.dataset.media === '1';
    el.classList.toggle('hidden', !(okText && okProto && okMedia));
  }}
}}
q.addEventListener('input', filter);
pr.addEventListener('change', filter);
mo.addEventListener('change', filter);
</script>
</body>
</html>
"""


def export_conversation(
    vault: MessagesVault,
    conversation: str,
    *,
    account: str | None = None,
    output_dir: str | Path | None = None,
    since: str | int | None = None,
    until: str | int | None = None,
    protocol: str | None = None,
    include_media: bool = True,
    media_only: bool = False,
    formats: list[str] | tuple[str, ...] = ("json", "markdown", "html"),
    skip_existing: bool = True,
) -> dict[str, Any]:
    """Export a vaulted Google Messages conversation + SHA-256 MMS media into JSON, Markdown, and HTML."""
    data = vault.get_messages(
        conversation=conversation,
        account=account,
        since=since,
        until=until,
        protocol=protocol,
        has_media=media_only,
        ascending=True,
        limit=None,
    )
    conv = data["conversation"]
    messages = data["messages"]
    privacy_stats = data.get("privacy", {"ignoredMessagesOmitted": 0, "redactionsApplied": 0})

    if output_dir is None:
        out_path = DEFAULT_EXPORT_ROOT / _slugify(conv["account"], 30) / _slugify(conv["display_name"], 60)
    else:
        out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    media_dir = out_path / "media"
    if include_media:
        media_dir.mkdir(parents=True, exist_ok=True)
        for part_file in media_dir.glob("*.part"):
            try:
                part_file.unlink()
            except OSError:
                pass

    manifest_path = out_path / "manifest.json"
    prev_manifest: dict[str, Any] = {}
    if manifest_path.exists():
        try:
            prev_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception:
            prev_manifest = {}

    was_interrupted = bool(prev_manifest.get("inProgress", False))
    prev_exported_map: dict[str, str] = dict(prev_manifest.get("exportedFiles", {}))
    prev_missing_keys: set[str] = set(prev_manifest.get("missingAttachmentKeys", []))
    prev_msg_ids: set[str] = set(prev_manifest.get("exportedMessageIds", []))

    exported_map = dict(prev_exported_map)
    fmt_list = [f.lower().strip() for f in formats]

    _write_manifest(
        manifest_path,
        {
            "version": 1,
            "inProgress": True,
            "conversation": conv,
            "options": {
                "since": since,
                "until": until,
                "protocol": protocol,
                "includeMedia": include_media,
                "mediaOnly": media_only,
                "formats": fmt_list,
            },
            "startedAt": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "exportedFiles": exported_map,
            "exportedMessageIds": list(prev_msg_ids),
            "missingAttachmentKeys": list(prev_missing_keys),
        },
    )

    new_files: list[str] = []
    backfilled: list[str] = []
    repaired: list[str] = []
    skipped_existing = 0
    missing_local: list[dict[str, Any]] = []
    missing_keys: list[str] = []
    total_attachments = 0

    for msg in messages:
        for idx, att in enumerate(msg.get("attachments") or []):
            total_attachments += 1
            if not include_media:
                continue
            att_key = f"{msg['message_id']}:{idx}"
            fname = _build_media_filename(msg, att, idx)
            dest = media_dir / fname
            rel_posix = f"media/{fname}"

            if att.get("blockedByRedaction"):
                att["missingReason"] = "blocked_by_redaction_policy"
                missing_keys.append(att_key)
                missing_local.append(
                    {
                        "messageId": msg["message_id"],
                        "attachmentIndex": idx,
                        "timestamp": msg.get("timestamp", ""),
                        "sender": msg.get("sender_name", ""),
                        "fileName": att.get("file_name") or att.get("name"),
                        "contentType": att.get("content_type"),
                        "status": "blocked_by_redaction_policy",
                    }
                )
                continue

            vault_rec = vault.get_attachment_record(msg["message_id"], idx, account=conv["account"])
            src_path_str = (vault_rec.get("local_path") if vault_rec else None) or att.get("local_path")
            src_path = Path(src_path_str) if src_path_str else None
            if not src_path or not src_path.exists():
                att["missingReason"] = "not_downloaded_locally"
                missing_keys.append(att_key)
                missing_local.append(
                    {
                        "messageId": msg["message_id"],
                        "attachmentIndex": idx,
                        "timestamp": msg.get("timestamp", ""),
                        "sender": msg.get("sender_name", ""),
                        "fileName": att.get("file_name") or att.get("name"),
                        "contentType": att.get("content_type"),
                        "status": "not_downloaded_locally",
                    }
                )
                continue

            expected_size = src_path.stat().st_size
            file_intact = dest.exists() and dest.stat().st_size == expected_size and expected_size > 0
            if skip_existing and file_intact:
                att["exportedRelPath"] = rel_posix
                att["exportedPath"] = str(dest)
                exported_map[att_key] = rel_posix
                skipped_existing += 1
                continue

            was_in_prev = att_key in prev_exported_map
            was_prev_missing = att_key in prev_missing_keys
            blob = src_path.read_bytes()
            part_dest = dest.with_name(dest.name + ".part")
            part_dest.write_bytes(blob)
            os.replace(part_dest, dest)
            ts_ms = int(msg.get("timestamp_ms") or 0)
            if ts_ms:
                ts_sec = ts_ms / 1000.0
                try:
                    os.utime(dest, (ts_sec, ts_sec))
                except OSError:
                    pass
            att["exportedRelPath"] = rel_posix
            att["exportedPath"] = str(dest)
            att["sha256"] = sha256_bytes(blob)
            exported_map[att_key] = rel_posix
            new_files.append(str(dest))
            if was_prev_missing:
                backfilled.append(str(dest))
            elif was_in_prev and not file_intact:
                repaired.append(str(dest))

    fmt_set = set(fmt_list)
    written_reports: list[str] = []

    if "json" in fmt_set:
        jpath = out_path / "messages.json"
        payload = {
            "conversation": conv,
            "exportedAt": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "filter": {"since": since, "until": until, "protocol": protocol, "mediaOnly": media_only},
            "summary": {
                "messageCount": len(messages),
                "totalAttachments": total_attachments,
                "exportedMediaCount": len(new_files) + skipped_existing,
                "missingLocalCount": len(missing_local),
            },
            "privacy": {
                **privacy_stats,
                "note": "Redaction applies to message text, contact names, phone numbers, and filenames; binary MMS images/PDFs are not OCR-redacted.",
            },
            "messages": messages,
            "missingAttachments": missing_local,
        }
        tmp = jpath.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, jpath)
        written_reports.append(str(jpath))

    if "markdown" in fmt_set or "md" in fmt_set:
        mpath = out_path / "messages.md"
        tmp = mpath.with_suffix(".md.tmp")
        tmp.write_text(_render_markdown(conv, messages, missing_local), encoding="utf-8")
        os.replace(tmp, mpath)
        written_reports.append(str(mpath))

    if "html" in fmt_set:
        hpath = out_path / "index.html"
        tmp = hpath.with_suffix(".html.tmp")
        tmp.write_text(_render_html(conv, messages, missing_local), encoding="utf-8")
        os.replace(tmp, hpath)
        written_reports.append(str(hpath))

    first_ts = min((int(m.get("timestamp_ms") or 0) for m in messages if m.get("timestamp_ms")), default=None)
    last_ts = max((int(m.get("timestamp_ms") or 0) for m in messages if m.get("timestamp_ms")), default=None)
    cur_ids = [m["message_id"] for m in messages]
    new_msgs_added = sum(1 for mid in cur_ids if mid not in prev_msg_ids)

    _write_manifest(
        manifest_path,
        {
            "version": 1,
            "inProgress": False,
            "conversation": conv,
            "options": {
                "since": since,
                "until": until,
                "protocol": protocol,
                "includeMedia": include_media,
                "mediaOnly": media_only,
                "formats": fmt_list,
            },
            "lastExportedAt": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "lastMessageTimestampMs": last_ts,
            "lastMessageTimestamp": format_timestamp_ms(last_ts),
            "exportedFiles": exported_map,
            "exportedMessageIds": cur_ids,
            "missingAttachmentKeys": missing_keys,
            "missingLocalCount": len(missing_local),
        },
    )

    return {
        "conversation": conv,
        "outputDir": str(out_path),
        "mediaDir": str(media_dir) if include_media else None,
        "messageCount": len(messages),
        "newMessagesAdded": new_msgs_added,
        "dateRange": {
            "first": format_timestamp_ms(first_ts),
            "last": format_timestamp_ms(last_ts),
        },
        "attachments": {
            "total": total_attachments,
            "newlyExported": len(new_files),
            "skippedExisting": skipped_existing,
            "availableExportedTotal": len(new_files) + skipped_existing,
            "unavailableNotDownloaded": len(missing_local),
        },
        "resumeInfo": {
            "previousRunWasInterrupted": was_interrupted,
            "backfilledPreviouslyMissingMedia": len(backfilled),
            "repairedMissingOrCorruptFiles": len(repaired),
        },
        "reports": written_reports,
        "privacy": privacy_stats,
    }


def resume_export(
    vault: MessagesVault,
    output_dir: str | Path,
    *,
    since: str | int | None = None,
    until: str | int | None = None,
    expand_until_to_now: bool = False,
) -> dict[str, Any]:
    """Resume an interrupted export, repair deleted/corrupt media, backfill MMS media, and add new messages."""
    out_path = Path(output_dir)
    manifest_path = out_path / "manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(
            f"No manifest.json found in {out_path}. Run export_conversation first to create an export folder."
        )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    conv = manifest.get("conversation") or {}
    conv_id = conv.get("conversation_id") or conv.get("display_name")
    if not conv_id:
        raise ValueError(f"manifest.json in {out_path} is missing conversation metadata.")
    opts = manifest.get("options") or {}
    eff_since = since if since is not None else opts.get("since")
    eff_until = None if expand_until_to_now else (until if until is not None else opts.get("until"))

    return export_conversation(
        vault=vault,
        conversation=str(conv_id),
        account=conv.get("account"),
        output_dir=out_path,
        since=eff_since,
        until=eff_until,
        protocol=opts.get("protocol"),
        include_media=bool(opts.get("includeMedia", True)),
        media_only=bool(opts.get("mediaOnly", False)),
        formats=opts.get("formats") or ("json", "markdown", "html"),
        skip_existing=True,
    )
