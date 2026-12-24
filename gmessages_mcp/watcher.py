"""Declarative watch & trigger automation engine + local scheduled SMS/MMS outbox for Roshi's Google Messages MCP.

Watches connected Google Messages threads (or vaulted changes) for:
- `message_added`: Brand-new SMS/MMS/RCS message arrived
- `message_edited`: Existing RCS message was edited remotely (original preserved in vault)
- `message_deleted`: Previously seen message vanished remotely (preserved in vault)
- `mms_received`: Message arrived with MMS/RCS photo, video, audio, or file attachments

Executes one or more declarative actions (all template vars & `GMESSAGES_*` env vars redacted first):
- `reply`: Auto-reply SMS/MMS/RCS inside the same conversation
- `react`: Auto-add an RCS emoji reaction
- `sync`: Sync conversation + MMS media into local SHA-256 vault
- `export`: Incrementally export the conversation to JSON/Markdown/HTML
- `webhook`: POST a redacted JSON summary to any HTTPS webhook URL
- `antigravity_task`: Spawn an Antigravity conversation via local `ConversationService`
- `command`: Run any local CLI/Codex/Python/Roshi-Speech script with redacted `GMESSAGES_*` env vars

Also includes the Local Scheduled SMS/MMS Outbox Queue (`schedule_message`, `list_scheduled`,
`cancel_scheduled`, `process_outbox`).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any

import httpx

from .client import GoogleMessagesClient
from .exporter import export_conversation
from .policy import DEFAULT_STATE_DIR, PrivacyPolicy, normalize_phone_digits
from .vault import MessagesVault, format_timestamp_ms, now_iso, parse_timestamp_filter
from .watch_delta import (
    maybe_register_emissary_cadence,
    maybe_star_conversation,
    should_unstar_for_rule,
)

VALID_EVENTS = ("message_added", "message_edited", "message_deleted", "mms_received")
VALID_ACTIONS = ("reply", "react", "sync", "export", "webhook", "antigravity_task", "command")


class _SafeDict(dict[str, str]):
    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


def _render_template(template: str, ctx: dict[str, Any]) -> str:
    safe = _SafeDict({k: ("" if v is None else str(v)) for k, v in ctx.items()})
    return template.format_map(safe)


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


class MessagesWatchEngine:
    """Declarative watch engine, live background daemon, and scheduled SMS/MMS outbox."""

    def __init__(
        self,
        client: GoogleMessagesClient,
        vault: MessagesVault,
        policy: PrivacyPolicy,
        *,
        state_dir: Path | str | None = None,
    ) -> None:
        self.client = client
        self.vault = vault
        self.policy = policy
        env_dir = os.environ.get("ROSHI_GMESSAGES_STATE_DIR")
        base = Path(state_dir) if state_dir else (Path(env_dir) if env_dir else DEFAULT_STATE_DIR)
        self.rules_path = base / "watch_rules.json"
        self.state_path = base / "watch_state.json"
        self.outbox_path = base / "outbox.json"

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._poll_interval: float = 20.0
        self._last_poll_at: str = ""
        self._last_error: str = ""
        self._polls_completed: int = 0

    # ------------------------------------------------------------------
    # Rule Storage & CRUD
    # ------------------------------------------------------------------

    def _load_rules(self) -> list[dict[str, Any]]:
        if not self.rules_path.exists():
            return []
        try:
            data = json.loads(self.rules_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("rules"), list):
                return data["rules"]
            if isinstance(data, list):
                return data
        except Exception:
            pass
        return []

    def _save_rules(self, rules: list[dict[str, Any]]) -> None:
        _atomic_write_json(self.rules_path, {"version": 1, "updatedAt": now_iso(), "rules": rules})

    def _load_state(self) -> dict[str, Any]:
        default = {
            "version": 1,
            "cursorMs": None,
            "processedIds": [],
            "ruleCooldowns": {},
            "recentEvents": [],
        }
        if not self.state_path.exists():
            return default
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                default.update(raw)
        except Exception:
            pass
        return default

    def _save_state(self, state: dict[str, Any]) -> None:
        state["processedIds"] = state.get("processedIds", [])[-3000:]
        state["recentEvents"] = state.get("recentEvents", [])[-100:]
        _atomic_write_json(self.state_path, state)

    def list_rules(self) -> list[dict[str, Any]]:
        return self._load_rules()

    def add_rule(
        self,
        name: str,
        actions: list[dict[str, Any]],
        *,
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
        if not name or not name.strip():
            raise ValueError("Rule 'name' cannot be empty.")
        if not actions or not isinstance(actions, list):
            raise ValueError("Rule must include at least one action.")
        ev_list = [e.strip() for e in (event_types or ["message_added"]) if e.strip()]
        for e in ev_list:
            if e not in VALID_EVENTS:
                raise ValueError(f"Invalid event_type {e!r}. Valid: {VALID_EVENTS}")
        if regex:
            re.compile(regex, re.IGNORECASE)

        if account and self.policy.is_account_ignored(account):
            raise PermissionError(f"Cannot create watch rule for ignored account {account!r}.")
        if conversation and self.policy.is_conversation_ignored(conversation):
            raise PermissionError(f"Cannot create watch rule for ignored conversation {conversation!r}.")
        if sender and self.policy.is_contact_ignored([sender]):
            raise PermissionError(f"Cannot create watch rule for ignored contact {sender!r}.")

        clean_actions: list[dict[str, Any]] = []
        for act in actions:
            if not isinstance(act, dict):
                raise ValueError("Each action must be an object with a 'type' field.")
            atype = str(act.get("type", "")).strip().lower()
            if atype not in VALID_ACTIONS:
                raise ValueError(f"Unsupported action type {atype!r}. Valid: {VALID_ACTIONS}")
            if atype == "reply" and not act.get("message"):
                raise ValueError("Action 'reply' requires 'message'.")
            if atype == "react" and not act.get("emoji"):
                raise ValueError("Action 'react' requires 'emoji'.")
            if atype == "webhook" and not act.get("url"):
                raise ValueError("Action 'webhook' requires 'url'.")
            if atype == "antigravity_task" and not act.get("prompt"):
                raise ValueError("Action 'antigravity_task' requires 'prompt'.")
            if atype == "command" and not act.get("command"):
                raise ValueError("Action 'command' requires 'command'.")
            ac = dict(act)
            ac["type"] = atype
            clean_actions.append(ac)

        cadence_reg = maybe_register_emissary_cadence(
            cadence,
            account=account.strip() if account else None,
            conversation=conversation.strip() if conversation else None,
            rule_name=name.strip(),
            channel="sms",
            label_prefix="Google Messages",
            module_cli="gmessages_mcp.cli",
            hot_flag="--hot-conversation",
        )
        star_meta: dict[str, Any] = {"enabled": False}
        if auto_star:
            s_res = maybe_star_conversation(conversation_id, starred=True)
            star_meta = {
                "enabled": True,
                "conversationId": str(s_res.get("conversation_id") or conversation_id or ""),
                "status": str(s_res.get("status") or ""),
                "wasAlreadyStarred": bool(s_res.get("was_already_starred", False)),
                "autoStarred": bool(s_res.get("changed", False)),
            }

        rule: dict[str, Any] = {
            "id": f"rule-{uuid.uuid4().hex[:8]}",
            "name": name.strip(),
            "enabled": bool(enabled),
            "createdAt": now_iso(),
            "eventTypes": ev_list,
            "hotConversation": bool(hot_conversation or bool(conversation)),
            "match": {
                "account": account.strip() if account else None,
                "conversation": conversation.strip() if conversation else None,
                "sender": sender.strip() if sender else None,
                "protocol": protocol.strip().upper() if protocol else None,
                "contains": contains if contains else None,
                "regex": regex if regex else None,
                "hasMedia": bool(has_media),
                "includeOutgoing": bool(include_outgoing),
            },
            "cooldownSeconds": max(0, int(cooldown_seconds)),
            "actions": clean_actions,
        }
        if cadence:
            rule["cadence"] = cadence_reg
        if auto_star:
            rule["autoStar"] = star_meta
        with self._lock:
            rules = self._load_rules()
            rules.append(rule)
            self._save_rules(rules)
            state = self._load_state()
            if state.get("cursorMs") is None:
                state["cursorMs"] = int(time.time() * 1000)
                self._save_state(state)
        return rule

    def toggle_rule(self, rule_id_or_name: str, enabled: bool) -> dict[str, Any]:
        unstar_cid = ""
        restar_cid = ""
        matched: dict[str, Any] | None = None
        with self._lock:
            rules = self._load_rules()
            for r in rules:
                if r.get("id") == rule_id_or_name or r.get("name", "").lower() == rule_id_or_name.lower():
                    r["enabled"] = bool(enabled)
                    matched = r
                    if not enabled:
                        unstar_cid = should_unstar_for_rule(rules, r, id_key="id")
                    else:
                        meta = r.get("autoStar") if isinstance(r.get("autoStar"), dict) else {}
                        if meta.get("enabled") and meta.get("conversationId"):
                            restar_cid = str(meta["conversationId"])
                    self._save_rules(rules)
                    break
        if matched is None:
            raise LookupError(f"Watch rule {rule_id_or_name!r} not found.")
        if unstar_cid:
            maybe_star_conversation(unstar_cid, starred=False)
            with self._lock:
                rules = self._load_rules()
                for r in rules:
                    if r.get("id") == matched.get("id") and isinstance(r.get("autoStar"), dict):
                        r["autoStar"]["status"] = "unstarred"
                        r["autoStar"]["autoStarred"] = False
                        matched = r
                        self._save_rules(rules)
                        break
        elif restar_cid:
            s_res = maybe_star_conversation(restar_cid, starred=True)
            if isinstance(matched.get("autoStar"), dict) and s_res.get("status") == "starred":
                with self._lock:
                    rules = self._load_rules()
                    for r in rules:
                        if r.get("id") == matched.get("id") and isinstance(r.get("autoStar"), dict):
                            prior_status = str(r["autoStar"].get("status") or "")
                            if prior_status == "unstarred":
                                r["autoStar"]["wasAlreadyStarred"] = bool(s_res.get("was_already_starred", False))
                                r["autoStar"]["autoStarred"] = bool(s_res.get("changed", False))
                            r["autoStar"]["status"] = "starred"
                            matched = r
                            self._save_rules(rules)
                            break
        return matched

    def delete_rule(self, rule_id_or_name: str) -> dict[str, Any]:
        unstar_cid = ""
        with self._lock:
            rules = self._load_rules()
            kept = []
            removed = None
            for r in rules:
                if removed is None and (
                    r.get("id") == rule_id_or_name or r.get("name", "").lower() == rule_id_or_name.lower()
                ):
                    removed = r
                else:
                    kept.append(r)
            if removed is None:
                raise LookupError(f"Watch rule {rule_id_or_name!r} not found.")
            unstar_cid = should_unstar_for_rule(kept, removed, id_key="id")
            self._save_rules(kept)
        unstar_res = maybe_star_conversation(unstar_cid, starred=False) if unstar_cid else None
        out: dict[str, Any] = {"deleted": True, "rule": removed}
        if unstar_res is not None:
            out["auto_unstar"] = unstar_res
        return out

    def hot_conversations(
        self, *, account: str | None = None, extra: list[str] | tuple[str, ...] | None = None
    ) -> list[str]:
        """Collect hot conversation targets from explicit args and enabled watch rules."""
        ordered: list[str] = []
        seen: set[str] = set()

        def _add(val: str | None) -> None:
            s = str(val or "").strip()
            if s and s.lower() not in seen:
                seen.add(s.lower())
                ordered.append(s)

        for item in extra or ():
            _add(item)
        acct_low = (account or "").strip().lower()
        for r in self._load_rules():
            if not r.get("enabled", True):
                continue
            m = r.get("match") or {}
            r_acct = str(m.get("account") or "").strip().lower()
            if acct_low and r_acct and r_acct != acct_low:
                continue
            if r.get("hotConversation", True) and m.get("conversation"):
                _add(str(m["conversation"]))
        return ordered

    def delta_probe(
        self,
        *,
        account: str | None = None,
        hot_conversations: list[str] | tuple[str, ...] | None = None,
        force_all: bool = False,
        sync_changed_only: bool = True,
        download_media: bool = False,
        advance_cursor: bool = False,
        snapshot_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """Run a cheap conversation-list delta hash probe and return Emissary-compatible JSON."""
        eff_hot = self.hot_conversations(account=account, extra=hot_conversations)
        probe_res = self.client.delta_probe_conversations(
            account=account,
            hot_conversations=eff_hot,
            force_all=force_all,
            sync_changed_only=sync_changed_only,
            download_media=download_media,
            snapshot_path=snapshot_path,
        )
        new_check = self.check_new_messages(
            account=account,
            sync_first=False,
            advance_cursor=advance_cursor,
            include_outgoing=False,
            limit=50,
        )
        unseen_incoming: list[dict[str, Any]] = []
        unseen_ids: list[str] = []
        for msg in new_check.get("messages") or []:
            mid = str(msg.get("message_id") or "").strip()
            if mid:
                unseen_ids.append(mid)
            unseen_incoming.append(
                {
                    "conversation_id": str(msg.get("conversation_id") or ""),
                    "conversation_label": str(msg.get("conversation_name") or msg.get("conversation_id") or ""),
                    "message_id": mid,
                    "sender": str(msg.get("sender_name") or "Unknown"),
                    "preview": str(msg.get("text") or "").strip()[:220],
                    "message_ts": round(float(msg.get("timestamp_ms") or 0) / 1000.0, 3)
                    if msg.get("timestamp_ms")
                    else time.time(),
                }
            )
        out = dict(probe_res)
        out["hot_conversations"] = eff_hot
        out["unseen_incoming"] = unseen_incoming
        out["unseen_ids"] = unseen_ids
        out["new_activity"] = bool(
            probe_res.get("new_activity") or probe_res.get("any_changed") or unseen_incoming
        )
        self._last_poll_at = now_iso()
        return out

    def reset_cursor(self, since: str | int | None = None) -> dict[str, Any]:
        ts_ms = parse_timestamp_filter(since) if since is not None else int(time.time() * 1000)
        with self._lock:
            state = self._load_state()
            state["cursorMs"] = ts_ms
            state["processedIds"] = []
            self._save_state(state)
        return {"cursorMs": ts_ms, "cursor": format_timestamp_ms(ts_ms)}

    # ------------------------------------------------------------------
    # Event Detection & Execution
    # ------------------------------------------------------------------

    def check_new_messages(
        self,
        *,
        account: str | None = None,
        conversation: str | None = None,
        sync_first: bool = False,
        advance_cursor: bool = True,
        include_outgoing: bool = False,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Return only brand-new non-ignored redacted SMS/MMS/RCS messages since the saved cursor."""
        if sync_first:
            if conversation:
                self.client.sync_conversation(conversation, account=account, download_media=False)
            else:
                self.client.sync_all_conversations(
                    account=account, all_accounts=(account is None), download_media=False
                )

        with self._lock:
            state = self._load_state()
            cursor_ms = state.get("cursorMs")
            processed = set(state.get("processedIds", []))

            if cursor_ms is None:
                now_ms = int(time.time() * 1000)
                if advance_cursor:
                    state["cursorMs"] = now_ms
                    self._save_state(state)
                return {
                    "initialized": True,
                    "cursorMs": now_ms,
                    "cursor": format_timestamp_ms(now_ms),
                    "count": 0,
                    "messages": [],
                }

            candidates = self.vault.search_messages(
                query="",
                account=account,
                conversation=conversation,
                since=cursor_ms,
                limit=max(limit * 2, 100),
            )
            candidates.sort(key=lambda m: int(m.get("timestamp_ms") or 0))
            new_msgs: list[dict[str, Any]] = []
            for m in candidates:
                if not include_outgoing and m.get("is_outgoing"):
                    continue
                if m["message_id"] in processed:
                    continue
                new_msgs.append(m)
                if len(new_msgs) >= limit:
                    break

            if advance_cursor and new_msgs:
                max_ts = max(
                    [int(cursor_ms)] + [int(m.get("timestamp_ms") or 0) for m in new_msgs]
                )
                state["cursorMs"] = max_ts
                state["processedIds"].extend(m["message_id"] for m in new_msgs)
                self._save_state(state)

            return {
                "initialized": False,
                "cursorMs": state.get("cursorMs"),
                "cursor": format_timestamp_ms(state.get("cursorMs")),
                "count": len(new_msgs),
                "messages": new_msgs,
            }

    def _rule_matches(self, rule: dict[str, Any], event_type: str, msg: dict[str, Any]) -> bool:
        if not rule.get("enabled", True):
            return False
        ev_types = rule.get("eventTypes") or ["message_added"]
        if event_type not in ev_types:
            if not ("mms_received" in ev_types and event_type == "message_added" and bool(msg.get("attachments"))):
                return False

        m = rule.get("match") or {}
        if not m.get("includeOutgoing", False) and msg.get("is_outgoing"):
            return False
        if m.get("account") and str(m["account"]).lower() != str(msg.get("account", "")).lower():
            return False
        if m.get("conversation"):
            cf = str(m["conversation"]).lower()
            cf_digits = normalize_phone_digits(cf)
            if not any(
                cf in str(x or "").lower()
                for x in (msg.get("conversation_id"), msg.get("conversation_name"), msg.get("sender_phone"))
            ) and not (
                len(cf_digits) >= 7 and cf_digits == normalize_phone_digits(msg.get("sender_phone"))
            ):
                return False
        if m.get("sender"):
            sn = str(m["sender"]).lower()
            sn_digits = normalize_phone_digits(sn)
            if not any(
                sn in str(x or "").lower() for x in (msg.get("sender_name"), msg.get("sender_phone"))
            ) and not (
                len(sn_digits) >= 7 and sn_digits == normalize_phone_digits(msg.get("sender_phone"))
            ):
                return False
        if m.get("protocol") and str(m["protocol"]).upper() != str(msg.get("protocol", "")).upper():
            return False
        if m.get("hasMedia") and not msg.get("attachments"):
            return False

        hay = (
            f"{msg.get('text', '')}\n"
            + " ".join(str(a.get("file_name") or a.get("name") or "") for a in msg.get("attachments") or [])
        )
        if m.get("contains") and str(m["contains"]).lower() not in hay.lower():
            return False
        if m.get("regex") and not re.search(str(m["regex"]), hay, re.IGNORECASE):
            return False
        return True

    def _execute_action(
        self,
        rule: dict[str, Any],
        act: dict[str, Any],
        event_type: str,
        red_msg: dict[str, Any],
        *,
        dry_run: bool,
    ) -> dict[str, Any]:
        ctx = {
            "event_type": event_type,
            "account": str(red_msg.get("account") or ""),
            "conversation_id": str(red_msg.get("conversation_id") or ""),
            "conversation": str(red_msg.get("conversation_name") or red_msg.get("conversation_id") or ""),
            "message_id": str(red_msg.get("message_id") or ""),
            "sender": str(red_msg.get("sender_name") or "Unknown"),
            "sender_phone": str(red_msg.get("sender_phone") or ""),
            "protocol": str(red_msg.get("protocol") or "SMS"),
            "timestamp": str(red_msg.get("timestamp") or red_msg.get("timestamp_iso") or ""),
            "body": str(red_msg.get("text") or ""),
            "attachment_paths": ", ".join(
                str(a.get("local_path") or "") for a in red_msg.get("attachments") or [] if a.get("local_path")
            ),
        }
        atype = act["type"]
        if dry_run:
            return {"rule_id": rule["id"], "rule_name": rule["name"], "action": atype, "dry_run": True, "context": ctx}

        if atype == "reply":
            msg_text = _render_template(str(act.get("message", "")), ctx)
            res = self.client.send_message(
                ctx["conversation_id"],
                text=msg_text,
                account=ctx["account"] or None,
                attachments=act.get("attachments"),
                dry_run=False,
            )
            return {"rule_id": rule["id"], "action": atype, "result": res}

        if atype == "react":
            res = self.client.add_reaction(
                ctx["conversation_id"],
                ctx["message_id"],
                str(act.get("emoji", "🙏")),
                account=ctx["account"] or None,
                dry_run=False,
            )
            return {"rule_id": rule["id"], "action": atype, "result": res}

        if atype == "sync":
            res = self.client.sync_conversation(
                ctx["conversation_id"], account=ctx["account"] or None, download_media=True
            )
            return {"rule_id": rule["id"], "action": atype, "result": res}

        if atype == "export":
            res = export_conversation(
                self.vault,
                ctx["conversation_id"],
                account=ctx["account"] or None,
                output_dir=act.get("output_dir"),
            )
            return {"rule_id": rule["id"], "action": atype, "output_dir": res["outputDir"]}

        if atype == "webhook":
            url = str(act["url"]).strip()
            msg_text = _render_template(str(act.get("message") or "[{conversation}] {sender}: {body}"), ctx)
            with httpx.Client(timeout=20.0) as hclient:
                resp = hclient.post(url, json={"text": msg_text, "event": event_type, "context": ctx})
                resp.raise_for_status()
            return {"rule_id": rule["id"], "action": atype, "status_code": resp.status_code}

        if atype == "antigravity_task":
            ls_addr = os.environ.get("ANTIGRAVITY_LS_ADDRESS", "")
            csrf = os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "")
            prompt_text = _render_template(str(act.get("prompt", "")), ctx)
            title_text = _render_template(str(act.get("title") or "Google Messages: {conversation}"), ctx)
            if not ls_addr:
                return {
                    "rule_id": rule["id"],
                    "action": atype,
                    "status": "skipped_no_antigravity_ls",
                    "prompt": prompt_text,
                }
            payload = json.dumps(
                {
                    "title": title_text,
                    "model": act.get("model", "flash"),
                    "tags": ["roshi-google-messages-mcp", event_type],
                    "prompt": [{"text": prompt_text}],
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                f"http://{ls_addr}/product.v1.ConversationService/CreateConversation",
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Connect-Protocol-Version": "1",
                    "x-antigravity-csrf-token": csrf,
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            return {"rule_id": rule["id"], "action": atype, "conversation": body}

        if atype == "command":
            cmd_str = _render_template(str(act.get("command", "")), ctx)
            env = dict(os.environ)
            for k, v in ctx.items():
                env[f"GMESSAGES_{k.upper()}"] = v
            proc = subprocess.run(cmd_str, shell=True, capture_output=True, text=True, env=env, timeout=120)
            return {
                "rule_id": rule["id"],
                "action": atype,
                "returncode": proc.returncode,
                "stdout": proc.stdout[:500],
                "stderr": proc.stderr[:500],
            }

        raise ValueError(f"Unsupported action type: {atype!r}")

    def run_once(
        self,
        *,
        account: str | None = None,
        conversation: str | None = None,
        sync_first: bool = False,
        delta_probe: bool = False,
        hot_conversations: list[str] | tuple[str, ...] | None = None,
        dry_run: bool = False,
        process_scheduled: bool = True,
    ) -> dict[str, Any]:
        """Evaluate enabled watch rules once against newly arrived messages and dispatch due scheduled SMS/MMS."""
        probe_summary: dict[str, Any] | None = None
        if sync_first and delta_probe and not conversation:
            probe_summary = self.delta_probe(
                account=account,
                hot_conversations=hot_conversations,
                advance_cursor=False,
            )
            sync_first_for_check = False
        else:
            sync_first_for_check = sync_first
        check = self.check_new_messages(
            account=account,
            conversation=conversation,
            sync_first=sync_first_for_check,
            advance_cursor=not dry_run,
            include_outgoing=True,
            limit=100,
        )
        rules = [r for r in self._load_rules() if r.get("enabled", True)]
        state = self._load_state()
        cooldowns: dict[str, float] = state.get("ruleCooldowns", {})
        triggered: list[dict[str, Any]] = []
        now_ts = time.time()

        for msg in check["messages"]:
            event_type = (
                "message_deleted"
                if msg.get("deleted_remotely_at")
                else ("message_edited" if msg.get("edit_history") else "message_added")
            )
            for rule in rules:
                if not self._rule_matches(rule, event_type, msg):
                    continue
                cd_key = f"{rule['id']}::{msg.get('conversation_id', '')}"
                last_fired = float(cooldowns.get(cd_key, 0.0))
                if (now_ts - last_fired) < float(rule.get("cooldownSeconds", 0)):
                    continue
                for act in rule.get("actions") or []:
                    try:
                        outcome = self._execute_action(rule, act, event_type, msg, dry_run=dry_run)
                        triggered.append(outcome)
                    except Exception as exc:
                        triggered.append(
                            {"rule_id": rule["id"], "action": act.get("type"), "error": str(exc)}
                        )
                if not dry_run:
                    cooldowns[cd_key] = now_ts

        if not dry_run:
            state["ruleCooldowns"] = cooldowns
            if triggered:
                state["recentEvents"].append({"at": now_iso(), "triggered": len(triggered)})
            self._save_state(state)

        outbox_res = self.process_outbox(dry_run=dry_run) if process_scheduled else None

        self._last_poll_at = now_iso()
        self._polls_completed += 1
        out: dict[str, Any] = {
            "checked_at": self._last_poll_at,
            "dry_run": dry_run,
            "new_messages": check["count"],
            "active_rules": len(rules),
            "triggered_count": len(triggered),
            "triggered": triggered,
            "outbox": outbox_res,
        }
        if probe_summary is not None:
            out["delta_probe"] = {
                "elapsed_seconds": probe_summary.get("elapsed_seconds"),
                "checked_items": probe_summary.get("checked_items"),
                "skipped_items": probe_summary.get("skipped_items"),
                "changed_items": probe_summary.get("changed_items"),
                "any_changed": probe_summary.get("any_changed"),
                "delta_plan": probe_summary.get("delta_plan"),
            }
        return out

    # ------------------------------------------------------------------
    # Local Scheduled SMS/MMS Outbox Queue
    # ------------------------------------------------------------------

    def _load_outbox(self) -> list[dict[str, Any]]:
        if not self.outbox_path.exists():
            return []
        try:
            data = json.loads(self.outbox_path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _save_outbox(self, jobs: list[dict[str, Any]]) -> None:
        _atomic_write_json(self.outbox_path, jobs)

    def schedule_message(
        self,
        *,
        recipient: str,
        text: str = "",
        attachments: list[str] | None = None,
        account: str | None = None,
        send_at: str | None = None,
        delay_minutes: float | None = None,
    ) -> dict[str, Any]:
        """Queue an SMS/MMS/RCS message for scheduled delivery at a future timestamp."""
        if not recipient or not recipient.strip():
            raise ValueError("Provide a `recipient` (contact name, phone number, or conversation_id).")
        if not text.strip() and not attachments:
            raise ValueError("Provide `text` and/or MMS `attachments` for scheduled message.")

        self.policy.ensure_send_allowed(
            account=account,
            conversation=recipient,
            recipient_hints=[recipient],
            text=text,
        )

        now_ms = int(time.time() * 1000)
        if delay_minutes is not None:
            send_at_ms = now_ms + int(max(0.0, float(delay_minutes)) * 60_000)
        elif send_at:
            parsed = parse_timestamp_filter(send_at, end_of_day=False)
            if not parsed:
                raise ValueError(f"Could not parse send_at={send_at!r}")
            send_at_ms = parsed
        else:
            raise ValueError("Provide either `send_at` (ISO datetime) or `delay_minutes`.")

        job = {
            "id": f"sched-{uuid.uuid4().hex[:8]}",
            "status": "pending",
            "account": account,
            "recipient": recipient.strip(),
            "text": text,
            "attachments": list(attachments or []),
            "send_at_ms": send_at_ms,
            "send_at": format_timestamp_ms(send_at_ms),
            "created_at": now_iso(),
            "sent_at": "",
            "error": "",
        }
        with self._lock:
            jobs = self._load_outbox()
            jobs.append(job)
            self._save_outbox(jobs)
        return job

    def list_scheduled(self, *, status: str | None = None) -> list[dict[str, Any]]:
        jobs = self._load_outbox()
        if status:
            st = status.strip().lower()
            jobs = [j for j in jobs if str(j.get("status", "")).lower() == st]
        return jobs

    def cancel_scheduled(self, job_id: str) -> dict[str, Any]:
        with self._lock:
            jobs = self._load_outbox()
            for j in jobs:
                if j.get("id") == job_id:
                    if j.get("status") != "pending":
                        raise ValueError(f"Scheduled job {job_id!r} is already {j.get('status')!r}.")
                    j["status"] = "cancelled"
                    self._save_outbox(jobs)
                    return j
        raise LookupError(f"Scheduled job {job_id!r} not found.")

    def process_outbox(self, *, dry_run: bool = False) -> dict[str, Any]:
        """Dispatch all due pending scheduled SMS/MMS messages whose `send_at_ms <= now`."""
        now_ms = int(time.time() * 1000)
        dispatched: list[dict[str, Any]] = []
        with self._lock:
            jobs = self._load_outbox()
            changed = False
            for j in jobs:
                if j.get("status") != "pending":
                    continue
                if int(j.get("send_at_ms") or 0) > now_ms:
                    continue
                if dry_run:
                    dispatched.append({"id": j["id"], "dry_run": True, "recipient": j.get("recipient")})
                    continue
                try:
                    res = self.client.send_message(
                        str(j["recipient"]),
                        text=str(j.get("text") or ""),
                        account=j.get("account"),
                        attachments=j.get("attachments") or None,
                        dry_run=False,
                    )
                    j["status"] = "sent"
                    j["sent_at"] = now_iso()
                    j["error"] = ""
                    dispatched.append({"id": j["id"], "status": "sent", "result": res})
                except Exception as exc:
                    j["status"] = "failed"
                    j["error"] = str(exc)
                    dispatched.append({"id": j["id"], "status": "failed", "error": str(exc)})
                changed = True
            if changed:
                self._save_outbox(jobs)
        return {"due_count": len(dispatched), "dry_run": dry_run, "dispatched": dispatched}

    # ------------------------------------------------------------------
    # Live Background Daemon
    # ------------------------------------------------------------------

    def start(
        self,
        *,
        poll_interval_seconds: float = 20.0,
        account: str | None = None,
        sync_first: bool = True,
        delta_probe: bool = False,
        hot_conversations: list[str] | tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        if self._thread and self._thread.is_alive():
            return self.status()
        self._poll_interval = max(5.0, float(poll_interval_seconds))
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.is_set():
                try:
                    self.run_once(
                        account=account,
                        sync_first=sync_first,
                        delta_probe=delta_probe,
                        hot_conversations=hot_conversations,
                        dry_run=False,
                        process_scheduled=True,
                    )
                    self._last_error = ""
                except Exception as exc:
                    self._last_error = str(exc)
                self._stop_event.wait(self._poll_interval)

        self._thread = threading.Thread(target=_loop, name="roshi-gmessages-watcher", daemon=True)
        self._thread.start()
        return self.status()

    def stop(self) -> dict[str, Any]:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5.0)
        return self.status()

    def status(self) -> dict[str, Any]:
        state = self._load_state()
        outbox = self._load_outbox()
        return {
            "running": bool(self._thread and self._thread.is_alive()),
            "poll_interval_seconds": self._poll_interval,
            "polls_completed": self._polls_completed,
            "last_poll_at": self._last_poll_at,
            "last_error": self._last_error,
            "rule_count": len(self._load_rules()),
            "cursorMs": state.get("cursorMs"),
            "cursor": format_timestamp_ms(state.get("cursorMs")),
            "pending_scheduled_messages": sum(1 for j in outbox if j.get("status") == "pending"),
            "rules_path": str(self.rules_path),
            "state_path": str(self.state_path),
            "outbox_path": str(self.outbox_path),
        }
