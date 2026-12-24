"""Zero-PII unit tests for Google Messages delta probe, Emissary cadence, and auto_star hooks."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest import mock

import pytest

from gmessages_mcp import cli, roshi_ecosystem as eco, watch_delta as wd
from gmessages_mcp.auth import AccountProfile, AccountStore
from gmessages_mcp.client import GoogleMessagesClient
from gmessages_mcp.policy import PrivacyPolicy
from gmessages_mcp.vault import MessagesVault
from gmessages_mcp.watcher import MessagesWatchEngine


def _make_stack(tmp_path: Path):
    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    policy = PrivacyPolicy(state_dir / "privacy_policy.json")
    store = AccountStore(state_dir=state_dir)
    store.upsert_account(
        AccountProfile(alias="acct1", mode="web", email="alice@example.com", is_default=True),
        make_default=True,
    )
    vault = MessagesVault(vault_dir=vault_dir, policy=policy)
    client = GoogleMessagesClient(store=store, policy=policy, vault=vault, allow_daemon_proxy=False)
    watcher = MessagesWatchEngine(client=client, vault=vault, policy=policy, state_dir=state_dir)
    return state_dir, policy, store, vault, client, watcher


def test_delta_hash_normalizes_volatile_chrome_and_timestamps() -> None:
    h1 = wd.compute_delta_hash("Unread Alice: Hello there 10:15 AM 2 min ago Just now")
    h2 = wd.compute_delta_hash("Alice: Hello there 11:42 PM 5 mins ago Now")
    h3 = wd.compute_delta_hash("Alice: Different message 11:42 PM")
    assert h1 == h2
    assert h1 != h3


def test_diff_delta_snapshots_skips_dormant_and_catches_cold_unread_and_changed() -> None:
    prev = {
        "c-dormant": {"hash": wd.compute_delta_hash({"display_name": "Dormant", "snippet": "Old", "unread": 0, "is_group": False})},
        "c-changed": {"hash": wd.compute_delta_hash({"display_name": "Changed", "snippet": "Old", "unread": 0, "is_group": False})},
    }
    items = [
        {"conversation_id": "c-dormant", "display_name": "Dormant", "snippet": "Old", "unread_count": 0, "hash": prev["c-dormant"]["hash"]},
        {"conversation_id": "c-changed", "display_name": "Changed", "snippet": "New msg", "unread_count": 0, "hash": wd.compute_delta_hash({"display_name": "Changed", "snippet": "New msg", "unread": 0, "is_group": False})},
        {"conversation_id": "c-cold", "display_name": "Cold", "snippet": "Hi", "unread_count": 0, "hash": "1234567890abcdef"},
    ]
    plan = wd.diff_delta_snapshots(prev, items, key_field="conversation_id", hash_field="hash", unread_field="unread_count")
    assert plan["full_sweep"] is False
    assert plan["skipped_ids"] == ["c-dormant"]
    assert set(plan["to_fetch_ids"]) == {"c-changed", "c-cold"}
    assert plan["changed_ids"] == ["c-changed"]
    assert plan["cold_ids"] == ["c-cold"]

    # Unmapped unread triggers full sweep safety fallback
    items_unread = list(items) + [
        {"conversation_id": "c-new-unread", "display_name": "NewUnread", "snippet": "Ping", "unread_count": 1, "hash": "abcdef1234567890"}
    ]
    plan_unread = wd.diff_delta_snapshots(prev, items_unread, key_field="conversation_id", hash_field="hash", unread_field="unread_count")
    assert plan_unread["full_sweep"] is True
    assert plan_unread["fallback_reason"] == "unmapped_unread"
    assert "c-dormant" in plan_unread["to_fetch_ids"]


def test_atomic_snapshot_roundtrip_and_reserved_name_guard(tmp_path: Path) -> None:
    snap = tmp_path / "snaps.json"
    wd.save_delta_snapshots(snap, {"c-1": {"hash": "abc123", "unread": False}})
    assert wd.load_delta_snapshots(snap) == {"c-1": {"hash": "abc123", "unread": False}}
    with pytest.raises(ValueError):
        wd.atomic_write_json(tmp_path / "CON", {"bad": True})


def test_client_delta_probe_skips_unchanged_and_respects_ignore_policy(tmp_path: Path) -> None:
    state_dir, policy, _store, _vault, client, _watcher = _make_stack(tmp_path)
    policy.add_ignore("conversations", "c-ignored")
    snap_path = state_dir / "probe_snap.json"

    scraped_calls: list[str] = []
    convs_state = [
        {"conversation_id": "c-1", "display_name": "Alpha", "snippet": "Hello", "unread_count": 0, "is_group": False},
        {"conversation_id": "c-2", "display_name": "Beta", "snippet": "Quiet", "unread_count": 0, "is_group": False},
        {"conversation_id": "c-ignored", "display_name": "Secret", "snippet": "Hidden", "unread_count": 1, "is_group": False},
    ]

    def _fake_run(_prof, fn, **_kwargs):
        return fn(None, object())

    def _fake_scrape_msgs(_page, _prof, cid, cname, **_kwargs):
        scraped_calls.append(cid)
        return [
            {
                "conversation_id": cid,
                "conversation_name": cname,
                "message_id": f"m-{cid}-{len(scraped_calls)}",
                "sender_name": cname,
                "text": "Ping",
                "timestamp_ms": 1_700_000_000_000 + len(scraped_calls) * 1000,
                "is_outgoing": False,
                "protocol": "SMS",
                "attachments": [],
            }
        ]

    with (
        mock.patch.object(client, "_run_with_page", side_effect=_fake_run),
        mock.patch.object(client, "_scrape_conversations_from_page", side_effect=lambda *_a, **_k: list(convs_state)),
        mock.patch.object(client, "_scrape_messages_from_page", side_effect=_fake_scrape_msgs),
    ):
        # Cold run: scrapes c-1 and c-2, ignores c-ignored
        r1 = client.delta_probe_conversations(account="acct1", snapshot_path=snap_path)
        assert r1["status"] == "ok"
        assert set(r1["checked_items"]) == {"c-1", "c-2"}
        assert "c-ignored" not in r1["checked_items"]
        assert "c-ignored" not in r1["skipped_items"]
        assert set(scraped_calls) == {"c-1", "c-2"}
        assert r1["any_changed"] is True

        # Second run with no changes: skips BOTH c-1 and c-2
        scraped_calls.clear()
        r2 = client.delta_probe_conversations(account="acct1", snapshot_path=snap_path)
        assert r2["status"] == "ok"
        assert r2["checked_items"] == []
        assert set(r2["skipped_items"]) == {"c-1", "c-2"}
        assert scraped_calls == []
        assert r2["any_changed"] is False
        assert r2["new_activity"] is False

        # Third run: c-1 snippet changes -> scrapes only c-1
        convs_state[0] = {**convs_state[0], "snippet": "New reply", "unread_count": 1}
        r3 = client.delta_probe_conversations(account="acct1", snapshot_path=snap_path)
        assert r3["checked_items"] == ["c-1"]
        assert r3["skipped_items"] == ["c-2"]
        assert scraped_calls == ["c-1"]
        assert r3["any_changed"] is True
        assert r3["new_activity"] is True


def test_emissary_registration_online_and_offline_graceful() -> None:
    assert eco.EMISSARY_URL == "https://roshi.emissary.local"
    assert eco.CANONICAL_HOSTNAMES["roshi-emissary-mcp"] == "roshi.emissary.local"
    assert eco._INTERNAL_FALLBACK_PORTS["roshi.emissary.local"] == 8810

    with mock.patch.object(eco, "_http_json", return_value=None):
        off = eco.register_emissary_cadence_channel(channel="sms", label="Test")
        assert off["registered"] is False
        assert off["emissary_online"] is False
        assert off["opted_out_ok"] is True

    calls: list[tuple[str, str, dict | None]] = []

    def _fake_http(method, url, payload=None, timeout=0.6):
        calls.append((method, url, payload))
        if url.endswith("/api/v1/health"):
            return {"status": "ok"}
        if url.endswith("/api/v1/cadence/channel"):
            return {"status": "configured", "channel": "sms", "emancipated_agent": True, "polling_allowed": True}
        return None

    with mock.patch.object(eco, "_http_json", side_effect=_fake_http):
        on = wd.maybe_register_emissary_cadence(
            True, account="acct1", conversation="c-1", rule_name="Inbox Watch"
        )
        assert on["registered"] is True
        assert on["emissary_online"] is True
        assert on["channel"] == "sms"
        assert calls[1][2]["probe_command"][-2:] == ["--hot-conversation", "c-1"]
        assert calls[1][2]["probe_command"][2] == "gmessages_mcp.cli"


def test_auto_star_preserves_preexisting_and_refcounts_shared_conversation(tmp_path: Path) -> None:
    _state_dir, _policy, _store, _vault, _client, watcher = _make_stack(tmp_path)
    star_state = {"agy-new": False, "agy-pre": True}
    service_calls: list[tuple[str, dict]] = []

    def _fake_cs(method, payload, **_kwargs):
        service_calls.append((method, payload))
        cid = payload["conversationId"]
        if method == "GetConversation":
            return {"annotations": {"starred": star_state[cid]}}
        if method == "UpdateConversation":
            star_state[cid] = bool(payload["annotations"]["starred"])
            return {"ok": True}
        return None

    with mock.patch.object(wd, "_call_conversation_service", side_effect=_fake_cs):
        r1 = watcher.add_rule(
            name="Rule 1",
            actions=[{"type": "command", "command": "echo hi"}],
            conversation="c-1",
            auto_star=True,
            conversation_id="agy-new",
        )
        assert star_state["agy-new"] is True
        assert r1["autoStar"]["autoStarred"] is True
        assert r1["autoStar"]["wasAlreadyStarred"] is False

        r2 = watcher.add_rule(
            name="Rule 2",
            actions=[{"type": "command", "command": "echo hi"}],
            conversation="c-2",
            auto_star=True,
            conversation_id="agy-new",
        )
        assert r2["autoStar"]["wasAlreadyStarred"] is True

        # Disabling r1 keeps agy-new starred because r2 is still enabled on the same conversation
        watcher.toggle_rule(r1["id"], False)
        assert star_state["agy-new"] is True
        saved_r1 = next(r for r in watcher.list_rules() if r["id"] == r1["id"])
        assert saved_r1["enabled"] is False

        # Re-enabling r1 re-persists autoStar metadata cleanly
        watcher.toggle_rule(r1["id"], True)
        saved_r1_on = next(r for r in watcher.list_rules() if r["id"] == r1["id"])
        assert saved_r1_on["autoStar"]["status"] == "starred"

        # Deleting r2 then disabling r1 unstars because r1 originally added the star and no other rule shares it
        watcher.delete_rule(r2["id"])
        assert star_state["agy-new"] is True
        watcher.toggle_rule(r1["id"], False)
        assert star_state["agy-new"] is False
        saved_r1_off = next(r for r in watcher.list_rules() if r["id"] == r1["id"])
        assert saved_r1_off["autoStar"]["status"] == "unstarred"
        assert saved_r1_off["autoStar"]["autoStarred"] is False

        # Pre-existing user star is NEVER removed on delete
        r_pre = watcher.add_rule(
            name="Pre Star",
            actions=[{"type": "command", "command": "echo hi"}],
            auto_star=True,
            conversation_id="agy-pre",
        )
        assert r_pre["autoStar"]["wasAlreadyStarred"] is True
        watcher.delete_rule(r_pre["id"])
        assert star_state["agy-pre"] is True


def test_cli_watch_probe_parser_and_invocation() -> None:
    parser = cli.build_parser()
    args = parser.parse_args(
        ["watch", "probe", "--account", "acct1", "--hot-conversation", "c-1", "--force-all"]
    )
    assert args.cmd == "watch"
    assert args.w_cmd == "probe"
    assert args.account == "acct1"
    assert args.hot_conversations == ["c-1"]
    assert args.force_all is True

    args_once = parser.parse_args(["watch", "run-once", "--sync", "--delta-probe", "--dry-run"])
    assert args_once.delta_probe is True
    assert args_once.sync is True
    assert args_once.dry_run is True
