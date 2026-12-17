"""Comprehensive unit test suite for Roshi's Google Messages MCP."""

from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from gmessages_mcp import __version__, cli
from gmessages_mcp.auth import AccountProfile, AccountStore, register_local_account
from gmessages_mcp.client import GoogleMessagesClient
from gmessages_mcp.exporter import export_conversation, resume_export
from gmessages_mcp.policy import PolicyLockedError, PrivacyPolicy
from gmessages_mcp.vault import MessagesVault
from gmessages_mcp.watcher import MessagesWatchEngine


class TestPrivacyPolicy(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.policy = PrivacyPolicy(Path(self.tmp.name) / "privacy_policy.json")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_otp_and_pii_redaction(self) -> None:
        self.policy.enable_redaction_preset("otp")
        self.policy.enable_redaction_preset("ssn")
        sample = "Your Google verification code is 482910. Also G-739201 and SSN 123-45-6789."
        res = self.policy.test_text(sample)
        self.assertTrue(res["redactionEnabled"])
        self.assertNotIn("482910", res["redactedText"])
        self.assertNotIn("739201", res["redactedText"])
        self.assertNotIn("123-45-6789", res["redactedText"])
        self.assertIn("[REDACTED:OTP]", res["redactedText"])
        self.assertIn("[REDACTED:SSN]", res["redactedText"])

    def test_phone_aware_ignore_and_cli_lock(self) -> None:
        self.policy.add_ignore("contacts", "+1 (555) 234-5678")
        self.assertTrue(self.policy.is_contact_ignored(["555-234-5678"]))
        self.assertTrue(self.policy.is_contact_ignored(["+15552345678"]))
        self.assertFalse(self.policy.is_contact_ignored(["+15559998888"]))

        self.policy.set_locked(True)
        # Stricter addition still works while locked
        self.policy.add_ignore("keywords", "confidential-vow")
        # Weakening raises PolicyLockedError from MCP
        with self.assertRaises(PolicyLockedError):
            self.policy.remove_ignore("contacts", "+1 (555) 234-5678", allow_when_locked=False)
        with self.assertRaises(PolicyLockedError):
            self.policy.set_redaction_enabled(False, allow_when_locked=False)
        # CLI admin override succeeds
        self.policy.remove_ignore("contacts", "+1 (555) 234-5678", allow_when_locked=True)
        self.assertFalse(self.policy.is_contact_ignored(["5552345678"]))


class TestVaultImportersAndExporter(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.policy = PrivacyPolicy(self.root / "privacy_policy.json")
        self.store = AccountStore(self.root / "state")
        self.vault = MessagesVault(self.root / "vault", policy=self.policy)
        self.client = GoogleMessagesClient(self.store, self.policy, self.vault)
        register_local_account(self.store, alias="temple", phone_label="Roshi Pixel", make_default=True)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_sms_backup_xml_import_with_base64_mms_and_export_resume(self) -> None:
        # 1x1 valid PNG bytes
        png_bytes = base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII="
        )
        png_b64 = base64.b64encode(png_bytes).decode("ascii")
        xml_content = f"""<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<smses count="2">
  <sms protocol="0" address="+15552345678" date="1760000000000" type="1" body="Bringing fresh matcha to the temple veranda!" contact_name="Brother Kenji" />
  <sms protocol="0" address="+15552345678" date="1760000060000" type="2" body="Wonderful, lanterns are already lit." contact_name="Brother Kenji" />
  <mms date="1760000120000" msg_box="1" address="+15552345678" contact_name="Brother Kenji">
    <parts>
      <part seq="0" ct="text/plain" text="Here is the sunset over the pines!" />
      <part seq="1" ct="image/png" cl="temple_sunset.png" data="{png_b64}" />
    </parts>
    <addrs>
      <addr address="+15552345678" type="137" />
    </addrs>
  </mms>
</smses>
"""
        xml_path = self.root / "sms-backup.xml"
        xml_path.write_text(xml_content, encoding="utf-8")

        rep = self.vault.import_sms_backup_xml(xml_path, account="temple")
        self.assertEqual(rep["sms_imported"], 2)
        self.assertEqual(rep["mms_imported"], 1)
        self.assertEqual(rep["media_saved"], 1)

        # Phone-format agnostic resolution
        conv = self.vault.resolve_conversation("(555) 234-5678", account="temple")
        self.assertIsNotNone(conv)
        self.assertEqual(conv["display_name"], "Brother Kenji")

        # FTS5 search with ±1 context
        hits = self.vault.search_messages("lanterns", context_messages=1)
        self.assertEqual(len(hits), 1)
        self.assertEqual(len(hits[0]["context"]["before"]), 1)
        self.assertEqual(len(hits[0]["context"]["after"]), 1)
        self.assertEqual(hits[0]["context"]["after"][0]["protocol"], "MMS")

        # Export to JSON / Markdown / HTML gallery
        export_dir = self.root / "export_kenji"
        exp = export_conversation(self.vault, "Brother Kenji", account="temple", output_dir=export_dir)
        self.assertEqual(exp["messageCount"], 3)
        self.assertEqual(exp["attachments"]["newlyExported"], 1)
        self.assertTrue((export_dir / "messages.json").exists())
        self.assertTrue((export_dir / "messages.md").exists())
        self.assertTrue((export_dir / "index.html").exists())
        self.assertTrue((export_dir / "manifest.json").exists())

        # Simulate deleted exported image + leftover .part file, then resume_export repairs it
        exported_imgs = list((export_dir / "media").glob("*.png"))
        self.assertEqual(len(exported_imgs), 1)
        exported_imgs[0].unlink()
        (export_dir / "media" / "stale.part").write_bytes(b"partial")

        resumed = resume_export(self.vault, export_dir)
        self.assertEqual(resumed["resumeInfo"]["repairedMissingOrCorruptFiles"], 1)
        self.assertFalse((export_dir / "media" / "stale.part").exists())
        self.assertEqual(len(list((export_dir / "media").glob("*.png"))), 1)

    def test_edit_history_remote_deletion_shield_and_anti_oracle(self) -> None:
        self.vault.upsert_conversation(
            "temple",
            {
                "conversation_id": "conv_bank",
                "display_name": "Temple Bank Alerts",
                "phone_numbers": ["+15550001111"],
                "unread_count": 1,
            },
        )
        ts = int(time.time() * 1000)
        self.vault.upsert_message(
            "temple",
            {
                "conversation_id": "conv_bank",
                "conversation_name": "Temple Bank Alerts",
                "message_id": "m1",
                "sender_name": "Temple Bank Alerts",
                "sender_phone": "+15550001111",
                "protocol": "RCS",
                "timestamp_ms": ts,
                "text": "Your security code is 994411",
            },
        )
        # Edit preserves original_text + edit_history
        res = self.vault.upsert_message(
            "temple",
            {
                "conversation_id": "conv_bank",
                "conversation_name": "Temple Bank Alerts",
                "message_id": "m1",
                "sender_name": "Temple Bank Alerts",
                "sender_phone": "+15550001111",
                "protocol": "RCS",
                "timestamp_ms": ts,
                "text": "Your security code is 994411 (updated)",
            },
        )
        self.assertEqual(res["status"], "edited")

        # Remote deletion stamps deleted_remotely_at without deleting row
        deleted = self.vault.mark_deleted_remotely("temple", "conv_bank", live_message_ids=set())
        self.assertEqual(len(deleted), 1)
        self.assertTrue(bool(deleted[0]["deleted_remotely_at"]))

        # Anti-oracle: enable otp redaction and search for "994411" -> must return 0 hits!
        self.policy.enable_redaction_preset("otp")
        oracle_hits = self.vault.search_messages("994411")
        self.assertEqual(len(oracle_hits), 0)

        # Searching for non-redacted word still finds message with OTP masked
        safe_hits = self.vault.search_messages("updated")
        self.assertEqual(len(safe_hits), 1)
        self.assertNotIn("994411", safe_hits[0]["text"])
        self.assertIn("[REDACTED:OTP]", safe_hits[0]["text"])
        self.assertEqual(len(safe_hits[0]["edit_history"]), 1)

    def test_takeout_json_csv_import(self) -> None:
        imp_dir = self.root / "takeout"
        imp_dir.mkdir()
        (imp_dir / "friends.json").write_text(
            json.dumps(
                [
                    {
                        "conversation_name": "Sister Hana",
                        "sender_phone": "+15557778888",
                        "text": "See you at morning zazen!",
                        "timestamp": "2026-12-01T07:30:00Z",
                    }
                ]
            ),
            encoding="utf-8",
        )
        rep = self.vault.import_takeout(imp_dir, account="temple")
        self.assertEqual(rep["messages_imported"], 1)
        hits = self.vault.search_messages("zazen")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["conversation_name"], "Sister Hana")


class TestSafeguardedSendAndWatchEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.policy = PrivacyPolicy(self.root / "privacy_policy.json")
        self.store = AccountStore(self.root / "state")
        self.vault = MessagesVault(self.root / "vault", policy=self.policy)
        self.client = GoogleMessagesClient(self.store, self.policy, self.vault)
        self.watcher = MessagesWatchEngine(self.client, self.vault, self.policy, state_dir=self.root / "state")
        register_local_account(self.store, alias="temple", make_default=True)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_send_dry_run_and_ignore_blocking(self) -> None:
        img = self.root / "tea.jpg"
        img.write_bytes(b"\xff\xd8\xff\xe0test")
        preview = self.client.send_message(
            "+15553334444",
            text="Evening tea is ready!",
            attachments=[str(img)],
            dry_run=True,
        )
        self.assertTrue(preview["dry_run"])
        self.assertEqual(preview["protocol"], "MMS")

        self.policy.add_ignore("contacts", "5553334444")
        with self.assertRaises(PermissionError):
            self.client.send_message("+1 (555) 333-4444", text="Hi", dry_run=True)

    def test_watch_rule_command_action_and_scheduled_outbox(self) -> None:
        marker_file = self.root / "triggered.txt"
        self.watcher.reset_cursor(since=int(time.time() * 1000) - 60_000)
        rule = self.watcher.add_rule(
            name="Temple Tea Alert",
            event_types=["message_added"],
            contains="tea",
            actions=[
                {
                    "type": "command",
                    "command": f'"{sys.executable}" -c "import os, pathlib; pathlib.Path(r\'{marker_file}\').write_text(os.environ[\'GMESSAGES_BODY\'])"',
                }
            ],
        )
        self.assertTrue(rule["id"].startswith("rule-"))

        self.vault.upsert_conversation(
            "temple",
            {"conversation_id": "conv_tea", "display_name": "Temple Friends", "phone_numbers": ["+15551112222"]},
        )
        self.vault.upsert_message(
            "temple",
            {
                "conversation_id": "conv_tea",
                "conversation_name": "Temple Friends",
                "message_id": "msg_tea_1",
                "sender_name": "Sister Hana",
                "sender_phone": "+15551112222",
                "protocol": "RCS",
                "timestamp_ms": int(time.time() * 1000),
                "text": "Fresh oolong tea on the veranda!",
            },
        )
        run_res = self.watcher.run_once(sync_first=False, dry_run=False, process_scheduled=False)
        self.assertEqual(run_res["triggered_count"], 1)
        self.assertTrue(marker_file.exists())
        self.assertIn("oolong tea", marker_file.read_text(encoding="utf-8"))

        # Scheduled outbox CRUD + dry-run processing
        job = self.watcher.schedule_message(
            recipient="+15551112222",
            text="Morning meditation starts in 15 minutes",
            delay_minutes=0,
        )
        self.assertEqual(len(self.watcher.list_scheduled(status="pending")), 1)
        dry_proc = self.watcher.process_outbox(dry_run=True)
        self.assertEqual(dry_proc["due_count"], 1)
        cancelled = self.watcher.cancel_scheduled(job["id"])
        self.assertEqual(cancelled["status"], "cancelled")


class TestMultiAccountManagementAndCLI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state_dir = self.root / "state"
        self.store = AccountStore(self.state_dir)
        register_local_account(
            self.store,
            alias="personal",
            email="roshi@temple.org",
            phone_label="Roshi Pixel",
            make_default=True,
        )
        register_local_account(
            self.store,
            alias="office",
            email="work@temple.org",
            phone_label="Office Phone",
            make_default=False,
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run_cli(self, argv: list[str], env_extra: dict[str, str] | None = None) -> dict:
        env = {"ROSHI_GMESSAGES_STATE_DIR": str(self.state_dir), "ROSHI_GMESSAGES_VAULT_DIR": str(self.root / "vault")}
        if env_extra:
            env.update(env_extra)
        buf = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=False):
            # Ensure ROSHI_ACCOUNT / AGY_ACCOUNT are not leaking unless explicitly passed
            if "ROSHI_ACCOUNT" not in (env_extra or {}):
                os.environ.pop("ROSHI_ACCOUNT", None)
            if "AGY_ACCOUNT" not in (env_extra or {}):
                os.environ.pop("AGY_ACCOUNT", None)
            with contextlib.redirect_stdout(buf):
                code = cli.main(argv)
        self.assertEqual(code, 0)
        return json.loads(buf.getvalue())

    def test_labels_persistence_lookup_and_safe_dict(self) -> None:
        # Initial list exposes labels and is_default
        listed = self.store.list_accounts()
        by_alias = {a.alias: a.safe_dict() for a in listed}
        self.assertEqual(by_alias["personal"]["labels"], [])
        self.assertTrue(by_alias["personal"]["is_default"])
        self.assertFalse(by_alias["office"]["is_default"])

        # Add labels (deduplicated case-insensitively) and verify persistence on disk
        updated = self.store.add_label("office", "Work")
        self.assertEqual(updated.labels, ["Work"])
        updated = self.store.add_label("office", "work")  # duplicate ignored
        self.assertEqual(updated.labels, ["Work"])
        updated = self.store.add_label("office", "OnCall")
        self.assertEqual(updated.labels, ["Work", "OnCall"])

        raw = json.loads((self.state_dir / "accounts.json").read_text(encoding="utf-8"))
        self.assertEqual(raw["accounts"]["office"]["labels"], ["Work", "OnCall"])

        # Lookup case-insensitively by alias, email, phone_label, and custom label
        reloaded = AccountStore(self.state_dir)
        self.assertEqual(reloaded.get_account("OFFICE").alias, "office")
        self.assertEqual(reloaded.get_account("WORK@TEMPLE.ORG").alias, "office")
        self.assertEqual(reloaded.get_account("office phone").alias, "office")
        self.assertEqual(reloaded.get_account("work").alias, "office")
        self.assertEqual(reloaded.get_account("oncall").alias, "office")

        # Re-upserting without labels preserves existing labels
        reloaded.upsert_account(AccountProfile(alias="office", mode="local", pairing_method="local", email="work@temple.org"))
        self.assertEqual(reloaded.get_account("office").labels, ["Work", "OnCall"])

        # Remove label case-insensitively
        after_rm = reloaded.remove_label("work", "ONCALL")
        self.assertEqual(after_rm.labels, ["Work"])
        with self.assertRaises(LookupError):
            reloaded.get_account("oncall")

        # Empty label rejected
        with self.assertRaises(ValueError):
            reloaded.add_label("office", "   ")
        with self.assertRaises(ValueError):
            reloaded.remove_label("office", "")

    def test_env_selection_roshi_account_and_agy_account(self) -> None:
        self.store.add_label("office", "work")

        # Fallback to default when neither env var is set
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ROSHI_ACCOUNT", None)
            os.environ.pop("AGY_ACCOUNT", None)
            self.assertEqual(self.store.get_account(None).alias, "personal")

        # AGY_ACCOUNT selects by alias or custom label
        with mock.patch.dict(os.environ, {"AGY_ACCOUNT": "work"}, clear=False):
            os.environ.pop("ROSHI_ACCOUNT", None)
            self.assertEqual(self.store.get_account(None).alias, "office")
            # Explicit account argument overrides AGY_ACCOUNT
            self.assertEqual(self.store.get_account("personal").alias, "personal")

        # ROSHI_ACCOUNT takes precedence over AGY_ACCOUNT
        with mock.patch.dict(os.environ, {"ROSHI_ACCOUNT": "personal", "AGY_ACCOUNT": "work"}, clear=False):
            self.assertEqual(self.store.get_account(None).alias, "personal")

        with mock.patch.dict(os.environ, {"ROSHI_ACCOUNT": "work", "AGY_ACCOUNT": "personal"}, clear=False):
            self.assertEqual(self.store.get_account(None).alias, "office")

    def test_set_default_and_remove_account(self) -> None:
        self.store.add_label("office", "work")
        prof = self.store.set_default_account("work")
        self.assertEqual(prof.alias, "office")
        self.assertTrue(prof.is_default)
        self.assertEqual(self.store.get_default_alias(), "office")

        listed = {a.alias: a.safe_dict() for a in self.store.list_accounts()}
        self.assertTrue(listed["office"]["is_default"])
        self.assertFalse(listed["personal"]["is_default"])

        # Removing the default account promotes the remaining account
        rem = self.store.remove_account("work")
        self.assertEqual(rem["removed"], "office")
        self.assertEqual(rem["default_account"], "personal")
        self.assertEqual(rem["remaining_accounts"], ["personal"])
        self.assertEqual(self.store.get_default_alias(), "personal")

    def test_mcp_list_accounts_and_manage_accounts_tools(self) -> None:
        from gmessages_mcp import server

        with mock.patch.object(server, "store", self.store):
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("ROSHI_ACCOUNT", None)
                os.environ.pop("AGY_ACCOUNT", None)

                # list via manage_accounts
                res_list = server.manage_accounts(action="list")
                self.assertEqual(res_list["default_account"], "personal")
                self.assertEqual(res_list["count"], 2)
                self.assertTrue(all("labels" in a and "is_default" in a for a in res_list["accounts"]))

                # add_label via list_accounts (backwards-compatible upgraded tool)
                res_lbl = server.list_accounts(action="add_label", account="office", label="work")
                self.assertEqual(res_lbl["labels"], ["work"])
                self.assertEqual(res_lbl["account"]["labels"], ["work"])

                # set_default via manage_accounts using custom label
                res_def = server.manage_accounts(action="set_default", account="work")
                self.assertEqual(res_def["default_account"], "office")
                self.assertTrue(res_def["account"]["is_default"])

                # remove_label via manage_accounts
                res_unlbl = server.manage_accounts(action="remove_label", account="office", label="WORK")
                self.assertEqual(res_unlbl["labels"], [])

                # remove via list_accounts
                res_rem = server.list_accounts(action="remove", account="office")
                self.assertEqual(res_rem["removed"], "office")
                self.assertEqual(res_rem["default_account"], "personal")

                # Error handling
                with self.assertRaises(ValueError):
                    server.manage_accounts(action="add_label", account="personal")
                with self.assertRaises(ValueError):
                    server.manage_accounts(action="unknown_action")

    def test_cli_accounts_commands(self) -> None:
        # accounts list
        out_list = self._run_cli(["accounts", "list"])
        self.assertEqual(out_list["default_account"], "personal")
        self.assertEqual(out_list["count"], 2)

        # accounts label
        out_lbl = self._run_cli(["accounts", "label", "office", "work"])
        self.assertEqual(out_lbl["labels"], ["work"])
        self.assertEqual(out_lbl["account"]["alias"], "office")

        # accounts default (addressing by label!)
        out_def = self._run_cli(["accounts", "default", "work"])
        self.assertEqual(out_def["default_account"], "office")
        self.assertTrue(out_def["account"]["is_default"])

        # accounts list reports ROSHI_ACCOUNT / AGY_ACCOUNT env override
        out_env = self._run_cli(["accounts", "list"], env_extra={"AGY_ACCOUNT": "personal"})
        self.assertEqual(out_env["env_account"], "personal")

        # accounts unlabel
        out_unlbl = self._run_cli(["accounts", "unlabel", "office", "work"])
        self.assertEqual(out_unlbl["labels"], [])

        # accounts remove
        out_rem = self._run_cli(["accounts", "remove", "office"])
        self.assertEqual(out_rem["removed"], "office")
        self.assertEqual(out_rem["default_account"], "personal")
        self.assertEqual(out_rem["remaining_accounts"], ["personal"])


class TestServerAndManifests(unittest.TestCase):
    def test_mcp_server_registers_28_tools(self) -> None:
        from gmessages_mcp import server

        tools = list(server.mcp._tool_manager.list_tools())
        self.assertEqual(len(tools), 28)
        names = {t.name for t in tools}
        for required in (
            "messages_doctor",
            "connect_account",
            "list_accounts",
            "manage_accounts",
            "manage_hosting",
            "open_dashboard",
            "list_conversations",
            "search_messages",
            "import_sms_backup",
            "export_conversation",
            "resume_export",
            "send_message",
            "manage_watch_rules",
            "manage_scheduled_messages",
        ):
            self.assertIn(required, names)

    def test_all_manifests_valid_json_and_version_consistent(self) -> None:
        import re as _re
        repo = Path(__file__).resolve().parent.parent
        py_ver = _re.search(r'^version\s*=\s*"([^"]+)"', (repo / "pyproject.toml").read_text(encoding="utf-8"), _re.M)
        self.assertIsNotNone(py_ver)
        self.assertEqual(__version__, py_ver.group(1))
        self.assertFalse((repo / "auth.json").exists())
        manifests = [
            "plugin.json",
            "mcp_config.json",
            ".mcp.json",
            "server.json",
            "glama.json",
            ".claude-plugin/plugin.json",
            ".claude-plugin/mcp.json",
            ".claude-plugin/marketplace.json",
            ".codex-plugin/plugin.json",
            ".agents/plugins/marketplace.json",
        ]
        for rel in manifests:
            data = json.loads((repo / rel).read_text(encoding="utf-8"))
            self.assertIsInstance(data, dict)
        for ver_rel in (
            "plugin.json",
            "server.json",
            ".claude-plugin/plugin.json",
            ".codex-plugin/plugin.json",
        ):
            data = json.loads((repo / ver_rel).read_text(encoding="utf-8"))
            self.assertEqual(data["version"], __version__, f"{ver_rel} version mismatch")
        server_json = json.loads((repo / "server.json").read_text(encoding="utf-8"))
        self.assertLessEqual(len(server_json["description"]), 100)
        self.assertEqual(server_json["packages"][0]["version"], __version__)


class TestManageConversationDeleteAndChainOfCustody(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.policy = PrivacyPolicy(self.root / "privacy_policy.json")
        self.store = AccountStore(self.root / "state")
        self.vault = MessagesVault(self.root / "vault", policy=self.policy)
        self.client = GoogleMessagesClient(self.store, self.policy, self.vault)
        register_local_account(self.store, alias="temple", make_default=True)
        self.vault.upsert_conversation(
            "temple",
            {"conversation_id": "conv_spam", "display_name": "(800) 555-0199", "phone_numbers": ["+18005550199"]},
        )
        self.vault.upsert_message(
            "temple",
            {
                "conversation_id": "conv_spam",
                "conversation_name": "(800) 555-0199",
                "message_id": "msg_spam_1",
                "sender_name": "(800) 555-0199",
                "sender_phone": "+18005550199",
                "protocol": "SMS",
                "timestamp_ms": 1700000000000,
                "text": "Promo alert: reply YES for offers",
            },
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_manage_conversation_delete_dry_run_and_chain_of_custody(self) -> None:
        with self.assertRaises(ValueError):
            self.client.manage_conversation("conv_spam", "purge")

        preview = self.client.manage_conversation("conv_spam", "delete", dry_run=True)
        self.assertTrue(preview["dry_run"])
        self.assertEqual(preview["action"], "delete")
        self.assertTrue(preview["vault_chain_of_custody_preserved"])

        res = self.client.manage_conversation("conv_spam", "delete", dry_run=False)
        self.assertFalse(res["dry_run"])
        self.assertEqual(res["status"], "conversation_delete")
        self.assertEqual(res["preserved_messages_stamped"], 1)

        # Vault row remains intact with deleted_remotely_at stamped (never deleted locally)
        preserved = self.vault.get_messages("conv_spam", account="temple", include_deleted_remotely=True)
        msgs = preserved["messages"]
        self.assertEqual(len(msgs), 1)
        self.assertTrue(bool(msgs[0]["deleted_remotely_at"]))

    def test_manage_conversation_web_mode_executes_live_dom_and_preserves_vault(self) -> None:
        self.store.upsert_account(
            AccountProfile(
                alias="web_live",
                mode="web",
                email="user@example.com",
                extra={"auth_source": "playwright"},
            )
        )
        self.vault.upsert_conversation(
            "web_live",
            {"conversation_id": "conv_web_spam", "display_name": "(800) 555-0100", "phone_numbers": ["+18005550100"]},
        )
        calls: list[tuple[str, str]] = []

        def fake_web(profile, *, conv_id, conv_name, action):
            calls.append((conv_id, action))
            return {"ok": True, "detail": f"clicked_{action}"}

        self.client._web_manage_conversation = fake_web  # type: ignore[method-assign]
        res = self.client.manage_conversation("conv_web_spam", "delete", account="web_live", dry_run=False)
        self.assertEqual(calls, [("conv_web_spam", "delete")])
        self.assertEqual(res["web_detail"], "clicked_delete")


if __name__ == "__main__":
    unittest.main()
