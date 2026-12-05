"""Comprehensive unit test suite for Roshi's Google Messages MCP."""

from __future__ import annotations

import base64
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

from gmessages_mcp.auth import AccountStore, register_local_account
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


class TestServerAndManifests(unittest.TestCase):
    def test_mcp_server_registers_25_tools(self) -> None:
        from gmessages_mcp import server

        tools = list(server.mcp._tool_manager.list_tools())
        self.assertEqual(len(tools), 25)
        names = {t.name for t in tools}
        for required in (
            "messages_doctor",
            "connect_account",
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

    def test_all_manifests_valid_json(self) -> None:
        repo = Path(__file__).resolve().parent.parent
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
        server_json = json.loads((repo / "server.json").read_text(encoding="utf-8"))
        self.assertLessEqual(len(server_json["description"]), 100)


if __name__ == "__main__":
    unittest.main()
