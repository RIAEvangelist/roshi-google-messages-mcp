"""Standalone CLI for Roshi's Google Messages MCP (no AI client required).

Also serves as the CLI-only administrator interface for locking/unlocking the
tamper-resistant privacy policy (`roshi-gmessages-cli policy lock` / `unlock`).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Any

from . import __version__
from .auth import (
    AccountStore,
    browser_login_google_messages,
    detect_adb_binary,
    detect_installed_browsers,
    detect_system_browser_channel,
    get_preferred_browser,
    open_remote_debugging_setup,
    register_local_account,
    set_preferred_browser,
)
from .client import GoogleMessagesClient
from .crypto import active_crypto_backend
from .desktop_app import install_local_desktop_app, open_dashboard_window
from .exporter import export_conversation, resume_export
from .hosting import DEFAULT_MCP_HTTP_PORT, DEFAULT_PORT, get_hosting_manager
from .policy import PrivacyPolicy
from .vault import MessagesVault
from .watcher import MessagesWatchEngine


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="roshi-gmessages-cli",
        description="Roshi's Google Messages MCP — Local-first SMS, MMS & RCS CLI",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    # doctor
    sub.add_parser("doctor", help="Diagnose browser, ADB, accounts, vault, privacy lock, and watcher")

    # auth
    p_auth = sub.add_parser("auth", help="Pair or manage Google Messages accounts")
    auth_sub = p_auth.add_subparsers(dest="auth_cmd", required=True)
    p_login = auth_sub.add_parser("login", help="Pair a Google Messages for Web / Fi / local account")
    p_login.add_argument("--alias", default="personal")
    p_login.add_argument("--mode", choices=["web", "fi", "local"], default="web")
    p_login.add_argument("--pairing", choices=["google_account", "qr"], default="google_account")
    p_login.add_argument("--phone-label", default="")
    p_login.add_argument("--email", default="")
    p_login.add_argument("--label", action="append", dest="labels", default=[])
    p_login.add_argument("--authuser", type=int, default=0)
    p_login.add_argument("--browser", default=None, help="Preferred browser (chrome, msedge, brave, vivaldi, opera, chromium)")
    p_login.add_argument("--isolated", action="store_true", help="Use a dedicated isolated browser profile instead of live browser CDP attach")
    p_login.add_argument("--headless", action="store_true")
    p_login.add_argument("--timeout", type=int, default=240)
    auth_sub.add_parser("browsers", help="List detected system browsers and live remote-debugging readiness")
    p_bset = auth_sub.add_parser("set-browser", help="Set preferred sign-in browser (e.g. chrome, msedge, brave, auto)")
    p_bset.add_argument("browser")
    p_rd = auth_sub.add_parser("remote-debugging", help="Open chrome:// or edge:// remote debugging setup page")
    p_rd.add_argument("--browser", default=None)
    auth_sub.add_parser("list", help="List paired accounts (safe metadata only)")
    p_def = auth_sub.add_parser("default", help="Switch default account")
    p_def.add_argument("account")
    p_rem = auth_sub.add_parser("remove", help="Disconnect an account")
    p_rem.add_argument("account")

    # accounts (unified multi-account CLI parity across Roshi MCPs)
    p_accts = sub.add_parser("accounts", help="List, label, switch default, or remove paired accounts")
    accts_sub = p_accts.add_subparsers(dest="accounts_cmd", required=True)
    accts_sub.add_parser("list", help="List paired accounts with labels and default status")
    p_acct_def = accts_sub.add_parser("default", help="Set the default account by alias, email, phone label, or custom label")
    p_acct_def.add_argument("account")
    p_acct_lbl = accts_sub.add_parser("label", help="Add a custom label to a paired account")
    p_acct_lbl.add_argument("account")
    p_acct_lbl.add_argument("label")
    p_acct_unlbl = accts_sub.add_parser("unlabel", help="Remove a custom label from a paired account")
    p_acct_unlbl.add_argument("account")
    p_acct_unlbl.add_argument("label")
    p_acct_rem = accts_sub.add_parser("remove", help="Disconnect/remove a paired account")
    p_acct_rem.add_argument("account")

    # conversations
    p_convs = sub.add_parser("conversations", help="List SMS/MMS/RCS conversations")
    p_convs.add_argument("--account")
    p_convs.add_argument("--source", choices=["auto", "vault", "live"], default="vault")
    p_convs.add_argument("--search")
    p_convs.add_argument("--unread", action="store_true")
    p_convs.add_argument("--groups", action="store_true")
    p_convs.add_argument("--include-archived", action="store_true")
    p_convs.add_argument("--limit", type=int, default=50)

    # contacts
    p_contacts = sub.add_parser("contacts", help="List vaulted contacts")
    p_contacts.add_argument("--account")
    p_contacts.add_argument("--search")
    p_contacts.add_argument("--limit", type=int, default=100)

    # messages
    p_msgs = sub.add_parser("messages", help="Read messages in a conversation")
    p_msgs.add_argument("conversation")
    p_msgs.add_argument("--account")
    p_msgs.add_argument("--since")
    p_msgs.add_argument("--until")
    p_msgs.add_argument("--sender")
    p_msgs.add_argument("--protocol", choices=["SMS", "MMS", "RCS"])
    p_msgs.add_argument("--has-media", action="store_true")
    p_msgs.add_argument("--ascending", action="store_true")
    p_msgs.add_argument("--limit", type=int, default=50)

    # search
    p_search = sub.add_parser("search", help="Full-text FTS5 + regex search across local vault")
    p_search.add_argument("query", nargs="?", default="")
    p_search.add_argument("--account")
    p_search.add_argument("--conversation")
    p_search.add_argument("--sender")
    p_search.add_argument("--protocol", choices=["SMS", "MMS", "RCS"])
    p_search.add_argument("--since")
    p_search.add_argument("--until")
    p_search.add_argument("--regex")
    p_search.add_argument("--has-media", action="store_true")
    p_search.add_argument("--context", type=int, default=0)
    p_search.add_argument("--limit", type=int, default=50)

    # digest
    p_dig = sub.add_parser("digest", help="Calm unread SMS/MMS/RCS digest")
    p_dig.add_argument("--account")
    p_dig.add_argument("--since", default="24h")
    p_dig.add_argument("--sync", action="store_true")

    # sync
    p_sync = sub.add_parser("sync", help="Sync conversations into local SHA-256 vault")
    p_sync.add_argument("conversation", nargs="?")
    p_sync.add_argument("--account")
    p_sync.add_argument("--all", action="store_true", dest="sync_all")
    p_sync.add_argument("--adb", action="store_true", help="Read SMS via USB/wireless ADB")
    p_sync.add_argument("--max-messages", type=int, default=150)
    p_sync.add_argument("--no-media", action="store_true")

    # import-sms-backup
    p_xml = sub.add_parser("import-sms-backup", help="Import Android SMS Backup & Restore XML")
    p_xml.add_argument("xml_path")
    p_xml.add_argument("--account", default="sms_backup")
    p_xml.add_argument("--no-media", action="store_true")

    # import-takeout
    p_imp = sub.add_parser("import-takeout", help="Import JSON/NDJSON/CSV/XML archive")
    p_imp.add_argument("source_path")
    p_imp.add_argument("--account", default="takeout")

    # export
    p_exp = sub.add_parser("export", help="Export conversation + MMS media to JSON/MD/HTML")
    p_exp.add_argument("conversation")
    p_exp.add_argument("--account")
    p_exp.add_argument("--output")
    p_exp.add_argument("--since")
    p_exp.add_argument("--until")
    p_exp.add_argument("--protocol", choices=["SMS", "MMS", "RCS"])
    p_exp.add_argument("--no-media", action="store_true")
    p_exp.add_argument("--media-only", action="store_true")

    # resume-export
    p_res = sub.add_parser("resume-export", help="Resume or update an existing export directory")
    p_res.add_argument("output_dir")
    p_res.add_argument("--since")
    p_res.add_argument("--until")
    p_res.add_argument("--expand-until-to-now", action="store_true")

    # send
    p_send = sub.add_parser("send", help="Send an SMS/MMS/RCS message (defaults to --dry-run)")
    p_send.add_argument("recipient")
    p_send.add_argument("text", nargs="?", default="")
    p_send.add_argument("--account")
    p_send.add_argument("--attach", action="append", default=[])
    p_send.add_argument("--confirm", action="store_true", help="Actually send (disables dry-run)")

    # policy
    p_pol = sub.add_parser("policy", help="Administer local privacy policy (including CLI-only lock)")
    pol_sub = p_pol.add_subparsers(dest="pol_cmd", required=True)
    pol_sub.add_parser("show", help="Show active privacy policy")
    pol_sub.add_parser("lock", help="Lock privacy policy (prevents AI tools from weakening rules)")
    pol_sub.add_parser("unlock", help="Unlock privacy policy (CLI-only)")
    p_ig_add = pol_sub.add_parser("ignore-add", help="Add an ignore rule")
    p_ig_add.add_argument("category", choices=["accounts", "conversations", "contacts", "keywords", "regexes"])
    p_ig_add.add_argument("value")
    p_ig_rem = pol_sub.add_parser("ignore-remove", help="Remove an ignore rule")
    p_ig_rem.add_argument("category", choices=["accounts", "conversations", "contacts", "keywords", "regexes"])
    p_ig_rem.add_argument("value")
    p_pre_on = pol_sub.add_parser("preset-on", help="Enable a redaction preset (e.g. otp, ssn, credit_card)")
    p_pre_on.add_argument("preset")
    p_pre_off = pol_sub.add_parser("preset-off", help="Disable a redaction preset")
    p_pre_off.add_argument("preset")
    p_test = pol_sub.add_parser("test", help="Test sample SMS text against ignore & redaction rules")
    p_test.add_argument("sample_text")

    # watch
    p_watch = sub.add_parser("watch", help="Watch rules, delta probes & background polling daemon")
    w_sub = p_watch.add_subparsers(dest="w_cmd", required=True)
    w_sub.add_parser("status", help="Show watcher status")
    w_sub.add_parser("list", help="List watch rules")
    p_wprobe = w_sub.add_parser("probe", help="Run a cheap conversation-list delta hash probe (Emissary-compatible JSON)")
    p_wprobe.add_argument("--account")
    p_wprobe.add_argument("--hot-conversation", action="append", dest="hot_conversations", default=[])
    p_wprobe.add_argument("--force-all", action="store_true")
    p_wprobe.add_argument("--always-sync-hot", action="store_true")
    p_wprobe.add_argument("--download-media", action="store_true")
    p_wprobe.add_argument("--advance-cursor", action="store_true")
    p_wonce = w_sub.add_parser("run-once", help="Run one watch evaluation pass")
    p_wonce.add_argument("--account")
    p_wonce.add_argument("--sync", action="store_true")
    p_wonce.add_argument("--delta-probe", action="store_true")
    p_wonce.add_argument("--hot-conversation", action="append", dest="hot_conversations", default=[])
    p_wonce.add_argument("--dry-run", action="store_true")
    p_wdaemon = w_sub.add_parser("daemon", help="Run foreground watcher loop")
    p_wdaemon.add_argument("--account")
    p_wdaemon.add_argument("--interval", type=float, default=20.0)
    p_wdaemon.add_argument("--sync", action="store_true")
    p_wdaemon.add_argument("--delta-probe", action="store_true")
    p_wdaemon.add_argument("--hot-conversation", action="append", dest="hot_conversations", default=[])

    # schedule
    p_sched = sub.add_parser("schedule", help="Local scheduled SMS/MMS outbox")
    s_sub = p_sched.add_subparsers(dest="s_cmd", required=True)
    s_sub.add_parser("list", help="List scheduled messages")
    p_sadd = s_sub.add_parser("add", help="Schedule a future SMS/MMS message")
    p_sadd.add_argument("recipient")
    p_sadd.add_argument("text")
    p_sadd.add_argument("--send-at")
    p_sadd.add_argument("--delay-minutes", type=float)
    p_sadd.add_argument("--attach", action="append", default=[])
    p_sadd.add_argument("--account")
    p_scancel = s_sub.add_parser("cancel", help="Cancel a pending scheduled job")
    p_scancel.add_argument("job_id")
    p_sproc = s_sub.add_parser("process", help="Dispatch due scheduled messages now")
    p_sproc.add_argument("--dry-run", action="store_true")

    # hosting (Local-Only / Intranet LAN Sanctuary Dashboard & Streamable HTTP MCP)
    p_host = sub.add_parser("hosting", help="Manage Local-Only / Intranet (LAN) hosting, Sanctuary Dashboard, and Streamable HTTP MCP")
    h_sub = p_host.add_subparsers(dest="h_cmd", required=True)
    h_sub.add_parser("status", help="Show safe hosting status (masked token preview only)")
    p_hstart = h_sub.add_parser("start", help="Start the Sanctuary Status & Hosting Dashboard server")
    p_hstart.add_argument("--port", type=int, default=None, help=f"Dashboard port (default {DEFAULT_PORT})")
    p_hstart.add_argument("--foreground", action="store_true", help="Run in foreground instead of detached background")
    h_sub.add_parser("stop", help="Stop the Sanctuary Status & Hosting Dashboard server")
    p_hen = h_sub.add_parser("enable-intranet", help="Enable opt-in Intranet (LAN) access with Bearer token auth")
    p_hen.add_argument("--no-auth", action="store_true", help="Disable Bearer auth (not recommended)")
    p_hen.add_argument("--port", type=int, default=None, help=f"Optional port override (default {DEFAULT_PORT})")
    h_sub.add_parser("disable-intranet", help="Switch back to strictly local_only (127.0.0.1)")
    h_sub.add_parser("rotate-token", help="Rotate the Intranet Bearer token (rsh_...)")
    p_hserve = h_sub.add_parser("serve", help="Run the Sanctuary Dashboard (or Streamable HTTP MCP with --mcp-http) in foreground")
    p_hserve.add_argument("--port", type=int, default=None, help=f"Dashboard port (default {DEFAULT_PORT})")
    p_hserve.add_argument("--mcp-http", action="store_true", help="Also run MCP over Streamable HTTP for remote LAN clients")
    p_hserve.add_argument("--mcp-port", type=int, default=None, help=f"Streamable HTTP MCP port (default {DEFAULT_MCP_HTTP_PORT})")
    p_hserve.add_argument("--mcp-path", default="/mcp", help="Streamable HTTP MCP mount path (default /mcp)")
    p_hmcp = h_sub.add_parser("serve-mcp-http", help="Run MCP server over Streamable HTTP transport")
    p_hmcp.add_argument("--port", type=int, default=None, help=f"Streamable HTTP MCP port (default {DEFAULT_MCP_HTTP_PORT})")
    p_hmcp.add_argument("--dashboard-port", type=int, default=None, help=f"Dashboard port (default {DEFAULT_PORT})")
    p_hmcp.add_argument("--path", default="/mcp", help="Streamable HTTP MCP mount path (default /mcp)")
    p_hmcp.add_argument("--no-dashboard", action="store_true", help="Do not start companion Sanctuary Dashboard")
    p_hopen = h_sub.add_parser("open-dashboard", help="Start the Sanctuary Dashboard if needed and open it as a native desktop app window")
    p_hopen.add_argument("--port", type=int, default=None, help=f"Dashboard port (default {DEFAULT_PORT})")
    p_hopen.add_argument("--no-prefer-installed", action="store_true", help="Open chromeless Edge/Chrome --app window instead of installed PWA/shortcut")
    p_hinst = h_sub.add_parser("install-app", help="Install Roshi's Google Messages as a native local desktop app shortcut")
    p_hinst.add_argument("--port", type=int, default=None, help=f"Dashboard port (default {DEFAULT_PORT})")
    p_hinst.add_argument("--no-desktop-shortcut", action="store_true", help="Skip creating a Desktop shortcut")

    p_smcp = sub.add_parser("serve-mcp-http", help="Run MCP server over Streamable HTTP transport (alias for hosting serve-mcp-http)")
    p_smcp.add_argument("--port", type=int, default=None, help=f"Streamable HTTP MCP port (default {DEFAULT_MCP_HTTP_PORT})")
    p_smcp.add_argument("--dashboard-port", type=int, default=None, help=f"Dashboard port (default {DEFAULT_PORT})")
    p_smcp.add_argument("--path", default="/mcp", help="Streamable HTTP MCP mount path (default /mcp)")
    p_smcp.add_argument("--no-dashboard", action="store_true", help="Do not start companion Sanctuary Dashboard")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    policy = PrivacyPolicy()
    store = AccountStore()
    vault = MessagesVault(policy=policy)
    client = GoogleMessagesClient(store=store, policy=policy, vault=vault)
    watcher = MessagesWatchEngine(client=client, vault=vault, policy=policy)

    if args.cmd == "doctor":
        ch, bp = detect_system_browser_channel()
        _print_json(
            {
                "version": __version__,
                "state_dir": str(store.state_dir),
                "crypto_backend": active_crypto_backend(),
                "browser_channel": ch,
                "browser_path": bp,
                "adb_path": detect_adb_binary(),
                "default_account": store.get_default_alias(),
                "accounts": [a.safe_dict() for a in store.list_accounts()],
                "vault": vault.stats(),
                "privacy": {"locked": policy.locked, "redaction_enabled": policy.redaction_enabled},
                "watcher": watcher.status(),
            }
        )
        return 0

    if args.cmd == "auth":
        if args.auth_cmd == "login":
            if args.mode == "local":
                _print_json(
                    register_local_account(
                        store,
                        alias=args.alias,
                        phone_label=args.phone_label,
                        email=args.email,
                        labels=args.labels or None,
                        make_default=True,
                    )
                )
            else:
                _print_json(
                    browser_login_google_messages(
                        store,
                        alias=args.alias,
                        mode=args.mode,
                        pairing_method=args.pairing,
                        phone_label=args.phone_label,
                        labels=args.labels or None,
                        authuser=args.authuser,
                        headless=args.headless,
                        timeout_seconds=args.timeout,
                        make_default=True,
                        browser=args.browser,
                        use_live_browser=not args.isolated,
                    )
                )
        elif args.auth_cmd == "browsers":
            _print_json(
                {
                    "preferred_browser": get_preferred_browser(store.state_dir),
                    "browsers": detect_installed_browsers(),
                }
            )
        elif args.auth_cmd == "set-browser":
            _print_json(set_preferred_browser(args.browser, state_dir=store.state_dir))
        elif args.auth_cmd == "remote-debugging":
            _print_json(open_remote_debugging_setup(args.browser, state_dir=store.state_dir))
        elif args.auth_cmd == "list":
            accounts = store.list_accounts()
            env_account = (os.environ.get("ROSHI_ACCOUNT") or "").strip() or (
                os.environ.get("AGY_ACCOUNT") or ""
            ).strip() or None
            _print_json(
                {
                    "default_account": store.get_default_alias(),
                    "env_account": env_account,
                    "count": len(accounts),
                    "accounts": [a.safe_dict() for a in accounts],
                }
            )
        elif args.auth_cmd == "default":
            prof = store.set_default_account(args.account)
            _print_json({"default_account": prof.alias, "account": prof.safe_dict()})
        elif args.auth_cmd == "remove":
            _print_json(store.remove_account(args.account))
        return 0

    if args.cmd == "accounts":
        if args.accounts_cmd == "list":
            accounts = store.list_accounts()
            env_account = (os.environ.get("ROSHI_ACCOUNT") or "").strip() or (
                os.environ.get("AGY_ACCOUNT") or ""
            ).strip() or None
            _print_json(
                {
                    "default_account": store.get_default_alias(),
                    "env_account": env_account,
                    "count": len(accounts),
                    "accounts": [a.safe_dict() for a in accounts],
                }
            )
        elif args.accounts_cmd == "default":
            prof = store.set_default_account(args.account)
            _print_json({"default_account": prof.alias, "account": prof.safe_dict()})
        elif args.accounts_cmd == "label":
            prof = store.add_label(args.account, args.label)
            _print_json({"account": prof.safe_dict(), "labels": list(prof.labels)})
        elif args.accounts_cmd == "unlabel":
            prof = store.remove_label(args.account, args.label)
            _print_json({"account": prof.safe_dict(), "labels": list(prof.labels)})
        elif args.accounts_cmd == "remove":
            _print_json(store.remove_account(args.account))
        return 0

    if args.cmd == "conversations":
        if args.source == "live":
            _print_json(client.list_conversations_live(account=args.account, search=args.search, limit=args.limit))
        else:
            convs = vault.list_conversations(
                account=args.account,
                search=args.search,
                unread_only=args.unread,
                groups_only=args.groups,
                include_archived=args.include_archived,
                limit=args.limit,
            )
            _print_json({"count": len(convs), "conversations": convs})
        return 0

    if args.cmd == "contacts":
        items = vault.list_contacts(account=args.account, search=args.search, limit=args.limit)
        _print_json({"count": len(items), "contacts": items})
        return 0

    if args.cmd == "messages":
        _print_json(
            vault.get_messages(
                args.conversation,
                account=args.account,
                since=args.since,
                until=args.until,
                sender=args.sender,
                protocol=args.protocol,
                has_media=args.has_media,
                ascending=args.ascending,
                limit=args.limit,
            )
        )
        return 0

    if args.cmd == "search":
        hits = vault.search_messages(
            query=args.query,
            account=args.account,
            conversation=args.conversation,
            sender=args.sender,
            protocol=args.protocol,
            since=args.since,
            until=args.until,
            has_media=args.has_media,
            regex=args.regex,
            context_messages=args.context,
            limit=args.limit,
        )
        _print_json({"count": len(hits), "messages": hits})
        return 0

    if args.cmd == "digest":
        if args.sync:
            client.sync_all_conversations(account=args.account, all_accounts=(args.account is None), download_media=False)
        _print_json(vault.get_unread_digest(account=args.account, since=args.since))
        return 0

    if args.cmd == "sync":
        if args.adb:
            _print_json(client.sync_from_adb(account=args.account or "adb_phone", limit=args.max_messages))
        elif args.conversation:
            _print_json(
                client.sync_conversation(
                    args.conversation,
                    account=args.account,
                    max_messages=args.max_messages,
                    download_media=not args.no_media,
                )
            )
        else:
            _print_json(
                client.sync_all_conversations(
                    account=args.account,
                    all_accounts=args.sync_all,
                    max_messages_per_conversation=args.max_messages,
                    download_media=not args.no_media,
                )
            )
        return 0

    if args.cmd == "import-sms-backup":
        if not any(a.alias == args.account for a in store.list_accounts()):
            register_local_account(store, alias=args.account)
        _print_json(vault.import_sms_backup_xml(args.xml_path, account=args.account, extract_media=not args.no_media))
        return 0

    if args.cmd == "import-takeout":
        if not any(a.alias == args.account for a in store.list_accounts()):
            register_local_account(store, alias=args.account)
        _print_json(vault.import_takeout(args.source_path, account=args.account))
        return 0

    if args.cmd == "export":
        _print_json(
            export_conversation(
                vault,
                args.conversation,
                account=args.account,
                output_dir=args.output,
                since=args.since,
                until=args.until,
                protocol=args.protocol,
                include_media=not args.no_media,
                media_only=args.media_only,
            )
        )
        return 0

    if args.cmd == "resume-export":
        _print_json(
            resume_export(
                vault,
                args.output_dir,
                since=args.since,
                until=args.until,
                expand_until_to_now=args.expand_until_to_now,
            )
        )
        return 0

    if args.cmd == "send":
        _print_json(
            client.send_message(
                args.recipient,
                text=args.text,
                account=args.account,
                attachments=args.attach or None,
                dry_run=not args.confirm,
            )
        )
        return 0

    if args.cmd == "policy":
        if args.pol_cmd == "show":
            _print_json(policy.get_summary())
        elif args.pol_cmd == "lock":
            _print_json(policy.set_locked(True))
        elif args.pol_cmd == "unlock":
            _print_json(policy.set_locked(False))
        elif args.pol_cmd == "ignore-add":
            _print_json(policy.add_ignore(args.category, args.value))
        elif args.pol_cmd == "ignore-remove":
            _print_json(policy.remove_ignore(args.category, args.value, allow_when_locked=True))
        elif args.pol_cmd == "preset-on":
            _print_json(policy.enable_redaction_preset(args.preset))
        elif args.pol_cmd == "preset-off":
            _print_json(policy.disable_redaction_preset(args.preset, allow_when_locked=True))
        elif args.pol_cmd == "test":
            _print_json(policy.test_text(args.sample_text))
        return 0

    if args.cmd == "watch":
        if args.w_cmd == "status":
            _print_json(watcher.status())
        elif args.w_cmd == "list":
            _print_json({"rules": watcher.list_rules()})
        elif args.w_cmd == "probe":
            res = watcher.delta_probe(
                account=args.account,
                hot_conversations=args.hot_conversations or None,
                force_all=bool(args.force_all),
                sync_changed_only=not bool(args.always_sync_hot),
                download_media=bool(args.download_media),
                advance_cursor=bool(args.advance_cursor),
            )
            _print_json(res)
            return 0 if res.get("status") == "ok" else 1
        elif args.w_cmd == "run-once":
            _print_json(
                watcher.run_once(
                    account=args.account,
                    sync_first=args.sync,
                    delta_probe=bool(args.delta_probe),
                    hot_conversations=args.hot_conversations or None,
                    dry_run=args.dry_run,
                )
            )
        elif args.w_cmd == "daemon":
            print(f"[roshi-google-messages-mcp] Watching every {args.interval}s (Ctrl+C to stop)...", file=sys.stderr)
            try:
                while True:
                    res = watcher.run_once(
                        account=args.account,
                        sync_first=args.sync,
                        delta_probe=bool(args.delta_probe),
                        hot_conversations=args.hot_conversations or None,
                        dry_run=False,
                    )
                    if res["new_messages"] or res["triggered_count"]:
                        _print_json(res)
                    time.sleep(max(5.0, args.interval))
            except KeyboardInterrupt:
                return 0
        return 0

    if args.cmd == "schedule":
        if args.s_cmd == "list":
            _print_json({"jobs": watcher.list_scheduled()})
        elif args.s_cmd == "add":
            _print_json(
                watcher.schedule_message(
                    recipient=args.recipient,
                    text=args.text,
                    attachments=args.attach or None,
                    account=args.account,
                    send_at=args.send_at,
                    delay_minutes=args.delay_minutes,
                )
            )
        elif args.s_cmd == "cancel":
            _print_json(watcher.cancel_scheduled(args.job_id))
        elif args.s_cmd == "process":
            _print_json(watcher.process_outbox(dry_run=args.dry_run))
        return 0

    if args.cmd == "hosting":
        mgr = get_hosting_manager()
        if args.h_cmd == "status":
            _print_json(mgr.status())
            return 0
        if args.h_cmd == "enable-intranet":
            _print_json(mgr.enable_intranet(require_auth=not args.no_auth, port=args.port))
            return 0
        if args.h_cmd == "disable-intranet":
            _print_json(mgr.disable_intranet())
            return 0
        if args.h_cmd == "rotate-token":
            _print_json(mgr.rotate_token())
            return 0
        if args.h_cmd == "stop":
            _print_json(mgr.stop())
            return 0
        if args.h_cmd == "start":
            if args.foreground:
                mgr.serve_forever(port=args.port)
                return 0
            _print_json(mgr.start_background_process(port=args.port))
            return 0
        if args.h_cmd == "serve":
            if args.mcp_http:
                from .server import mcp

                mgr.serve_mcp_http(
                    mcp,
                    port=args.mcp_port,
                    dashboard_port=args.port,
                    streamable_http_path=args.mcp_path,
                    start_dashboard=True,
                )
            else:
                mgr.serve_forever(port=args.port)
            return 0
        if args.h_cmd == "serve-mcp-http":
            from .server import mcp

            mgr.serve_mcp_http(
                mcp,
                port=args.port,
                dashboard_port=args.dashboard_port,
                streamable_http_path=args.path,
                start_dashboard=not args.no_dashboard,
            )
            return 0
        if args.h_cmd == "open-dashboard":
            _print_json(
                open_dashboard_window(
                    port=args.port,
                    prefer_installed=not args.no_prefer_installed,
                )
            )
            return 0
        if args.h_cmd == "install-app":
            _print_json(
                install_local_desktop_app(
                    port=args.port if args.port is not None else mgr.load_config().port,
                    state_dir=mgr.state_dir,
                    create_desktop_shortcut=not args.no_desktop_shortcut,
                )
            )
            return 0

    if args.cmd == "serve-mcp-http":
        from .server import mcp

        get_hosting_manager().serve_mcp_http(
            mcp,
            port=args.port,
            dashboard_port=args.dashboard_port,
            streamable_http_path=args.path,
            start_dashboard=not args.no_dashboard,
        )
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
