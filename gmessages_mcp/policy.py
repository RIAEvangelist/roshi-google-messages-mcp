"""Local privacy policy: strict ignore lists and text/metadata redaction for Roshi's Google Messages MCP.

Stored privately per-user at ~/.roshi-google-messages-mcp/privacy_policy.json (mode 0600 on POSIX).
Supports a tamper-resistant CLI-only lock mode: while locked, MCP tools can still inspect
the policy and add stricter ignore/redaction rules, but cannot remove ignore entries,
disable redaction, or weaken protections.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
from pathlib import Path
from typing import Any

DEFAULT_STATE_DIR = Path(
    os.environ.get("ROSHI_GMESSAGES_STATE_DIR") or (Path.home() / ".roshi-google-messages-mcp")
)
DEFAULT_POLICY_PATH = DEFAULT_STATE_DIR / "privacy_policy.json"


class PolicyLockedError(PermissionError):
    """Raised when an MCP tool attempts to weaken a CLI-locked privacy policy."""


def normalize_phone_digits(value: str | None) -> str:
    """Return canonical digits (stripping leading US country code 1 on 11-digit numbers) for matching."""
    if not value:
        return ""
    digits = re.sub(r"\D", "", str(value))
    if len(digits) == 11 and digits.startswith("1"):
        return digits[1:]
    return digits


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        val = int(ch)
        if idx % 2 == parity:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


PRESET_PATTERNS: dict[str, tuple[re.Pattern[str], str]] = {
    "otp": (
        re.compile(
            r"(?i)(?:\bG-\d{6}\b"
            r"|\b(?:verification|security|login|sign[- ]?in|one[- ]?time|auth(?:entication)?|2fa|mfa|pass)\s*code\b(?:[^\n\r]{0,16}?\b\d{4,8}\b)?"
            r"|\bcode\s*(?:is|:)\s*\d{4,8}\b"
            r"|\bOTP\s*(?:is|:)?\s*\d{4,8}\b)"
        ),
        "[REDACTED:OTP]",
    ),
    "ssn": (
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED:SSN]",
    ),
    "credit_card": (
        re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        "[REDACTED:CARD]",
    ),
    "email": (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED:EMAIL]",
    ),
    "phone": (
        re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]?\d{3}[-.\s]?\d{4}(?!\w)"),
        "[REDACTED:PHONE]",
    ),
    "secrets": (
        re.compile(
            r"(?:-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
            r"|Bearer\s+[A-Za-z0-9._\-]{16,}"
            r"|\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}"
            r"|ya29\.[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b)"
        ),
        "[REDACTED:SECRET]",
    ),
    "bank_account": (
        re.compile(r"(?i)\b(?:routing|account|acct|iban)[\s#:=-]{1,4}[A-Z0-9-]{6,34}\b"),
        "[REDACTED:BANK]",
    ),
    "ipv4": (
        re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
        ),
        "[REDACTED:IP]",
    ),
}

IGNORE_CATEGORIES = ("accounts", "conversations", "contacts", "keywords", "regexes")


def _default_policy_dict() -> dict[str, Any]:
    return {
        "version": 1,
        "locked": False,
        "ignore": {
            "accounts": [],
            "conversations": [],
            "contacts": [],
            "keywords": [],
            "regexes": [],
            "blockSendToIgnored": True,
        },
        "redaction": {
            "enabled": False,
            "presets": [],
            "customTerms": [],
            "customRegexes": [],
            "blockMediaOnRedacted": False,
            "redactFilenames": True,
        },
    }


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _glob_or_exact(pattern: str, candidate: str) -> bool:
    pat = pattern.strip().lower()
    cand = candidate.strip().lower()
    if not pat or not cand:
        return False
    if any(ch in pat for ch in "*?["):
        return fnmatch.fnmatchcase(cand, pat)
    if cand == pat:
        return True
    # Phone-number-aware equivalence (e.g. "+1 (555) 234-5678" == "5552345678")
    pat_digits = normalize_phone_digits(pat)
    cand_digits = normalize_phone_digits(cand)
    if len(pat_digits) >= 7 and pat_digits == cand_digits:
        return True
    return False


class PrivacyPolicy:
    """Enforces per-user ignore lists and text/metadata redaction across Google Messages."""

    def __init__(self, path: Path | str | None = None) -> None:
        env_path = os.environ.get("ROSHI_GMESSAGES_POLICY_PATH")
        if path:
            self.path = Path(path)
        elif env_path:
            self.path = Path(env_path)
        else:
            state_dir = os.environ.get("ROSHI_GMESSAGES_STATE_DIR")
            self.path = (Path(state_dir) / "privacy_policy.json") if state_dir else DEFAULT_POLICY_PATH
        self._data: dict[str, Any] = _default_policy_dict()
        self.reload()

    def reload(self) -> dict[str, Any]:
        default = _default_policy_dict()
        if self.path.exists():
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    default["locked"] = bool(loaded.get("locked", False))
                    if isinstance(loaded.get("ignore"), dict):
                        ig = loaded["ignore"]
                        for cat in IGNORE_CATEGORIES:
                            vals = ig.get(cat, [])
                            if isinstance(vals, list):
                                default["ignore"][cat] = [str(v) for v in vals if str(v).strip()]
                        if "blockSendToIgnored" in ig:
                            default["ignore"]["blockSendToIgnored"] = bool(ig["blockSendToIgnored"])
                    if isinstance(loaded.get("redaction"), dict):
                        red = loaded["redaction"]
                        default["redaction"]["enabled"] = bool(red.get("enabled", False))
                        presets = red.get("presets", [])
                        if isinstance(presets, list):
                            default["redaction"]["presets"] = [
                                str(p) for p in presets if str(p) in PRESET_PATTERNS
                            ]
                        terms = red.get("customTerms", [])
                        if isinstance(terms, list):
                            default["redaction"]["customTerms"] = [
                                t for t in terms if isinstance(t, dict) and t.get("term")
                            ]
                        regexes = red.get("customRegexes", [])
                        if isinstance(regexes, list):
                            default["redaction"]["customRegexes"] = [
                                r for r in regexes if isinstance(r, dict) and r.get("pattern")
                            ]
                        if "blockMediaOnRedacted" in red:
                            default["redaction"]["blockMediaOnRedacted"] = bool(
                                red["blockMediaOnRedacted"]
                            )
                        if "redactFilenames" in red:
                            default["redaction"]["redactFilenames"] = bool(red["redactFilenames"])
            except Exception:
                pass
        self._data = default
        return self._data

    def save(self) -> None:
        _atomic_write_json(self.path, self._data)

    @property
    def locked(self) -> bool:
        return bool(self._data.get("locked", False))

    @property
    def redaction_enabled(self) -> bool:
        return bool(self._data["redaction"].get("enabled", False))

    @property
    def block_media_on_redacted(self) -> bool:
        return bool(self._data["redaction"].get("blockMediaOnRedacted", False))

    @property
    def block_send_to_ignored(self) -> bool:
        return bool(self._data["ignore"].get("blockSendToIgnored", True))

    def get_summary(self) -> dict[str, Any]:
        return {
            "policyPath": str(self.path),
            "availablePresets": sorted(PRESET_PATTERNS.keys()),
            "ignoreCategories": list(IGNORE_CATEGORIES),
            **json.loads(json.dumps(self._data)),
        }

    def set_locked(self, locked: bool) -> dict[str, Any]:
        """Lock/unlock policy (intended for CLI administration only)."""
        self._data["locked"] = bool(locked)
        self.save()
        return self.get_summary()

    # ------------------------------------------------------------------
    # Ignore List Management & Checks
    # ------------------------------------------------------------------

    def add_ignore(self, category: str, value: str) -> dict[str, Any]:
        cat = category.strip().lower()
        if cat not in IGNORE_CATEGORIES:
            raise ValueError(f"Invalid ignore category {category!r}. Expected one of {IGNORE_CATEGORIES}.")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Ignore value cannot be empty.")
        if cat == "regexes":
            re.compile(cleaned)
        bucket: list[str] = self._data["ignore"][cat]
        if cleaned not in bucket:
            bucket.append(cleaned)
            self.save()
        return self.get_summary()

    def remove_ignore(
        self, category: str, value: str, *, allow_when_locked: bool = False
    ) -> dict[str, Any]:
        if self.locked and not allow_when_locked:
            raise PolicyLockedError(
                "Privacy policy is locked. Unlock via CLI (`gmessages-tool.ps1 policy unlock` or "
                "`roshi-gmessages-cli policy unlock`) before removing ignore rules."
            )
        cat = category.strip().lower()
        if cat not in IGNORE_CATEGORIES:
            raise ValueError(f"Invalid ignore category {category!r}. Expected one of {IGNORE_CATEGORIES}.")
        cleaned = value.strip()
        self._data["ignore"][cat] = [x for x in self._data["ignore"][cat] if x != cleaned]
        self.save()
        return self.get_summary()

    def set_block_send_to_ignored(
        self, block: bool, *, allow_when_locked: bool = False
    ) -> dict[str, Any]:
        if self.locked and not block and not allow_when_locked:
            raise PolicyLockedError(
                "Privacy policy is locked; cannot disable blockSendToIgnored from MCP."
            )
        self._data["ignore"]["blockSendToIgnored"] = bool(block)
        self.save()
        return self.get_summary()

    def is_account_ignored(self, *candidates: str | None) -> bool:
        rules = self._data["ignore"]["accounts"]
        if not rules:
            return False
        for cand in candidates:
            if not cand:
                continue
            for pat in rules:
                if _glob_or_exact(pat, str(cand)):
                    return True
        return False

    def is_contact_ignored(self, candidates: list[str | None]) -> bool:
        rules = self._data["ignore"]["contacts"]
        if not rules:
            return False
        for cand in candidates:
            if not cand:
                continue
            for pat in rules:
                if _glob_or_exact(pat, str(cand)):
                    return True
        return False

    def is_conversation_ignored(self, conv: dict[str, Any] | str | None) -> bool:
        conv_rules = self._data["ignore"]["conversations"]
        contact_rules = self._data["ignore"]["contacts"]
        if (not conv_rules and not contact_rules) or conv is None:
            return False

        cands: list[str] = []
        contact_cands: list[str] = []
        if isinstance(conv, str):
            cands = [conv]
            contact_cands = [conv]
        else:
            cands = [
                str(conv.get("conversation_id") or ""),
                str(conv.get("display_name") or ""),
                str(conv.get("conversation_name") or ""),
            ]
            for p in conv.get("phone_numbers") or []:
                cands.append(str(p))
                contact_cands.append(str(p))
            for part in conv.get("participants") or []:
                if isinstance(part, dict):
                    for k in ("name", "display_name", "phone", "phone_number"):
                        if part.get(k):
                            contact_cands.append(str(part[k]))
                elif part:
                    contact_cands.append(str(part))
            contact_cands.extend(cands)

        for cand in cands:
            if not cand:
                continue
            for pat in conv_rules:
                if _glob_or_exact(pat, cand):
                    return True

        # For 1:1 conversations, also ignore if the sole contact is ignored
        is_group = bool(conv.get("is_group", False)) if isinstance(conv, dict) else False
        if not is_group and contact_rules:
            for cand in contact_cands:
                if not cand:
                    continue
                for pat in contact_rules:
                    if _glob_or_exact(pat, cand):
                        return True
        return False

    def match_text_ignore(self, text: str | None) -> list[str]:
        if not text:
            return []
        matches: list[str] = []
        low = text.lower()
        for kw in self._data["ignore"]["keywords"]:
            if kw.lower() in low:
                matches.append(f"keyword:{kw}")
        for pat in self._data["ignore"]["regexes"]:
            try:
                if re.search(pat, text, re.IGNORECASE):
                    matches.append(f"regex:{pat}")
            except re.error:
                continue
        return matches

    def is_message_ignored(self, msg: dict[str, Any]) -> bool:
        if self.is_account_ignored(msg.get("account"), msg.get("account_email")):
            return True
        if self.is_conversation_ignored(
            {
                "conversation_id": msg.get("conversation_id"),
                "display_name": msg.get("conversation_name"),
                "phone_numbers": [msg.get("sender_phone")] if msg.get("sender_phone") else [],
                "is_group": bool(msg.get("is_group", False)),
            }
        ):
            return True
        if self.is_contact_ignored([msg.get("sender_name"), msg.get("sender_phone")]):
            return True

        parts = [str(msg.get("text") or "")]
        for att in msg.get("attachments") or []:
            if isinstance(att, dict):
                parts.append(str(att.get("file_name") or att.get("name") or ""))
                parts.append(str(att.get("caption") or ""))
        haystack = "\n".join(p for p in parts if p)
        return bool(self.match_text_ignore(haystack))

    def ensure_conversation_allowed(
        self, conv: dict[str, Any] | str, *, account: str | None = None, is_send: bool = False
    ) -> None:
        if is_send and not self.block_send_to_ignored:
            return
        if account and self.is_account_ignored(account):
            raise PermissionError(
                f"Access denied by local privacy ignore policy for account {account!r}."
            )
        if self.is_conversation_ignored(conv):
            label = (
                conv
                if isinstance(conv, str)
                else (conv.get("display_name") or conv.get("conversation_id"))
            )
            raise PermissionError(
                f"Access denied by local privacy ignore policy for conversation {label!r}."
            )

    def ensure_send_allowed(
        self,
        *,
        account: str | None = None,
        conversation: dict[str, Any] | str | None = None,
        recipient_hints: list[str | None] | None = None,
        text: str | None = None,
    ) -> None:
        if not self.block_send_to_ignored:
            return
        if account and self.is_account_ignored(account):
            raise PermissionError(f"Sending blocked by privacy ignore policy for account {account!r}.")
        if conversation is not None and self.is_conversation_ignored(conversation):
            raise PermissionError(
                f"Sending blocked by privacy ignore policy for conversation {conversation!r}."
            )
        if recipient_hints and self.is_contact_ignored(recipient_hints):
            raise PermissionError("Sending blocked by privacy ignore policy for ignored contact.")
        if text and self.match_text_ignore(text):
            raise PermissionError("Sending blocked by privacy ignore policy (matched blocked keyword/regex).")

    # ------------------------------------------------------------------
    # Redaction Rules Management & Execution
    # ------------------------------------------------------------------

    def set_redaction_enabled(
        self, enabled: bool, *, allow_when_locked: bool = False
    ) -> dict[str, Any]:
        if self.locked and not enabled and not allow_when_locked:
            raise PolicyLockedError("Privacy policy is locked; cannot disable redaction from MCP.")
        self._data["redaction"]["enabled"] = bool(enabled)
        self.save()
        return self.get_summary()

    def set_block_media_on_redacted(
        self, enabled: bool, *, allow_when_locked: bool = False
    ) -> dict[str, Any]:
        if self.locked and not enabled and not allow_when_locked:
            raise PolicyLockedError(
                "Privacy policy is locked; cannot disable blockMediaOnRedacted from MCP."
            )
        self._data["redaction"]["blockMediaOnRedacted"] = bool(enabled)
        self.save()
        return self.get_summary()

    def enable_redaction_preset(self, preset: str) -> dict[str, Any]:
        p = preset.strip().lower()
        if p not in PRESET_PATTERNS:
            raise ValueError(f"Unknown preset {preset!r}. Available: {sorted(PRESET_PATTERNS.keys())}")
        presets: list[str] = self._data["redaction"]["presets"]
        if p not in presets:
            presets.append(p)
        self._data["redaction"]["enabled"] = True
        self.save()
        return self.get_summary()

    def disable_redaction_preset(
        self, preset: str, *, allow_when_locked: bool = False
    ) -> dict[str, Any]:
        if self.locked and not allow_when_locked:
            raise PolicyLockedError("Privacy policy is locked; cannot disable redaction presets from MCP.")
        p = preset.strip().lower()
        self._data["redaction"]["presets"] = [
            x for x in self._data["redaction"]["presets"] if x != p
        ]
        self.save()
        return self.get_summary()

    def add_redaction_term(
        self,
        term: str,
        *,
        replacement: str = "[REDACTED]",
        case_sensitive: bool = False,
        whole_word: bool = False,
    ) -> dict[str, Any]:
        cleaned = term.strip()
        if not cleaned:
            raise ValueError("Redaction term cannot be empty.")
        entry = {
            "term": cleaned,
            "replacement": replacement or "[REDACTED]",
            "caseSensitive": bool(case_sensitive),
            "wholeWord": bool(whole_word),
        }
        terms = [t for t in self._data["redaction"]["customTerms"] if t.get("term") != cleaned]
        terms.append(entry)
        self._data["redaction"]["customTerms"] = terms
        self._data["redaction"]["enabled"] = True
        self.save()
        return self.get_summary()

    def remove_redaction_term(
        self, term: str, *, allow_when_locked: bool = False
    ) -> dict[str, Any]:
        if self.locked and not allow_when_locked:
            raise PolicyLockedError("Privacy policy is locked; cannot remove custom redaction terms.")
        self._data["redaction"]["customTerms"] = [
            t for t in self._data["redaction"]["customTerms"] if t.get("term") != term
        ]
        self.save()
        return self.get_summary()

    def add_redaction_regex(
        self,
        name: str,
        pattern: str,
        *,
        replacement: str = "[REDACTED]",
        case_sensitive: bool = False,
    ) -> dict[str, Any]:
        if not name.strip():
            raise ValueError("Regex rule name cannot be empty.")
        re.compile(pattern)
        entry = {
            "name": name.strip(),
            "pattern": pattern,
            "replacement": replacement or "[REDACTED]",
            "caseSensitive": bool(case_sensitive),
        }
        rules = [r for r in self._data["redaction"]["customRegexes"] if r.get("name") != entry["name"]]
        rules.append(entry)
        self._data["redaction"]["customRegexes"] = rules
        self._data["redaction"]["enabled"] = True
        self.save()
        return self.get_summary()

    def remove_redaction_regex(
        self, name: str, *, allow_when_locked: bool = False
    ) -> dict[str, Any]:
        if self.locked and not allow_when_locked:
            raise PolicyLockedError("Privacy policy is locked; cannot remove custom regex rules.")
        self._data["redaction"]["customRegexes"] = [
            r for r in self._data["redaction"]["customRegexes"] if r.get("name") != name
        ]
        self.save()
        return self.get_summary()

    def redact_text_with_count(self, text: str | None) -> tuple[str, int]:
        if not text:
            return ("", 0)
        red = self._data["redaction"]
        if not red.get("enabled", False):
            return (text, 0)

        out = text
        count = 0

        for preset in red.get("presets", []):
            spec = PRESET_PATTERNS.get(preset)
            if not spec:
                continue
            rx, repl = spec
            if preset == "credit_card":

                def _cc_sub(m: re.Match[str], _repl: str = repl) -> str:
                    nonlocal count
                    raw = m.group(0)
                    digits = re.sub(r"\D", "", raw)
                    if _luhn_valid(digits):
                        count += 1
                        return _repl
                    return raw

                out = rx.sub(_cc_sub, out)
            else:
                out, n = rx.subn(repl, out)
                count += n

        for item in red.get("customTerms", []):
            term = item.get("term", "")
            if not term:
                continue
            repl = str(item.get("replacement") or "[REDACTED]")
            flags = 0 if item.get("caseSensitive") else re.IGNORECASE
            pat = rf"\b{re.escape(term)}\b" if item.get("wholeWord") else re.escape(term)
            out, n = re.subn(pat, lambda _: repl, out, flags=flags)
            count += n

        for item in red.get("customRegexes", []):
            pat = item.get("pattern", "")
            if not pat:
                continue
            repl = str(item.get("replacement") or "[REDACTED]")
            flags = 0 if item.get("caseSensitive") else re.IGNORECASE
            try:
                out, n = re.subn(pat, lambda _: repl, out, flags=flags)
                count += n
            except re.error:
                continue

        return (out, count)

    def redact_text(self, text: str | None) -> str:
        return self.redact_text_with_count(text)[0]

    def redact_message(self, msg: dict[str, Any]) -> tuple[dict[str, Any], int]:
        """Return a redacted deep copy of a normalized Google Messages dict."""
        copy = json.loads(json.dumps(msg))
        if not self.redaction_enabled:
            if isinstance(copy.get("reactions"), list):
                copy["reactions"] = [
                    r
                    for r in copy["reactions"]
                    if not self.is_contact_ignored([r.get("sender_name"), r.get("sender_phone")])
                ]
            return (copy, 0)

        total = 0
        for field in ("text", "original_text", "sender_name", "sender_phone", "conversation_name"):
            if isinstance(copy.get(field), str) and copy[field]:
                copy[field], n = self.redact_text_with_count(copy[field])
                total += n

        if isinstance(copy.get("edit_history"), list):
            for entry in copy["edit_history"]:
                if isinstance(entry, dict) and isinstance(entry.get("text"), str):
                    entry["text"], n = self.redact_text_with_count(entry["text"])
                    total += n

        if isinstance(copy.get("reactions"), list):
            kept_reactions = []
            for r in copy["reactions"]:
                if self.is_contact_ignored([r.get("sender_name"), r.get("sender_phone")]):
                    continue
                if isinstance(r.get("sender_name"), str):
                    r["sender_name"], n = self.redact_text_with_count(r["sender_name"])
                    total += n
                kept_reactions.append(r)
            copy["reactions"] = kept_reactions

        if isinstance(copy.get("attachments"), list):
            for att in copy["attachments"]:
                if not isinstance(att, dict):
                    continue
                for af in ("file_name", "name", "caption"):
                    if isinstance(att.get(af), str) and att[af]:
                        att[af], n = self.redact_text_with_count(att[af])
                        total += n
                if total > 0 and self.block_media_on_redacted:
                    att["blockedByRedaction"] = True

        copy["redactedCount"] = total
        return (copy, total)

    def test_text(self, sample_text: str) -> dict[str, Any]:
        ignore_hits = self.match_text_ignore(sample_text)
        redacted, count = self.redact_text_with_count(sample_text)
        return {
            "ignored": bool(ignore_hits),
            "matchedIgnoreRules": ignore_hits,
            "redactionEnabled": self.redaction_enabled,
            "redactionsApplied": count,
            "redactedText": redacted,
        }
