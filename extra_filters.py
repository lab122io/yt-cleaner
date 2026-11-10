"""Optional rule groups for SpamShield.

ThioJoe's original engine is always used for the selected primary mode.
This module applies *additional*, explainable rules without touching its source.
These are review flags, not proof of spam; nothing is moderated here.
"""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path
import re
import unicodedata

# Limited inputs to avoid memory growth in the local Flask session.
MAX_ITEMS = 30
MAX_ITEM_LENGTH = 80


class RuleConfigError(ValueError):
    pass


def split_terms(raw: str) -> list[str]:
    raw = (raw or "").strip()
    if len(raw) > 2200:
        raise RuleConfigError("Custom rule input is too long (max 2200 characters).")
    terms = []
    for item in re.split(r"[,;\n]+", raw):
        cleaned = item.strip()
        if not cleaned:
            continue
        if len(cleaned) > MAX_ITEM_LENGTH:
            raise RuleConfigError(f"Custom rule is too long (max {MAX_ITEM_LENGTH} characters).")
        if cleaned.casefold() not in {entry.casefold() for entry in terms}:
            terms.append(cleaned)
        if len(terms) > MAX_ITEMS:
            raise RuleConfigError(f"Too many custom rules (max {MAX_ITEMS}).")
    return terms


def options_from_form(form) -> dict:
    """Read explicit opt-in inputs. Existing forms with no inputs remain unchanged."""
    return {
        "special_lists": form.get("extra_special") == "on",
        "normal_rules": form.get("extra_normal") == "on",
        "general_rules": form.get("extra_general") == "on",
        "two_plus_author": False,  # Removed: two DIFFERENT comments are not duplicates.
        "thread_rules": form.get("extra_threads") == "on",
        "sensitive_pass": form.get("extra_sensitive") == "on",
        "keywords": split_terms(form.get("extra_keywords", "")),
        "usernames": split_terms(form.get("extra_usernames", "")),
        "author_ids": split_terms(form.get("extra_author_ids", "")),
    }


def read_list(path: Path) -> set[str]:
    """Parse existing ThioJoe community lists, ignoring their comment/version lines."""
    if not path.is_file():
        raise RuleConfigError(f"Missing ThioJoe resource: {path}")
    return {line.strip().casefold() for line in path.read_text(encoding="utf-8-sig").splitlines()
            if line.strip() and not line.lstrip().startswith("#")}


def load_original_lists(root: Path) -> dict[str, set[str]]:
    resource = root / "SpamPurge_Resources" / "Spam_Lists"
    return {
        "domains": read_list(resource / "SpamDomainsList.txt"),
        "accounts": read_list(resource / "SpamAccountsList.txt"),
        "threads": read_list(resource / "SpamThreadsList.txt"),
    }


def contains_term(haystack: str, needle: str) -> bool:
    # Whole words/phrases: 'spam' won't match 'spamming'; regex literals, not user-supplied patterns.
    pattern = r"(?<!\w)" + re.escape(needle.casefold()) + r"(?!\w)"
    return bool(re.search(pattern, haystack.casefold()))


DOMAIN_RE = re.compile(r"(?<![\w@])(?:https?://)?(?:www\.)?([a-z\d](?:[a-z\d-]*[a-z\d])?(?:\.[a-z\d](?:[a-z\d-]*[a-z\d])?)+)", re.IGNORECASE)
CONTACT_RE = re.compile(r"\b(?:check (?:my |the )?(?:bio|profile)|dm me|message me|contact me)\b", re.I)
SCAM_CONTEXT_RE = re.compile(r"\b(?:whatsapp|telegram|investment|crypto|giveaway|prize|winner|profit|cash reward)\b", re.I)


def normalized(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text or "").casefold().split())


def _append(row: dict, group: str, reason: str) -> None:
    tag = {"special": "Special list", "normal": "Custom rule", "general": "General rule"}[group]
    entry = f"{tag}: {reason}"
    if entry not in row["rule_matches"]:
        row["rule_matches"].append(entry)


def apply_extra_filters(rows: list[dict], *, options: dict, root: Path,
                        owner_id: str, whitelist: set[str] | None = None,
                        prior_author_counts: dict[str, int] | None = None) -> list[dict]:
    """Add opt-in review matches to ORIGINAL engine results.

    Returns the same row objects with 'flagged', 'reason', 'rule_matches'.
    No Google access; no file writes; never overrides original matches.
    """
    white = whitelist or set()
    for row in rows:
        row["rule_matches"] = []
        if row.get("flagged"):
            row["rule_matches"].append("ThioJoe original: " + str(row.get("reason") or "Matched"))

    eligible = [r for r in rows if r.get("author_id") and r["author_id"] != owner_id
                and r["author_id"] not in white]

    if options.get("special_lists"):
        special = load_original_lists(root)
        for row in eligible:
            text = (row.get("text") or "").casefold()
            author = (row.get("author") or "").casefold()
            for domain in {m.group(1).lower() for m in DOMAIN_RE.finditer(text)}:
                if domain in special["domains"] or any(domain.endswith('.' + d) for d in special["domains"]):
                    _append(row, "special", f"Known spam domain ({domain})")
            for account in special["accounts"]:
                if account and (contains_term(text, account) or contains_term(author, account)):
                    _append(row, "special", f"Known scam account mention ({account})")
                    break
            # A person/name mention alone is not an actionable spam signal.
            if SCAM_CONTEXT_RE.search(text):
                for phrase in special["threads"]:
                    if len(phrase) >= 6 and contains_term(text, phrase):
                        _append(row, "special", "Known scam-thread phrase with suspicious context")
                        break

    if options.get("normal_rules"):
        keywords = options.get("keywords") or []
        usernames = options.get("usernames") or []
        author_ids = {item.casefold() for item in (options.get("author_ids") or [])}
        for row in eligible:
            comment = row.get("text") or ""
            author = row.get("author") or ""
            for term in keywords:
                if contains_term(comment, term):
                    _append(row, "normal", f"Text keyword ({term})")
            for term in usernames:
                if contains_term(author, term):
                    _append(row, "normal", f"Username ({term})")
            if row["author_id"].casefold() in author_ids:
                _append(row, "normal", "Blocked channel ID")

    if options.get("thread_rules"):
        # Conservative reply-thread heuristic, NOT ThioJoe's full original
        # thread analysis pass. A known phrase + suspicious context is covered
        # by the curated Special list above. Here spot clustered solicitations.
        by_thread = defaultdict(list)
        for row in eligible:
            parent_id = row.get("parent_id")
            if parent_id and CONTACT_RE.search(row.get("text", "")):
                by_thread[(row.get("video_id"), parent_id)].append(row)
        for group in by_thread.values():
            if len(group) >= 2:
                for row in group:
                    _append(row, "general", "Multiple contact requests in the same reply thread")

    if options.get("general_rules"):
        # Exact duplicate from SAME YouTube author ID, regardless of length:
        # 'hi' + 'HI', 'A' + 'a' and two identical emojis all count.
        # Case-fold + NFKC + whitespace collapse, but do NOT strip punctuation
        # or fuzzy-match different messages. Empty/whitespace-only ignored.
        by_author_text = defaultdict(list)
        for row in eligible:
            key = normalized(row.get("text", ""))
            if key:
                by_author_text[(row["author_id"], key)].append(row)
        for group in by_author_text.values():
            if len(group) >= 2:
                for row in group:
                    _append(row, "general", f"Exact repeated comment by same account ({len(group)} copies, any length)")
        for row in eligible:
            comment = row.get("text") or ""
            if options.get("repeat_words"):
                # Adjacent whole repeated words (e.g. "HELLO hello").
                # Review signal only; not a deletion rule.
                repeat = re.search(r"(?u)\b([^\W_]+)(?:\s+\1\b)+", normalized(comment))
                if repeat:
                    _append(row, "general", "Repeated consecutive word inside one comment")
            # Two identical lines INSIDE a single comment, e.g. "HELLO\nHELLO".
            # This is separate from two distinct comments by the same author.
            if options.get("repeat_lines", True):
                lines = [normalized(line) for line in comment.splitlines()]
                lines = [line for line in lines if line]
                if len(lines) > len(set(lines)):
                    _append(row, "general", "Repeated identical line inside one comment")
            if not options.get("repetitions_only") and CONTACT_RE.search(comment) and SCAM_CONTEXT_RE.search(comment):
                _append(row, "general", "Contact request combined with scam-related context")

    for row in rows:
        if row.get("author_id") == owner_id or not row.get("author_id"):
            row["flagged"] = False
            row["rule_matches"] = []
            # Keep original skip reason.
            continue
        if row.get("author_id") in white:
            row["flagged"] = False
            row["rule_matches"] = []
            row["reason"] = "Whitelisted author — excluded"
            continue
        if row["rule_matches"]:
            row["flagged"] = True
            row["reason"] = "; ".join(row["rule_matches"])
    return rows
