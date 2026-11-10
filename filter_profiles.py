"""Three server-enforced SpamShield detection tiers.

No browser-provided rule toggle can enable an unlisted combination.
"""
from extra_filters import RuleConfigError, split_terms

# These are product-level modes, not browser-controlled collections of independent
# rule switches. The server constructs the exact rule set for each profile.
PROFILE_NAMES = {"normal": "Normal · Custom text", "advanced": "Advanced · Repetitions", "pro": "Pro · Auto-Smart + combined rules"}


def profile_settings(form):
    profile = (form.get("profile") or "pro").lower().strip()
    if profile not in PROFILE_NAMES:
        raise RuleConfigError("Choose Normal, Advanced or Pro detection.")
    if profile == "normal":
        search = (form.get("normal_text") or "").strip()
        if not search or len(search) > 150:
            raise RuleConfigError("Normal requires a text search phrase (1–150 characters).")
        return "Text", search, {"profile": profile, "general_rules": False}
    if profile == "advanced":
        return "RepeatOnly", "", {"profile": profile, "general_rules": True,
            "repetitions_only": True, "repeat_lines": True, "repeat_words": True}
    return "AutoSmart", "", {"profile": profile, "special_lists": True,
        "normal_rules": True, "general_rules": True, "thread_rules": True,
        "sensitive_pass": True, "repeat_lines": True, "repeat_words": True,
        "keywords": split_terms(form.get("pro_keywords", "")),
        "usernames": split_terms(form.get("pro_usernames", "")),
        "author_ids": split_terms(form.get("pro_author_ids", ""))}


