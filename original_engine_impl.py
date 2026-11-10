"""Adapter calling ThioJoe's ORIGINAL Scripts.prepare_modes + Scripts.operations.

Not a reproduction of ThioJoe's filters. Works only with a real local clone,
with its licensed sources and assets intact. Single-process/local-use only.
"""
from __future__ import annotations

from contextlib import contextmanager, redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
import os
import shutil
import sys
import threading

from extra_filters import apply_extra_filters

ENGINE_LOCK = threading.RLock()
_engine_root: Path | None = None
_modules = None


class EngineError(RuntimeError):
    pass


@contextmanager
def in_original_directory(root: Path):
    # Upstream accesses os.getcwd() and maintains global state. Serialized only.
    with ENGINE_LOCK:
        old = Path.cwd()
        try:
            os.chdir(root)
            yield
        finally:
            os.chdir(old)


def source_folder(path: str) -> Path:
    root = Path(path).expanduser().resolve()
    if not (root / "YTSpammerPurge.py").is_file():
        raise EngineError("Original application not found. Set THIOJOE_PATH to the folder containing YTSpammerPurge.py.")
    for name in ("Scripts/operations.py", "Scripts/prepare_modes.py", "Scripts/filter_variables.py", "assets/rootZoneDomainList.txt"):
        if not (root / name).is_file():
            raise EngineError(f"Original ThioJoe source is missing {name} in {root}")
    return root


def prepare_original_assets(root: Path) -> None:
    """Replicates the upstream resource copying, without running its CLI or OAuth."""
    resources = root / "SpamPurge_Resources"
    filters = resources / "Filters"
    spam_lists = resources / "Spam_Lists"
    filters.mkdir(parents=True, exist_ok=True)
    spam_lists.mkdir(parents=True, exist_ok=True)
    if not (filters / "filter_variables.py").exists():
        shutil.copy2(root / "Scripts/filter_variables.py", filters / "filter_variables.py")
    for filename in ("SpamDomainsList.txt", "SpamAccountsList.txt", "SpamThreadsList.txt", "SpamVersionInfo.json"):
        destination = spam_lists / filename
        if not destination.exists():
            source = root / "assets" / filename
            if not source.is_file():
                raise EngineError(f"Original ThioJoe assets missing: {source}")
            shutil.copy2(source, destination)


def load_modules(root: Path):
    global _engine_root, _modules
    with in_original_directory(root):
        if _modules is not None:
            if _engine_root != root:
                raise EngineError("Only one ThioJoe source directory per server process is supported. Restart the website to change it.")
            return _modules
        prepare_original_assets(root)
        if str(root) not in sys.path:
            sys.path.insert(0, str(root))
        try:
            # Importing ThioJoe's module does NOT run main() (guarded by __name__).
            with redirect_stdout(StringIO()):
                import Scripts.auth as auth
                import Scripts.files as files
                import Scripts.operations as operations
                import Scripts.prepare_modes as prepare_modes
        except Exception as exc:
            raise EngineError(f"Cannot import original engine: {type(exc).__name__}: {exc}. Install original requirements.txt and restart.") from exc
        _engine_root, _modules = root, (auth, files, operations, prepare_modes)
        return _modules


def evaluate_comments(original_path: str, comments: list[dict], *, owner_id: str,
                      owner_name: str, mode: str = "AutoSmart", search: str = "",
                      extra_options: dict | None = None) -> list[dict]:
    """Run original filter for each comment and merge match reason into UI results."""
    if mode == "RepeatOnly":
        # Advanced is exclusively explainable repetition detection. In
        # particular it must not run Auto-Smart, sensitive or scam-list rules.
        # This pass uses existing extra_filters.py, without loading upstream.
        rows = []
        for item in comments:
            author_id = item.get("author_id")
            reason = ("Author ID unavailable — skipped" if not author_id else
                      "Channel owner" if author_id == owner_id else "No filter match")
            rows.append({**item, "flagged": False, "reason": reason})
        apply_extra_filters(rows, options=extra_options or {}, root=Path(original_path),
                            owner_id=owner_id)
        return rows
    root = source_folder(original_path)
    if mode not in ("AutoSmart", "SensitiveSmart", "Text", "Username", "NameAndText", "ID"):
        raise EngineError("Unsupported filter mode")
    if mode in ("Text", "Username", "NameAndText", "ID") and not search.strip():
        raise EngineError("Enter a string or author channel ID for the selected filter")
    if len(search) > 150:
        raise EngineError("Filter text is too long (maximum 150 characters)")

    # Do not run simultaneous scans against original global CURRENTUSER.
    with in_original_directory(root):
        auth, files, operations, prepare_modes = load_modules(root)
        auth.CURRENTUSER = SimpleNamespace(id=owner_id, name=owner_name)
        resources = root / "SpamPurge_Resources"
        spam_list_path = resources / "Spam_Lists"
        spam_list_names = ("SpamDomainsList.txt", "SpamAccountsList.txt", "SpamThreadsList.txt")
        for name in spam_list_names:
            if not (spam_list_path / name).is_file():
                raise EngineError(f"Missing original spam list {name}")

        misc = SimpleNamespace(
            channelOwnerID=owner_id, channelOwnerName=owner_name, totalCommentCount=len(comments),
            resources={
                "rootDomainList": files.ingest_asset_file("rootZoneDomainList.txt"),
                "Whitelist": {"WhitelistContents": files.ingest_list_file(str(resources / "whitelist.txt"), keepCase=True) or []},
            },
            spamLists={
                "spamDomainsList": files.ingest_list_file(str(spam_list_path / spam_list_names[0]), keepCase=False) or [],
                "spamAccountsList": files.ingest_list_file(str(spam_list_path / spam_list_names[1]), keepCase=False) or [],
                "spamThreadsList": files.ingest_list_file(str(spam_list_path / spam_list_names[2]), keepCase=False) or [],
                "latestLocalVersion": files.get_list_file_version(str(spam_list_path / spam_list_names[0])) or "1900.12.31",
            },
        )
        config = {
            "filter_mode": "autosmart",  # Prevent original CLI 'press enter' prompt.
            "json_log": False,
            "json_log_all_comments": False,
            "detect_sub_challenge_spam": True,
            "detect_link_spam": True,
        }
        current = SimpleNamespace(
            matchedCommentsDict={}, duplicateCommentsDict={},
            otherCommentsByMatchedAuthorsDict={}, spamThreadsDict={}, repostedCommentsDict={},
            vidIdDict={}, authorMatchCountDict={}, vidTitleDict={}, errorOccurred=False,
            scannedCommentsCount=0,
        )
        if mode in ("AutoSmart", "SensitiveSmart"):
            with redirect_stdout(StringIO()):
                filter_settings, _ = prepare_modes.prepare_filter_mode_smart(
                    "Video", config, misc, sensitive=(mode == "SensitiveSmart"))
            filters = {"filterMode": mode, "CustomCommentTextFilter": filter_settings}
        else:
            filters = {"filterMode": mode, "filterSubMode": "string"}
            if mode in ("Text", "NameAndText"):
                filters["CustomCommentTextFilter"] = [search]
            if mode in ("Username", "NameAndText"):
                filters["CustomUsernameFilter"] = [search]
            if mode == "ID":
                filters["CustomChannelIdFilter"] = [search.strip()]

        results = []
        for item in comments:
            video_id = item.get("video_id", "")
            comment = {
                "authorChannelID": item.get("author_id", ""),
                "parentAuthorChannelID": item.get("parent_author_id"),
                "authorChannelName": item.get("author", ""),
                "commentText": item.get("text", ""),
                "commentID": item["id"],
                "videoID": video_id,
                "timestamp": item.get("published_at", ""),
                "originalCommentID": None,
            }
            # Do not fall back to the comment author's ID for missing values:
            # missing author IDs should be ignored rather than treated as a user to ban.
            if not comment["authorChannelID"]:
                results.append({**item, "flagged": False, "reason": "Author ID unavailable — skipped"})
                continue
            # Exclude the channel owner; original engine also contains this safety check.
            if comment["authorChannelID"] == owner_id:
                results.append({**item, "flagged": False, "reason": "Channel owner"})
                continue
            try:
                operations.check_against_filter(current, filters, misc, config, comment, video_id)
            except Exception as exc:
                raise EngineError(f"Original detection error for comment {comment['commentID']}: {type(exc).__name__}: {exc}") from exc
            match = current.matchedCommentsDict.get(comment["commentID"])
            results.append({**item, "flagged": bool(match),
                            "reason": (match or {}).get("matchReason", "No filter match"),
                            "matched_text": (match or {}).get("matchedText")})
        if extra_options and extra_options.get("sensitive_pass") and mode != "SensitiveSmart":
            # Additional original ThioJoe Sensitive-Smart pass, not a custom imitation.
            # Uses the same lock, reset CURRENTUSER and fresh per-pass match state.
            sensitive_rows = evaluate_comments(original_path, comments,
                owner_id=owner_id, owner_name=owner_name,
                mode="SensitiveSmart", search="", extra_options=None)
            for row, sensitive in zip(results, sensitive_rows):
                if sensitive.get("flagged"):
                    if row.get("flagged"):
                        row["reason"] = str(row.get("reason") or "Original match") + "; Sensitive-Smart also matched"
                    else:
                        row["reason"] = "ThioJoe Sensitive-Smart: " + str(sensitive.get("reason") or "Matched")
                    row["flagged"] = True
        if extra_options:
            try:
                apply_extra_filters(
                    results, options=extra_options, root=root, owner_id=owner_id,
                    whitelist=set(misc.resources["Whitelist"]["WhitelistContents"]),
                )
            except ValueError as exc:
                raise EngineError(f"Additional filter rules failed: {exc}") from exc
        return results
