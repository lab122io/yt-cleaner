"""YouTube ID parsing and bounded comment extraction for the website."""
from __future__ import annotations
import re
from urllib.parse import urlparse, parse_qs

VIDEO_ID = re.compile(r"^[a-zA-Z0-9_-]{11}$")


def parse_video_id(value: str) -> str:
    value = (value or "").strip()
    if VIDEO_ID.fullmatch(value):
        return value
    if len(value) > 300:
        return ""
    url = urlparse(value)
    if url.scheme not in ("http", "https"):
        return ""
    host = (url.hostname or "").lower()
    if host in ("youtube.com", "www.youtube.com", "m.youtube.com"):
        if url.path == "/watch":
            candidate = (parse_qs(url.query).get("v") or [""])[0]
        elif url.path.startswith("/shorts/") or url.path.startswith("/live/"):
            candidate = url.path.split("/")[2]
        else:
            return ""
    elif host == "youtu.be":
        candidate = url.path.strip("/").split("/")[0]
    else:
        return ""
    return candidate if VIDEO_ID.fullmatch(candidate or "") else ""


def normalize_comment(item: dict, *, video_id: str, parent_author_id: str | None = None) -> dict:
    snippet = item["snippet"]
    author_ref = snippet.get("authorChannelId") or {}
    return {
        "id": item["id"], "author": snippet.get("authorDisplayName") or "[Unknown]",
        "author_id": author_ref.get("value") or "",
        "text": snippet.get("textDisplay") or "",
        "video_id": video_id,
        "parent_author_id": parent_author_id,
        "published_at": snippet.get("publishedAt", ""),
        "is_reply": bool(snippet.get("parentId")),
    }
