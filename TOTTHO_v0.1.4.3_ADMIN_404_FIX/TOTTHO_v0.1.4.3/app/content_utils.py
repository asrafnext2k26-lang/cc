from __future__ import annotations
import html
import re
from html.parser import HTMLParser
from urllib.parse import urlparse

ALLOWED_TAGS = {"p", "br", "h1", "h2", "h3", "strong", "b", "em", "i", "u", "ul", "ol", "li", "blockquote", "a", "img"}
VOID_TAGS = {"br", "img"}


class SafeHTML(HTMLParser):
    """Small allow-list sanitizer; external images and scriptable attributes are discarded."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.open_tags = []

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag not in ALLOWED_TAGS:
            return
        attrs = dict(attrs)
        safe_attrs = []
        if tag == "a":
            href = attrs.get("href", "")
            parsed = urlparse(href)
            if href.startswith("/") or parsed.scheme in {"http", "https"}:
                safe_attrs.append(f'href="{html.escape(href, quote=True)}"')
                safe_attrs.append('rel="nofollow noopener noreferrer"')
        if tag == "img":
            src = attrs.get("src", "")
            if not src.startswith("/media/"):
                return
            safe_attrs.append(f'src="{html.escape(src, quote=True)}"')
            alt = attrs.get("alt", "")
            safe_attrs.append(f'alt="{html.escape(alt, quote=True)}"')
            safe_attrs.append('loading="lazy"')
        attr_text = (" " + " ".join(safe_attrs)) if safe_attrs else ""
        self.parts.append(f"<{tag}{attr_text}>")
        if tag not in VOID_TAGS:
            self.open_tags.append(tag)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in self.open_tags:
            # Close nested open tags in a predictable order.
            while self.open_tags:
                current = self.open_tags.pop()
                self.parts.append(f"</{current}>")
                if current == tag:
                    break

    def handle_data(self, data):
        self.parts.append(html.escape(data))

    def close(self):
        super().close()
        while self.open_tags:
            self.parts.append(f"</{self.open_tags.pop()}>")


def sanitize_rich_html(value: str) -> str:
    parser = SafeHTML()
    parser.feed(value or "")
    parser.close()
    return "".join(parser.parts)


def slugify(value: str) -> str:
    value = (value or "").strip().lower()
    value = re.sub(r"[^\w\u0980-\u09ff]+", "-", value, flags=re.UNICODE).strip("-")
    return value[:100] or "content"


def safe_video_embed(url: str) -> str | None:
    parsed = urlparse((url or "").strip())
    host = (parsed.hostname or "").lower()
    if host in {"youtu.be"}:
        video_id = parsed.path.strip("/").split("/")[0]
        return f"https://www.youtube-nocookie.com/embed/{video_id}" if re.fullmatch(r"[A-Za-z0-9_-]{6,20}", video_id) else None
    if host in {"youtube.com", "www.youtube.com", "m.youtube.com"}:
        video_id = ""
        if parsed.path == "/watch":
            from urllib.parse import parse_qs
            video_id = parse_qs(parsed.query).get("v", [""])[0]
        elif parsed.path.startswith("/embed/"):
            video_id = parsed.path.split("/embed/", 1)[1].split("/", 1)[0]
        return f"https://www.youtube-nocookie.com/embed/{video_id}" if re.fullmatch(r"[A-Za-z0-9_-]{6,20}", video_id) else None
    if host in {"vimeo.com", "www.vimeo.com", "player.vimeo.com"}:
        video_id = parsed.path.strip("/").split("/")[-1]
        return f"https://player.vimeo.com/video/{video_id}" if video_id.isdigit() else None
    return None
