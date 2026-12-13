"""HTML article extraction for Phase-2 public research ingestion.

Scope of this module
--------------------
* :func:`extract_article` turns a fetched HTML document into a small, honest
  record (``title``/``text``/``published_date``/``links``) or returns ``None``
  when the document is not an article.
* :func:`classify_page` classifies a fetched document as article / index /
  login / challenge / error page.  It is used by :mod:`ingest.http` so a
  challenge page is never stored as if it were article content.

Rules honoured here
-------------------
* Only BeautifulSoup (with the already installed ``lxml`` parser, ``html.parser``
  as fallback) and the standard library are used.  No dependency is installed.
* ``pre``/``code`` content is preserved verbatim (code fences, indentation and
  line breaks are kept).  Headings and list items keep their structure.
* Missing fields are reported as ``None`` / ``[]``; nothing is invented.
* A page that is only navigation, an index listing, a login form, a bot
  challenge or an error page is rejected (``None``) instead of being stored as
  a truncated "article".
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from bs4 import BeautifulSoup, NavigableString, Tag

try:  # BeautifulSoup >= 4.11 warns when an XML document is parsed as HTML.
    from bs4 import XMLParsedAsHTMLWarning as _XMLParsedAsHTMLWarning

    import warnings

    warnings.filterwarnings("ignore", category=_XMLParsedAsHTMLWarning)
except Exception:  # pragma: no cover - older BeautifulSoup
    pass

if __package__ in (None, ""):  # pragma: no cover - direct script execution
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

__all__ = [
    "PageInfo",
    "classify_page",
    "extract_article",
    "MIN_ARTICLE_CHARS",
    "MIN_ARTICLE_WORDS",
]

# --------------------------------------------------------------------------- #
# Tunables
# --------------------------------------------------------------------------- #

MIN_ARTICLE_CHARS = 120
MIN_ARTICLE_WORDS = 20
MAX_LINKS = 500

#: A page whose visible text is longer than this is never treated as an
#: interstitial (login / challenge) page, so prose that merely mentions
#: "Cloudflare" or "captcha" cannot trigger a false block.
INTERSTITIAL_MAX_CHARS = 1500
SHORT_PAGE_MAX_CHARS = 1200

SKIP_TAGS = frozenset({
    "script", "style", "noscript", "template", "svg", "canvas", "math",
    "iframe", "object", "embed", "applet", "param", "source", "track",
    "picture", "img", "map", "area", "audio", "video", "form", "button",
    "input", "select", "option", "optgroup", "textarea", "label",
    "fieldset", "legend", "output", "progress", "meter", "datalist",
    "link", "meta", "base",
})

#: Block level containers: their children start on a new paragraph.
BLOCK_TAGS = frozenset({
    "address", "article", "aside", "dd", "details", "div", "dl", "dt",
    "fieldset", "figcaption", "figure", "footer", "header", "hgroup", "li",
    "main", "nav", "ol", "p", "pre", "section", "summary", "table", "ul",
})

HEADING_TAGS = {"h1": 1, "h2": 2, "h3": 3, "h4": 4, "h5": 5, "h6": 6}

#: Class/id fragments that mark chrome (navigation, sharing widgets, comments)
#: rather than article content.  Matching is done on *whole* class/id tokens
#: so that unrelated names (e.g. ``outer-wrapper``, ``entry-content``) are not
#: affected.
NOISE_TOKENS = frozenset({
    "sidebar", "side-bar", "widget", "comment", "comments", "disqus",
    "related", "share", "sharing", "social", "breadcrumb", "breadcrumbs",
    "promo", "promotion", "advert", "advertisement", "ads", "newsletter",
    "subscribe", "subscription", "cookie", "consent", "pagination", "pager",
    "masthead", "navbar", "nav-bar", "site-nav", "skip-link", "toolbar",
    "banner", "site-header", "site-footer", "tags-list", "tag-cloud",
    "author-box", "post-meta", "entry-meta",
    "wp-block-archives", "related-posts", "popular-posts", "share-buttons",
    "social-share", "menu", "site-menu", "primary-menu", "footer-menu",
    "header-menu", "footer-widget", "footer-area", "header-area",
    "top-bar", "topbar", "footer-bottom", "post-nav",
    "post-navigation", "nav-links", "comment-respond", "comment-form",
})

#: Class/id fragments that mark the actual article body of a blog post.
CONTENT_TOKENS = frozenset({
    "post-content", "entry-content", "article-content", "article-body",
    "articlebody", "post-body", "post-body-content", "entry-body",
    "post-single", "single-post", "blog-content", "content-area",
    "main-content", "page-content", "markdown-body", "td-post-content",
    "wp-block-post-content", "post-article", "article__body",
    "story-content", "news-article", "hentry", "post-body-content",
})


def _tokens(marker: str) -> set[str]:
    """Split a class/id attribute into comparable tokens.

    Class attributes are whitespace separated.  Underscores and hyphens are
    *not* split, so ``right_sidebar`` stays a single token instead of
    matching the ``sidebar`` rule.
    """
    return {part for part in marker.lower().split() if part}


def _has_token(marker: str, wanted: frozenset[str]) -> bool:
    """True when a whole class/id token matches one of ``wanted``."""
    for token in _tokens(marker):
        if token in wanted:
            return True
        # Compound class names such as "post-content-wrapper": match on
        # hyphen separated segments only.
        if "-" in token:
            segments = token.split("-")
            for candidate in wanted:
                if candidate in segments:
                    return True
    return False

#: Class/id fragments that mark the actual article body of a blog post are
#: defined above as :data:`CONTENT_TOKENS`.

# --------------------------------------------------------------------------- #
# Challenge / login / error detection
# --------------------------------------------------------------------------- #

#: Bot-protection *machinery*.  These strings only appear when the protection
#: machinery is actually loaded, i.e. inside an attribute value (script src,
#: widget class) or inside an inline script.  A research article that merely
#: *mentions* Cloudflare or captchas in prose does not contain them, which is
#: why detection is attribute/script scoped instead of a plain substring scan.
CHALLENGE_URL_MARKERS = (
    "/cdn-cgi/challenge-platform/",
    "/cdn-cgi/l/chk_jschl",
    "challenges.cloudflare.com/turnstile",
    "hcaptcha.com/1/api.js",
    "recaptcha/api.js",
    "/cdn-cgi/scripts/",
)

CHALLENGE_CLASS_MARKERS = (
    "cf-challenge-running",
    "cf-turnstile",
    "g-recaptcha",
    "h-captcha",
    "cf_challenge",
    "cf-browser-verification",
    "incapsula",
    "perimeterx",
    "px-captcha",
)

CHALLENGE_SCRIPT_MARKERS = (
    "cf_chl_opt",
    "__cf_chl_",
    "window._cf_chl",
    "_incapsula_resource",
    "window.pxCaptcha",
)

#: Interstitial wording.  Only meaningful on a short document and only when
#: it is the dominant wording of the page.
CHALLENGE_PHRASES = (
    "just a moment",
    "checking your browser",
    "enable javascript and cookies",
    "verify you are human",
    "verifying you are human",
    "please complete the security check",
    "complete the security check to access",
    "are you a robot",
    "robot or human",
    "one more step",
    "please wait while we",
    "unusual traffic",
    "pardon the interruption",
    "you have been blocked",
    "request blocked",
    "attention required",
    "ddos protection by",
)

LOGIN_PHRASES = (
    "please sign in",
    "please log in",
    "sign in to continue",
    "log in to continue",
    "you must be logged in",
    "you must log in",
    "login required",
    "authentication required",
    "sign in to your account",
    "username and password",
)

ERROR_PHRASES = (
    "404 not found",
    "403 forbidden",
    "page not found",
    "this page could not be found",
    "the page you are looking for",
    "internal server error",
    "service unavailable",
    "bad gateway",
    "something went wrong",
    "an error occurred",
)

TITLE_CHALLENGE_RE = re.compile(
    r"^(?:just a moment|attention required|checking your browser|please wait|"
    r"security check|one moment|one more step|verify|verifying|are you a robot|"
    r"robot or human|human verification|bot verification|access denied|"
    r"request blocked|unusual traffic|please complete the security check)"
    r"(?:\s*[-|·].*)?$",
    re.IGNORECASE,
)
TITLE_LOGIN_RE = re.compile(
    r"^(?:sign in|signin|sign-in|log in|login|log-in|authentication required|"
    r"login required|member login|user login|account login)"
    r"(?:\s*[-|·].*)?$",
    re.IGNORECASE,
)
TITLE_ERROR_RE = re.compile(
    r"^(?:404|403|404 not found|403 forbidden|not found|page not found|"
    r"page you are looking for|error|internal server error|server error|"
    r"500|502|503|service unavailable|bad gateway|we'?re sorry|"
    r"something went wrong|oops)"
    r"(?:\s*[-|·].*)?$",
    re.IGNORECASE,
)

_PASSWORD_INPUT_RE = re.compile(r"type\s*=\s*[\"']?password", re.IGNORECASE)

# --------------------------------------------------------------------------- #
# Date handling
# --------------------------------------------------------------------------- #

_DATE_PATTERNS = (
    "%Y-%m-%d", "%Y/%m/%d", "%d.%m.%Y", "%d %B %Y", "%B %d, %Y",
    "%d %b %Y", "%b %d, %Y", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M",
    "%d.%m.%Y %H:%M", "%d %B %Y %H:%M", "%B %d, %Y %H:%M",
    "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M",
)


@dataclass(frozen=True)
class PageInfo:
    """Classification of one fetched HTML document."""

    kind: str  # article | index | login | challenge | error | empty | unknown
    reason: str
    title: str | None = None
    text_chars: int = 0
    link_count: int = 0


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _soup(html: str | bytes) -> BeautifulSoup:
    """Parse HTML, preferring lxml and falling back to the stdlib parser."""
    if isinstance(html, bytes):
        html = html.decode("utf-8", errors="replace")
    try:
        return BeautifulSoup(html, "lxml")
    except Exception:  # pragma: no cover - lxml is installed in this project
        return BeautifulSoup(html, "html.parser")


def _classes(node: Tag) -> str:
    value = node.get("class")
    if not value:
        return ""
    if isinstance(value, str):
        return value
    return " ".join(value)


def _is_noise(node: Tag) -> bool:
    marker = f"{_classes(node)} {node.get('id') or ''}"
    if marker.strip() and _has_token(marker, NOISE_TOKENS):
        return True
    role = (node.get("role") or "").lower()
    return role in {"navigation", "banner", "complementary", "search", "menu"}


#: Tags removed from the document tree during cleaning.  ``meta``/``link``/
#: ``base`` are deliberately kept: they carry no visible text but they hold
#: the publication date, canonical URL and language metadata.
DECOMPOSE_TAGS = tuple(tag for tag in SKIP_TAGS if tag not in {"meta", "link", "base"})

#: Tags whose text is never visible content.
_INVISIBLE_TAGS = ("script", "style", "noscript", "template")


def _is_ancestor_or_self(node: Tag, other: Tag | None) -> bool:
    """True when ``node`` is ``other`` or an ancestor of ``other``."""
    if other is None:
        return False
    if node is other:
        return True
    for parent in other.parents:
        if parent is node:
            return True
    return False


def _strip_invisible(soup: BeautifulSoup) -> BeautifulSoup:
    """Remove script/style content.  This never removes visible content."""
    for node in soup.find_all(list(_INVISIBLE_TAGS)):
        node.decompose()
    return soup


def _clean(soup: BeautifulSoup, protect: Tag | None = None) -> BeautifulSoup:
    """Remove chrome that is never article content.

    ``protect`` is the already selected content root.  Neither the root nor
    any of its ancestors is ever removed: some sites (for example ones that
    place the post inside a container named ``right-sidebar-wrapper``) would
    otherwise lose their entire article body.

    A second guard applies: a candidate that carries the bulk of the visible
    text is never removed.  Site chrome holds a small fraction of the text of
    a real article, so this keeps a mis-named container from destroying the
    page.
    """
    body = soup.body
    total = len(_clean_text(body.get_text(" "))) if body is not None else 0
    threshold = max(total * 0.6, MIN_ARTICLE_CHARS * 4)

    def _holds_bulk(node: Tag) -> bool:
        if total <= 0:
            return False
        length = len(_clean_text(node.get_text(" ")))
        return length >= threshold

    for node in soup.find_all(list(DECOMPOSE_TAGS)):
        if _is_ancestor_or_self(node, protect):
            continue
        node.decompose()
    for node in soup.find_all(["nav", "aside", "footer"]):
        if _is_ancestor_or_self(node, protect):
            continue
        if _holds_bulk(node):
            continue
        node.decompose()
    # A page level <header> is site chrome, an <article> level one is content.
    for node in soup.find_all("header"):
        parent = node.parent
        if parent is not None and parent.name in {"body", "html"}:
            if _is_ancestor_or_self(node, protect):
                continue
            node.decompose()
    for node in list(soup.find_all(True)):
        if node.decomposed:
            continue
        if _is_ancestor_or_self(node, protect):
            continue
        if not _is_noise(node):
            continue
        if _holds_bulk(node):
            continue
        node.decompose()
    return soup


def _clean_text(value: str) -> str:
    """Collapse horizontal whitespace, keep line structure."""
    value = value.replace("\xa0", " ").replace("​", "")
    lines = [re.sub(r"[ \t\f\v]+", " ", line).strip() for line in value.split("\n")]
    out: list[str] = []
    blank = 0
    for line in lines:
        if line:
            blank = 0
            out.append(line)
        else:
            blank += 1
            if blank <= 1:
                out.append("")
    return "\n".join(out).strip()


def _inline(node: Tag | BeautifulSoup | None) -> str:
    """Text of an inline run; inline code becomes backticked."""
    if node is None:
        return ""
    parts: list[str] = []
    for child in node.children:
        if isinstance(child, NavigableString):
            parts.append(str(child))
            continue
        if not isinstance(child, Tag):
            continue
        name = (child.name or "").lower()
        if name in SKIP_TAGS:
            continue
        if name in {"code", "kbd", "samp"}:
            parts.append("`" + child.get_text() + "`")
            continue
        if name == "br":
            parts.append("\n")
            continue
        if name == "img":
            alt = (child.get("alt") or "").strip()
            if alt:
                parts.append(alt)
            continue
        parts.append(_inline(child))
    return _clean_text("".join(parts))


def _visible_text(soup: BeautifulSoup) -> str:
    body = soup.body or soup
    return _clean_text(body.get_text(" "))


def _doc_title(soup: BeautifulSoup) -> str | None:
    meta = soup.find("meta", attrs={"property": "og:title"}) or soup.find(
        "meta", attrs={"name": "og:title"})
    if isinstance(meta, Tag):
        content = (meta.get("content") or "").strip()
        if content:
            return content
    if soup.title is not None:
        text = _clean_text(soup.title.get_text())
        if text:
            return text
    for level in ("h1", "h2"):
        node = soup.find(level)
        if isinstance(node, Tag):
            text = _inline(node)
            if text:
                return text
    return None


def _challenge_machinery(raw: str, soup: BeautifulSoup) -> str | None:
    """Return a marker name when bot-protection machinery is loaded.

    The scan is deliberately scoped:

    * URL markers must appear in a ``src``/``href``/``action`` attribute.
    * Class markers must appear in a ``class``/``id`` attribute.
    * Script markers must appear inside a ``<script>`` body.

    Prose that merely mentions a vendor or a captcha therefore never matches.
    """
    for node in soup.find_all(True):
        for attribute in ("src", "href", "action", "data-sitekey", "data-src"):
            value = node.get(attribute)
            if not isinstance(value, str):
                continue
            lowered = value.lower()
            for marker in CHALLENGE_URL_MARKERS:
                if marker in lowered:
                    return f"url:{marker}"
        marker_source = f"{_classes(node)} {node.get('id') or ''}".lower()
        if marker_source.strip():
            for marker in CHALLENGE_CLASS_MARKERS:
                if marker in marker_source:
                    return f"class:{marker}"
    for script in soup.find_all("script"):
        body = (script.string or script.get_text() or "").lower()
        for marker in CHALLENGE_SCRIPT_MARKERS:
            if marker in body:
                return f"script:{marker}"
    return None


def _first_h1(soup: BeautifulSoup) -> str | None:
    node = soup.find("h1")
    if isinstance(node, Tag):
        text = _inline(node)
        if text:
            return text
    return None


def _head_metadata(soup: BeautifulSoup) -> dict[str, Any]:
    """Collect document level metadata.

    This must run *before* the tree is cleaned: the publication date may live
    in a ``<script type="application/ld+json">`` block, which cleaning removes.
    """
    title = _doc_title(soup)
    published, published_raw = _published_date(soup)

    canonical = None
    link_tag = soup.find("link", attrs={"rel": "canonical"})
    if isinstance(link_tag, Tag):
        canonical = (link_tag.get("href") or "").strip() or None

    language = None
    html_tag = soup.find("html")
    if isinstance(html_tag, Tag):
        language = (html_tag.get("lang") or "").strip() or None

    description = None
    meta_desc = soup.find("meta", attrs={"name": "description"}) or soup.find(
        "meta", attrs={"property": "og:description"})
    if isinstance(meta_desc, Tag):
        description = _clean_text(meta_desc.get("content") or "") or None

    return {
        "title": title,
        "published_date": published,
        "published_date_raw": published_raw,
        "canonical_url": canonical,
        "language": language,
        "description": description,
    }


# --------------------------------------------------------------------------- #
# Block rendering
# --------------------------------------------------------------------------- #

def _flush(buf: list[str], blocks: list[str]) -> None:
    text = _clean_text("".join(buf))
    buf.clear()
    if text:
        blocks.append(text)


def _code_block(pre: Tag) -> str:
    text = pre.get_text()
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    language = ""
    code = pre.find("code")
    if isinstance(code, Tag):
        for cls in code.get("class") or []:
            match = re.search(r"(?:language|lang)-([A-Za-z0-9_+#.-]+)", cls)
            if match:
                language = match.group(1)
                break
    if not language:
        for cls in pre.get("class") or []:
            match = re.search(r"(?:language|lang)-([A-Za-z0-9_+#.-]+)", cls)
            if match:
                language = match.group(1)
                break
    text = text.strip("\n")
    return f"```{language}\n{text}\n```"


def _list_block(node: Tag, indent: str = "") -> str:
    ordered = (node.name or "").lower() == "ol"
    lines: list[str] = []
    index = 1
    for item in node.find_all("li", recursive=False):
        nested = item.find_all(["ul", "ol"], recursive=False)
        for sub in nested:
            sub.extract()
        text = _inline(item)
        text = re.sub(r"\s+", " ", text).strip()
        marker = f"{index}. " if ordered else "- "
        lines.append(f"{indent}{marker}{text}".rstrip())
        for sub in nested:
            sub_text = _list_block(sub, indent + "  ")
            if sub_text:
                lines.append(sub_text)
        index += 1
    return "\n".join(lines)


def _table_block(table: Tag) -> str:
    lines: list[str] = []
    for row in table.find_all("tr"):
        cells = row.find_all(["th", "td"])
        if not cells:
            continue
        rendered = []
        for cell in cells:
            cell_text = _inline(cell)
            cell_text = re.sub(r"\s+", " ", cell_text).strip().replace("|", "\\|")
            rendered.append(cell_text)
        lines.append("| " + " | ".join(rendered) + " |")
    return "\n".join(lines)


def _collect_blocks(node: Tag, buf: list[str], blocks: list[str]) -> None:
    for child in node.children:
        if isinstance(child, NavigableString):
            buf.append(str(child))
            continue
        if not isinstance(child, Tag):
            continue
        name = (child.name or "").lower()
        if name in SKIP_TAGS:
            continue
        if name == "br":
            buf.append("\n")
            continue
        if name in {"code", "kbd", "samp"}:
            # Inline code keeps its literal content, marked with backticks so
            # it stays distinguishable from prose.
            buf.append("`" + child.get_text() + "`")
            continue
        if name == "pre":
            _flush(buf, blocks)
            blocks.append(_code_block(child))
            continue
        if name in HEADING_TAGS:
            _flush(buf, blocks)
            heading = _inline(child)
            if heading:
                blocks.append(f"{'#' * HEADING_TAGS[name]} {heading}")
            continue
        if name in {"ul", "ol"}:
            _flush(buf, blocks)
            listing = _list_block(child)
            if listing:
                blocks.append(listing)
            continue
        if name == "table":
            _flush(buf, blocks)
            table = _table_block(child)
            if table:
                blocks.append(table)
            continue
        if name == "blockquote":
            _flush(buf, blocks)
            inner: list[str] = []
            inner_buf: list[str] = []
            _collect_blocks(child, inner_buf, inner)
            _flush(inner_buf, inner)
            if inner:
                blocks.append("\n".join("> " + line if line else ">" for line in inner))
            continue
        if name == "hr":
            _flush(buf, blocks)
            blocks.append("---")
            continue
        if name in BLOCK_TAGS:
            _flush(buf, blocks)
            _collect_blocks(child, buf, blocks)
            continue
        _collect_blocks(child, buf, blocks)


def _render_blocks(root: Tag) -> str:
    blocks: list[str] = []
    buf: list[str] = []
    _collect_blocks(root, buf, blocks)
    _flush(buf, blocks)
    return "\n\n".join(blocks).strip()


# --------------------------------------------------------------------------- #
# Root selection
# --------------------------------------------------------------------------- #

def _text_len(node: Tag) -> int:
    return len(_clean_text(node.get_text(" ")).strip())


def _pick_root(soup: BeautifulSoup) -> Tag | None:
    """Return the most likely article container."""
    candidates: list[Tag] = []
    node = soup.find("article")
    if isinstance(node, Tag):
        candidates.append(node)
    node = soup.find(attrs={"itemprop": "articleBody"})
    if isinstance(node, Tag):
        candidates.append(node)
    node = soup.find("main")
    if isinstance(node, Tag):
        candidates.append(node)
    node = soup.find(attrs={"role": "main"})
    if isinstance(node, Tag):
        candidates.append(node)
    # Blog CMS wrappers: pick the container with the most text.
    best: Tag | None = None
    best_len = 0
    for node in soup.find_all(True):
        marker = f"{_classes(node)} {node.get('id') or ''}"
        if not marker.strip() or not _has_token(marker, CONTENT_TOKENS):
            continue
        length = _text_len(node)
        if length > best_len:
            best, best_len = node, length
    if best is not None:
        candidates.append(best)
    body = soup.body
    if isinstance(body, Tag):
        candidates.append(body)
    for candidate in candidates:
        if _text_len(candidate) >= MIN_ARTICLE_CHARS:
            return candidate
    return candidates[0] if candidates else None


# --------------------------------------------------------------------------- #
# Dates
# --------------------------------------------------------------------------- #

def _normalize_date(raw: str | None) -> tuple[str | None, str | None]:
    """Return ``(normalized_date, raw_value)``.

    ``normalized_date`` is ``YYYY-MM-DD`` / ``YYYY-MM`` / ``YYYY`` when the
    value could be read, otherwise ``None``.  The raw value is always kept
    verbatim so provenance is not lost.
    """
    if not raw:
        return None, None
    value = raw.strip()
    if not value:
        return None, None

    from datetime import datetime

    iso = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(iso)
    except ValueError:
        parsed = None
    if parsed is not None:
        return parsed.date().isoformat(), value

    try:
        from email.utils import parsedate_to_datetime

        parsed = parsedate_to_datetime(value)
    except Exception:
        parsed = None
    if parsed is not None:
        return parsed.date().isoformat(), value

    for pattern in _DATE_PATTERNS:
        try:
            parsed = datetime.strptime(value, pattern)
        except ValueError:
            continue
        return parsed.date().isoformat(), value

    match = re.search(r"(\d{4})-(\d{2})(?!\d)", value)
    if match:
        return f"{match.group(1)}-{match.group(2)}", value
    match = re.search(r"\b(19|20)\d{2}\b", value)
    if match:
        return match.group(0), value
    return None, value


def _published_date(soup: BeautifulSoup) -> tuple[str | None, str | None]:
    """Find a publication date; returns ``(normalized, raw)``."""
    candidates: list[str] = []

    for meta_name in (
        "article:published_time", "article:published", "og:published_time",
        "datePublished", "publish_date", "pubdate", "publish-date",
        "publication_date", "date", "dc.date", "dc.date.issued",
        "dcterms.created", "citation_publication_date", "citation_date",
        "parsely-pub-date", "sailthru.date", "revive.date",
    ):
        meta = soup.find("meta", attrs={"property": meta_name}) or soup.find(
            "meta", attrs={"name": meta_name}) or soup.find(
            "meta", attrs={"itemprop": meta_name})
        if isinstance(meta, Tag):
            content = (meta.get("content") or "").strip()
            if content:
                candidates.append(content)

    for time_node in soup.find_all("time"):
        content = (time_node.get("datetime") or "").strip()
        if not content:
            content = _inline(time_node)
        if content:
            candidates.append(content)

    for script in soup.find_all("script", attrs={"type": "application/ld+json"}):
        raw = script.string or script.get_text() or ""
        if "datePublished" in raw:
            for match in re.finditer(
                r'"datePublished"\s*:\s*"([^"]+)"', raw
            ):
                candidates.append(match.group(1))

    for candidate in candidates:
        normalized, raw = _normalize_date(candidate)
        if normalized:
            return normalized, raw
    if candidates:
        return None, candidates[0]
    return None, None


# --------------------------------------------------------------------------- #
# Links
# --------------------------------------------------------------------------- #

def _collect_links(root: Tag, url: str | None) -> list[str]:
    from urllib.parse import urljoin, urlsplit

    links: list[str] = []
    seen: set[str] = set()
    for anchor in root.find_all("a"):
        href = anchor.get("href")
        if not href:
            continue
        href = href.strip()
        if not href or href.startswith("#"):
            continue
        scheme = urlsplit(href).scheme.lower()
        if scheme and scheme not in {"http", "https"}:
            continue
        absolute = urljoin(url, href) if url else href
        absolute = absolute.split("#", 1)[0]
        if absolute in seen:
            continue
        seen.add(absolute)
        links.append(absolute)
        if len(links) >= MAX_LINKS:
            break
    return links


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

def classify_page(html: str | bytes | None, url: str | None = None) -> PageInfo:
    """Classify a fetched HTML document.

    The decision is based on structural markers, the document title and the
    length of the visible text -- never on a single keyword.  A security
    article that merely mentions "Cloudflare" or "captcha" stays an article.
    """
    if html is None or (isinstance(html, str) and not html.strip()):
        return PageInfo("empty", "empty_body", None, 0, 0)

    raw = html if isinstance(html, str) else html.decode("utf-8", errors="replace")

    soup = _soup(raw)
    head = _head_metadata(soup)
    title = head["title"]
    h1 = _first_h1(soup)

    # The content root is selected *before* cleaning so that neither it nor
    # its ancestors can be removed as "chrome".
    root = _pick_root(soup)
    soup = _clean(soup, protect=root)
    root = _pick_root(soup) or root

    visible = _visible_text(soup)
    visible_len = len(visible)
    link_count = len(soup.find_all("a", href=True))

    has_password_field = bool(_PASSWORD_INPUT_RE.search(raw))
    short = visible_len <= INTERSTITIAL_MAX_CHARS
    very_short = visible_len <= SHORT_PAGE_MAX_CHARS

    # Bot-protection machinery that is actually loaded.  A research article
    # that only talks about a vendor in prose never matches here.
    machinery = _challenge_machinery(raw, soup)
    if machinery and very_short:
        return PageInfo("challenge", f"challenge_{machinery}", title,
                        visible_len, link_count)

    probe = " ".join(part for part in (title or "", h1 or "") if part).lower()
    if short and probe:
        if TITLE_CHALLENGE_RE.match(probe):
            return PageInfo("challenge", "challenge_title", title, visible_len,
                            link_count)
        if TITLE_LOGIN_RE.match(probe):
            return PageInfo("login", "login_title", title, visible_len,
                            link_count)
        if TITLE_ERROR_RE.match(probe):
            return PageInfo("error", "error_title", title, visible_len,
                            link_count)

    if has_password_field and visible_len <= 3000:
        return PageInfo("login", "login_password_field", title, visible_len,
                        link_count)

    head = visible[:600].lower()
    if very_short:
        for phrase in CHALLENGE_PHRASES:
            if phrase in head:
                return PageInfo("challenge", f"challenge_phrase:{phrase}", title,
                                visible_len, link_count)
        for phrase in LOGIN_PHRASES:
            if phrase in head:
                return PageInfo("login", f"login_phrase:{phrase}", title,
                                visible_len, link_count)
        for phrase in ERROR_PHRASES:
            if phrase in head:
                return PageInfo("error", f"error_phrase:{phrase}", title,
                                visible_len, link_count)

    words = len(visible.split())
    if words < MIN_ARTICLE_WORDS or visible_len < MIN_ARTICLE_CHARS:
        kind = "index" if link_count >= 10 else "unknown"
        return PageInfo(kind, "insufficient_content", title, visible_len,
                        link_count)

    # Link density: an index / listing page carries many links and almost no
    # prose.  Articles link sparsely.  This distinguishes a real archive page
    # from an article without relying on any keyword.
    words_per_link = words / max(link_count, 1)
    if link_count >= 20 and words_per_link < 20:
        return PageInfo("index", "link_dense_listing", title, visible_len,
                        link_count)
    return PageInfo("article", "content", title, visible_len, link_count)


def extract_article(html: str | bytes | None, url: str | None = None) -> dict[str, Any] | None:
    """Extract article content from an HTML document.

    Returns a dictionary with ``title``, ``text``, ``published_date`` and
    ``links`` (plus a ``metadata`` block with provenance), or ``None`` when the
    document is not an article (index, navigation, login, challenge or error
    page) or when it could not be parsed.  A parser failure never produces a
    placeholder body.
    """
    if html is None or (isinstance(html, str) and not html.strip()):
        return None

    raw = html if isinstance(html, str) else html.decode("utf-8", errors="replace")

    soup = _soup(raw)
    head = _head_metadata(soup)

    # Select and protect the content root before any cleaning happens.
    root = _pick_root(soup)
    soup = _clean(soup, protect=root)
    root = _pick_root(soup) or root
    if root is None:
        return None

    links = _collect_links(root, url)
    text = _render_blocks(root)
    if not text:
        return None

    words = len(text.split())
    if words < MIN_ARTICLE_WORDS or len(text) < MIN_ARTICLE_CHARS:
        return None

    root_links = len(root.find_all("a", href=True))
    if root_links >= 20 and words < root_links * 10:
        # An index / listing page, not an article.
        return None

    info = classify_page(raw, url)
    if info.kind in {"login", "challenge", "error", "empty"}:
        return None

    title = ""
    heading = root.find("h1")
    if isinstance(heading, Tag):
        title = _inline(heading)
    if not title:
        title = head["title"] or ""
    title = _clean_text(title)

    metadata = {
        "extracted_title": title or None,
        "published_date_raw": head["published_date_raw"],
        "canonical_url": head["canonical_url"],
        "language": head["language"],
        "description": head["description"],
        "page_kind": info.kind,
        "word_count": words,
        "char_count": len(text),
        "link_count": len(links),
    }

    return {
        "title": title or None,
        "text": text,
        "published_date": head["published_date"],
        "links": links,
        "metadata": metadata,
    }
