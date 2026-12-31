"""Remove credentials from server URLs and error messages."""

from __future__ import annotations

import json
import re
from urllib.parse import quote, quote_plus, unquote

_HTTP = re.compile(r"^https?://", re.IGNORECASE)
_PREFIX = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]*:)?[/\\]+")
_BARE_SCHEME = re.compile(r"^(?:https?|ftp|wss?):", re.IGNORECASE)


def _first(value: str, chars: str, start: int = 0) -> int:
    for i in range(start, len(value)):
        if value[i] in chars:
            return i
    return len(value)


def is_standard_http_url(url: str) -> bool:
    """True for an http(s) URL with an unambiguous host and no embedded whitespace."""
    match = _HTTP.match(url)
    if match is None:
        return False
    if any(ord(ch) <= 32 or ord(ch) == 127 or ch == "\\" for ch in url):
        return False
    rest = url[match.end() :]
    authority = rest[: _first(rest, "/?#")]
    _, sep, hostport = authority.rpartition("@")
    if not sep:
        hostport = authority
    if hostport.startswith("["):
        end = hostport.find("]")
        if end < 0:
            return False
        host = hostport[1:end]
        tail = hostport[end + 1 :]
        if not re.fullmatch(r"[0-9A-Fa-f:.]+", host):
            return False
        if tail and not tail.startswith(":"):
            return False
        port = tail[1:] if tail else ""
    else:
        host, colon, port = hostport.partition(":")
        if not host or any(ch in host for ch in "[]"):
            return False
        if not colon:
            port = ""
    return not port or (re.fullmatch(r"[0-9]+", port) is not None and int(port) <= 65535)


def has_userinfo(url: str) -> bool:
    match = _HTTP.match(url)
    if match is None:
        return False
    rest = url[match.end() :]
    return "@" in rest[: _first(rest, "/?#")]


def split_secrets(url: str) -> tuple[str, list[str]]:
    """Return a redacted URL and the sensitive values that were removed."""
    secrets: list[str] = []
    value = url.strip()
    if value.lower().startswith("data:"):
        if len(value) > 5:
            secrets.append(value[5:])
        return value[:5] + "***", secrets

    prefix = ""
    rest = value
    standard = _HTTP.match(value)
    match = standard or _PREFIX.match(value) or _BARE_SCHEME.match(value)
    if match:
        prefix = match.group(0)
        rest = value[match.end() :]

    at = -1
    if standard:
        authority_end = _first(rest, "/?#" + chr(92))
        authority = rest[:authority_end]
        at = authority.rfind("@")
        if at < 0:
            last = rest.rfind("@")
            if last >= 0:
                empty_start = authority == "" or rest.startswith(("/", chr(92)))
                bad_port = (
                    ":" in authority
                    and not authority.startswith("[")
                    and not re.fullmatch(r"[0-9]*", authority.rsplit(":", 1)[-1])
                )
                if empty_start or bad_port:
                    at = last
    else:
        at = rest.rfind("@")

    redacted_user = ""
    if at >= 0:
        userinfo = rest[:at]
        rest = rest[at + 1 :]
        user, _, password = userinfo.partition(":")
        secrets.extend(part for part in (userinfo, user, password) if part)
        redacted_user = "***:***@" if password else "***@"

    cut = _first(rest, "?#")
    base = rest[:cut]
    suffix = rest[cut:]
    redacted_suffix = ""
    if suffix:
        query_part, hash_mark, fragment = suffix.partition("#")
        if query_part:
            query = query_part[1:]
            if query:
                secrets.append(query)
                for pair in re.split(r"[&;]", query):
                    if pair:
                        secrets.append(pair)
                    _, eq, item = pair.partition("=")
                    if eq and item:
                        secrets.append(item)
            redacted_suffix += "?***" if query else "?"
        if hash_mark:
            if fragment:
                secrets.append(fragment)
            redacted_suffix += "#***" if fragment else "#"

    return prefix + redacted_user + base + redacted_suffix, secrets


def redact_url(url: str) -> str:
    return split_secrets(url)[0]


def _variants(secret: str) -> set[str]:
    decoded = unquote(secret)
    values = {
        secret,
        decoded,
        quote(secret, safe=""),
        quote_plus(secret),
        quote(decoded, safe=""),
        quote_plus(decoded),
        json.dumps(secret)[1:-1],
    }
    return {v for v in values if v}


def redact_error(message: str, url: str, headers: dict[str, str] | None = None) -> str:
    """Redact the configured URL and its secrets wherever they appear in an error."""
    result = message
    redacted, secrets = split_secrets(url)
    if url and url != redacted:
        forms = {url, url.strip(), json.dumps(url)[1:-1]}
        for form in sorted(forms, key=lambda v: (-len(v), v)):
            if form:
                result = result.replace(form, redacted)
    for header_value in (headers or {}).values():
        if header_value:
            secrets.append(header_value)
            _, sep, credential = header_value.partition(" ")
            if sep and credential.strip():
                secrets.append(credential.strip())
    variants: set[str] = set()
    for secret in secrets:
        variants.update(_variants(secret))
    if variants:
        ordered = sorted(variants, key=lambda v: (-len(v), v))
        pattern = "|".join(re.escape(v) for v in ordered)
        # Redact in one pass so that replacement markers are not rewritten.
        result = re.sub(pattern, "***", result)

    def generic(match: re.Match[str]) -> str:
        return redact_url(match.group(0))

    result = re.sub(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s'\"<>]+", generic, result)
    result = re.sub(r"\?[^\s'\"<>#]+", "?***", result)
    return result
