"""Unified browser identity profiles for curl_cffi TLS/HTTP2 impersonation.

Keeps User-Agent, sec-ch-ua* client hints, and curl_cffi impersonate profile
aligned on the same Chrome version/platform so Cloudflare does not see a
mismatched browser fingerprint.

Also separates the chatgpt.com web pipeline profile chain from the
auth.openai.com login profile chain, because their Cloudflare edge rules
diverge across Chrome profiles.
"""
from __future__ import annotations

from typing import Callable

_WIN_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36"
)
_MAC_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36"
)

# chatgpt.com (image/text web pipeline), preferred order first.
# Falls back to chrome110 for older curl_cffi venvs that lack chrome15x.
_WEB_PROFILES = (
    ("154", '"Windows"', _WIN_UA),
    ("152", '"Windows"', _WIN_UA),
    ("99", '"Windows"', _WIN_UA),
    ("110", '"Windows"', _WIN_UA),
)

# auth.openai.com (password/TOTP OAuth login), walked on authorize 403.
_AUTH_PROFILES = (
    ("110", '"Windows"', _WIN_UA),
    ("99", '"Windows"', _WIN_UA),
    ("151", '"Windows"', _WIN_UA),
)


def build_identity(version: str, platform: str, template: str = _WIN_UA) -> dict[str, str]:
    ver = str(version).strip()
    return {
        "impersonate": f"chrome{ver}",
        "version": ver,
        "user_agent": template.format(v=ver),
        "sec_ch_ua": f'"Chromium";v="{ver}", "Google Chrome";v="{ver}", "Not/A)Brand";v="99"',
        "sec_ch_ua_mobile": "?0",
        "platform": platform,
    }


def _default_supported_profiles() -> set[str] | None:
    try:
        from curl_cffi.requests.impersonate import BrowserType
    except Exception:
        return None
    try:
        return {str(b.value) for b in BrowserType}
    except Exception:
        return None


def _is_supported(profile: str, supported: set[str] | None) -> bool:
    if supported is None:
        return True
    return profile in supported


def resolve_web_identity(
    supported: set[str] | None = None,
    *,
    supported_fn: Callable[[str], bool] | None = None,
) -> dict[str, str]:
    if supported_fn is None:
        sup = supported if supported is not None else _default_supported_profiles()
        supported_fn = lambda p: _is_supported(p, sup)
    for version, platform, template in _WEB_PROFILES:
        if supported_fn(f"chrome{version}"):
            return build_identity(version, platform, template)
    version, platform, template = _WEB_PROFILES[-1]
    return build_identity(version, platform, template)


def resolve_auth_chain(
    supported: set[str] | None = None,
    *,
    supported_fn: Callable[[str], bool] | None = None,
) -> tuple[dict[str, str], ...]:
    if supported_fn is None:
        sup = supported if supported is not None else _default_supported_profiles()
        supported_fn = lambda p: _is_supported(p, sup)
    chain = [
        build_identity(version, platform, template)
        for version, platform, template in _AUTH_PROFILES
        if supported_fn(f"chrome{version}")
    ]
    if not chain:
        version, platform, template = _AUTH_PROFILES[0]
        chain.append(build_identity(version, platform, template))
    return tuple(chain)


_WEB_IDENTITY = resolve_web_identity()
IMPERSONATE: str = _WEB_IDENTITY["impersonate"]
VERSION: str = _WEB_IDENTITY["version"]
USER_AGENT: str = _WEB_IDENTITY["user_agent"]
SEC_CH_UA: str = _WEB_IDENTITY["sec_ch_ua"]
SEC_CH_UA_MOBILE: str = _WEB_IDENTITY["sec_ch_ua_mobile"]
SEC_CH_UA_PLATFORM: str = _WEB_IDENTITY["platform"]

AUTH_CHAIN: tuple[dict[str, str], ...] = resolve_auth_chain()
