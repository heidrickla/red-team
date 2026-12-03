from __future__ import annotations

import re
from functools import lru_cache


@lru_cache(maxsize=None)
def keyword_pattern(keyword: str) -> re.Pattern[str]:
    """Compile a word-boundary matcher for ``keyword``.

    Boundaries are anchored on alphanumeric edges only, so short tokens like
    ``rce`` or ``c2`` do not match inside larger words (e.g. ``force``), while
    phrases (``no rate limit``) and dotted tokens (``cmd.exe``) still match.
    """

    escaped = re.escape(keyword)
    prefix = r"(?<![a-z0-9])" if keyword[:1].isalnum() else ""
    suffix = r"(?![a-z0-9])" if keyword[-1:].isalnum() else ""
    return re.compile(prefix + escaped + suffix)


def matched_keywords(keywords: list[str], text: str) -> list[str]:
    """Return the keywords that appear in ``text`` as whole tokens."""

    haystack = text.casefold()
    return [keyword for keyword in keywords if keyword_pattern(keyword.casefold()).search(haystack)]
