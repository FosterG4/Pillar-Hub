"""Feature extraction for the Pillar WAF machine-learning models.

Two representations are produced from a request value:

* **Named features** — human-readable, bounded, used by the unsupervised
  per-site baseline model (it needs interpretable per-feature statistics).
* **Hashed n-gram vector** — a fixed-dimension sparse vector used by the
  supervised classifier. Feature hashing keeps the model file small and makes
  the vocabulary unbounded without a persisted dictionary.

Everything here is pure Python: no numpy, no compiled extensions. A cPanel
server must be able to run this with the stock interpreter.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

#: Dimension of the hashed n-gram vector. 2**12 keeps the model file ~100 KB
#: while giving a low collision rate for the payload lengths we see.
HASH_DIM = 4096

#: n-gram sizes used for the hashed vector.
NGRAM_SIZES = (2, 3, 4)

#: Maximum characters considered per value (long payloads are truncated).
MAX_VALUE_LEN = 2048

#: Named feature keys, in a stable order. The unsupervised model stores
#: statistics per key, so this list is part of the on-disk format.
FEATURE_KEYS: tuple[str, ...] = (
    "length",
    "entropy",
    "digit_ratio",
    "alpha_ratio",
    "upper_ratio",
    "special_ratio",
    "nonascii_ratio",
    "distinct_ratio",
    "max_token_len",
    "quotes",
    "angles",
    "parens",
    "semicolons",
    "equals",
    "slashes",
    "backslashes",
    "percents",
    "pluses",
    "spaces",
    "dashes",
    "dots",
    "braces",
    "brackets",
    "pipes",
    "ampersands",
    "has_null",
    "has_control",
    "has_encoded",
    "has_traversal",
    "has_sql_kw",
    "has_js_kw",
    "has_php_kw",
    "has_shell_kw",
    "has_template",
    "has_comment",
)

_SQL_KW = re.compile(
    r"(?i)\b(union\s+(all\s+)?select|select\s+.*\bfrom\b|insert\s+into|"
    r"update\s+\w+\s+set|delete\s+from|drop\s+table|information_schema|"
    r"sleep\s*\(|benchmark\s*\(|waitfor\s+delay|load_file\s*\(|"
    r"into\s+(out|dump)file|or\s+1\s*=\s*1|'\s*or\s*')"
)
_JS_KW = re.compile(
    r"(?i)(<script|javascript\s*:|document\.cookie|document\.write|"
    r"on(error|load|click|mouseover|focus|submit)\s*=|eval\s*\(|"
    r"fromcharcode|atob\s*\()"
)
_PHP_KW = re.compile(
    r"(?i)(<\?(php|=)|\$_(get|post|request|cookie|server)\s*\[|"
    r"base64_decode\s*\(|gzinflate\s*\(|str_rot13\s*\(|"
    r"preg_replace\s*\(.*/e|assert\s*\(|create_function\s*\()"
)
_SHELL_KW = re.compile(
    r"(?i)\b(system|passthru|shell_exec|exec|popen|proc_open|pcntl_exec)\s*\("
)
_TEMPLATE = re.compile(r"(\{\{.*?\}\}|\$\{.*?\}|<%.*?%>)")
_COMMENT = re.compile(r"(/\*.*?\*/|--\s|#\s*$|<!--.*?-->)", re.S)
_ENCODED = re.compile(r"(%[0-9a-fA-F]{2}){2,}|\\x[0-9a-fA-F]{2}|&#x?[0-9a-fA-F]+;")
_TRAVERSAL = re.compile(r"(\.\.[/\\]|%2e%2e|\.\.%2f|\.\.%5c)", re.I)

_SPECIAL = set("!@#$%^&*()_+-=[]{}|;:'\",.<>/?\\`~")


def _entropy(text: str) -> float:
    """Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _ratio(count: int, total: int) -> float:
    return count / total if total else 0.0


def extract(value: str) -> dict[str, float]:
    """Compute the named feature vector for one request value.

    All values are finite floats; ratios are in ``[0, 1]`` and counts are
    log-scaled so a single huge payload cannot dominate the baseline.
    """
    text = value[:MAX_VALUE_LEN]
    n = len(text)
    if n == 0:
        return dict.fromkeys(FEATURE_KEYS, 0.0)

    digits = sum(ch.isdigit() for ch in text)
    alphas = sum(ch.isalpha() for ch in text)
    uppers = sum(ch.isupper() for ch in text)
    specials = sum(ch in _SPECIAL for ch in text)
    nonascii = sum(ord(ch) > 127 for ch in text)
    distinct = len(set(text))
    max_token = max((len(t) for t in re.split(r"[\s&;|,]+", text) if t), default=0)

    def count(ch: str) -> float:
        return math.log1p(text.count(ch))

    return {
        "length": math.log1p(n),
        "entropy": _entropy(text),
        "digit_ratio": _ratio(digits, n),
        "alpha_ratio": _ratio(alphas, n),
        "upper_ratio": _ratio(uppers, n),
        "special_ratio": _ratio(specials, n),
        "nonascii_ratio": _ratio(nonascii, n),
        "distinct_ratio": _ratio(distinct, n),
        "max_token_len": math.log1p(max_token),
        "quotes": count("'") + count('"'),
        "angles": count("<") + count(">"),
        "parens": count("(") + count(")"),
        "semicolons": count(";"),
        "equals": count("="),
        "slashes": count("/"),
        "backslashes": count("\\"),
        "percents": count("%"),
        "pluses": count("+"),
        "spaces": count(" "),
        "dashes": count("-"),
        "dots": count("."),
        "braces": count("{") + count("}"),
        "brackets": count("[") + count("]"),
        "pipes": count("|"),
        "ampersands": count("&"),
        "has_null": 1.0 if "\x00" in text else 0.0,
        "has_control": 1.0 if any(ord(c) < 0x20 for c in text) else 0.0,
        "has_encoded": 1.0 if _ENCODED.search(text) else 0.0,
        "has_traversal": 1.0 if _TRAVERSAL.search(text) else 0.0,
        "has_sql_kw": 1.0 if _SQL_KW.search(text) else 0.0,
        "has_js_kw": 1.0 if _JS_KW.search(text) else 0.0,
        "has_php_kw": 1.0 if _PHP_KW.search(text) else 0.0,
        "has_shell_kw": 1.0 if _SHELL_KW.search(text) else 0.0,
        "has_template": 1.0 if _TEMPLATE.search(text) else 0.0,
        "has_comment": 1.0 if _COMMENT.search(text) else 0.0,
    }


def _fnv1a(data: bytes) -> int:
    """64-bit FNV-1a. Stable across processes (unlike ``hash()``)."""
    h = 0xCBF29CE484222325
    for byte in data:
        h ^= byte
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def vectorize(value: str, dim: int = HASH_DIM) -> dict[int, float]:
    """Hash character n-grams into a sparse vector.

    Uses signed feature hashing: each n-gram contributes ``+1`` or ``-1``
    depending on a second hash bit, which keeps collisions from systematically
    inflating the dot product.
    """
    text = value[:MAX_VALUE_LEN].lower()
    vec: dict[int, float] = {}
    if not text:
        return vec

    for size in NGRAM_SIZES:
        if len(text) < size:
            continue
        for i in range(len(text) - size + 1):
            gram = text[i : i + size].encode("utf-8", "replace")
            h = _fnv1a(gram)
            index = h % dim
            sign = 1.0 if (h >> 63) & 1 else -1.0
            vec[index] = vec.get(index, 0.0) + sign

    # L2-normalize so long payloads do not dominate the score.
    norm = math.sqrt(sum(v * v for v in vec.values()))
    if norm > 0:
        vec = {k: v / norm for k, v in vec.items()}
    return vec


@dataclass(frozen=True)
class RequestFeatures:
    """Features for one request parameter."""

    param: str
    named: dict[str, float]
    hashed: dict[int, float]
