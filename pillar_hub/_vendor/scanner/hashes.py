"""Hash lookup: bloom-filter pre-check + exact set confirmation."""

from __future__ import annotations

import hashlib
import math
from pathlib import Path


class BloomFilter:
    """Minimal deterministic bloom filter for fast negative hash lookups."""

    def __init__(self, expected_items: int, fp_rate: float = 0.001) -> None:
        m_bits = int(-(expected_items * math.log(fp_rate)) / (math.log(2) ** 2))
        self.size = max(m_bits, 64)
        self.hash_count = max(1, int((self.size / expected_items) * math.log(2)))
        self.bits = bytearray((self.size + 7) // 8)

    def _positions(self, value: str):
        h = hashlib.sha256(value.encode()).digest()
        h1 = int.from_bytes(h[:8], "big")
        h2 = int.from_bytes(h[8:16], "big") | 1
        for i in range(self.hash_count):
            yield (h1 + i * h2) % self.size

    def add(self, value: str) -> None:
        for pos in self._positions(value):
            self.bits[pos // 8] |= 1 << (pos % 8)

    def might_contain(self, value: str) -> bool:
        return all(
            self.bits[pos // 8] & (1 << (pos % 8)) for pos in self._positions(value)
        )


class HashLookup:
    """Exact hash sets with a bloom filter for fast negatives."""

    def __init__(self, sha256: set[str], sha1: set[str] | None = None, md5: set[str] | None = None) -> None:
        self._sets = {
            "sha256": {h.lower() for h in sha256},
            "sha1": {h.lower() for h in (sha1 or set())},
            "md5": {h.lower() for h in (md5 or set())},
        }
        total = sum(len(s) for s in self._sets.values()) or 1
        self._bloom = BloomFilter(expected_items=total)
        for s in self._sets.values():
            for h in s:
                self._bloom.add(h)

    @staticmethod
    def file_hashes(path: Path, chunk_size: int = 1 << 20) -> dict[str, str]:
        """Compute sha256/sha1/md5 of a file in one pass."""
        h256, h1, hmd5 = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
        with path.open("rb") as f:
            while chunk := f.read(chunk_size):
                h256.update(chunk)
                h1.update(chunk)
                hmd5.update(chunk)
        return {
            "sha256": h256.hexdigest(),
            "sha1": h1.hexdigest(),
            "md5": hmd5.hexdigest(),
        }

    def check(self, hashes: dict[str, str]) -> str | None:
        """Return the matched hash type if any hash is a known-bad indicator."""
        for itype, value in hashes.items():
            known = self._sets.get(itype)
            if known and value.lower() in known:
                return itype
        return None

    def might_match(self, hashes: dict[str, str]) -> bool:
        """Cheap pre-filter; false positives possible, never false negatives."""
        return any(self._bloom.might_contain(v.lower()) for v in hashes.values())

    def __len__(self) -> int:
        return sum(len(s) for s in self._sets.values())
