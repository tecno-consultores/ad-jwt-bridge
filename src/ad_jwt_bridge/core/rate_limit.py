# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Rate limiter en memoria con ventana deslizante para proteger /token y AD."""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Callable

_MAX_TRACKED_KEYS = 10_000


def _is_bucket_stale(bucket: deque[float], now: float, window: float) -> bool:
    return not bucket or (now - bucket[-1]) >= window


class SlidingWindowRateLimiter:
    """Limita intentos por clave dentro de una ventana temporal acotada."""

    def __init__(
        self,
        max_attempts: int,
        window_seconds: int,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if max_attempts < 1 or window_seconds < 1:
            raise ValueError("max_attempts y window_seconds deben ser >= 1.")
        self._max_attempts = max_attempts
        self._window = float(window_seconds)
        self._clock: Callable[[], float] = clock or time.monotonic
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _evict_expired(self, bucket: deque[float], now: float) -> None:
        cutoff = now - self._window
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def _prune_if_needed(self, now: float) -> None:
        if len(self._buckets) < _MAX_TRACKED_KEYS:
            return
        stale = [k for k, b in self._buckets.items() if _is_bucket_stale(b, now, self._window)]
        for key in stale:
            self._buckets.pop(key, None)

    def check_and_record(self, key: str) -> tuple[bool, int]:
        """Verifica cuota y registra el intento. Retorna (permitido, retry_after_s)."""
        now = self._clock()
        with self._lock:
            self._prune_if_needed(now)
            bucket = self._buckets.setdefault(key, deque())
            self._evict_expired(bucket, now)
            if len(bucket) >= self._max_attempts:
                retry_after = max(1, math.ceil(self._window - (now - bucket[0])))
                return False, retry_after
            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        """Limpia todos los contadores en memoria."""
        with self._lock:
            self._buckets.clear()
