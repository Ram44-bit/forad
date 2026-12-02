import time
from typing import Dict, Tuple


class SecurityCircuitBreaker:
    """
    Circuit Breaker Pattern:
    Trips and temporarily blocks a client_id if repeated attack attempts occur
    within a rolling time window.
    """

    def __init__(self, failure_threshold: int = 3, recovery_timeout_sec: int = 60):
        self.failure_threshold = failure_threshold
        self.recovery_timeout_sec = recovery_timeout_sec
        self._violations: Dict[str, list[float]] = {}
        self._open_until: Dict[str, float] = {}

    def is_allowed(self, client_id: str) -> Tuple[bool, int]:
        now = time.time()
        locked_until = self._open_until.get(client_id, 0)
        if now < locked_until:
            return False, int(locked_until - now)
        if client_id in self._open_until:
            del self._open_until[client_id]
        return True, 0

    def record_violation(self, client_id: str) -> bool:
        now = time.time()
        window_start = now - self.recovery_timeout_sec
        history = [t for t in self._violations.get(client_id, []) if t > window_start]
        history.append(now)
        self._violations[client_id] = history

        if len(history) >= self.failure_threshold:
            self._open_until[client_id] = now + self.recovery_timeout_sec
            return True  # Circuit tripped OPEN
        return False

    def reset(self, client_id: str) -> None:
        self._violations.pop(client_id, None)
        self._open_until.pop(client_id, None)