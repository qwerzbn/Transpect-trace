"""One monotonic request budget, an owned archive receipt and deferred cache writes.

This state never comes from client JSON. A local Hook pipe can wrap a policy
engine without changing its public evaluate(request) contract.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import hashlib
import logging
import time
from typing import Callable, Iterator, TYPE_CHECKING

if TYPE_CHECKING:
    from .archive import ArchiveReceipt, EncryptedRequestArchive


DEADLINE = "DECISION_DEADLINE_EXCEEDED"
REQUEST_SECONDS = 2.0
INSPECTION_SECONDS = 1.75


@dataclass(frozen=True)
class RequestLimits:
    """Transport-owned limits. These values never come from an incoming request."""

    seconds: float
    inspection_seconds: float
    observation_seconds: float = 1.5

    def scope(self, *, started: float | None = None):
        return request_scope(started=started, seconds=self.seconds,
                             inspection_seconds=self.inspection_seconds)


DEFAULT_REQUEST_LIMITS = RequestLimits(REQUEST_SECONDS, INSPECTION_SECONDS)
# The Claude client owns the final 60 s deadline. Leave 250 ms for the IPC
# response and another 250 ms for the final audit and decision serialization.
CLAUDE_CLIENT_SECONDS = 60.0
CLAUDE_REQUEST_LIMITS = RequestLimits(
    seconds=CLAUDE_CLIENT_SECONDS - 0.25,
    inspection_seconds=CLAUDE_CLIENT_SECONDS - 0.50,
    observation_seconds=CLAUDE_CLIENT_SECONDS - 0.50,
)


class RequestBudget:
    def __init__(self, started: float, seconds: float, inspection_seconds: float):
        self.started = started
        self.deadline = started + seconds
        self.inspect_by = min(self.deadline, started + inspection_seconds)
        self._saved: tuple[EncryptedRequestArchive, bytes, ArchiveReceipt] | None = None
        self._pending: list[tuple[Callable[[], None], Callable[[str], None]]] = []
        self._failure: str | None = None

    def expired(self) -> bool:
        return time.monotonic() >= self.deadline

    def check(self) -> None:
        if self.expired():
            raise TimeoutError(DEADLINE)

    @contextmanager
    def acquire(self, lock) -> Iterator[None]:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0 or not lock.acquire(timeout=remaining):
            raise TimeoutError(DEADLINE)
        try:
            self.check()
            yield
        finally:
            lock.release()

    def archive_model(self, archive: EncryptedRequestArchive, body: bytes, *,
                      allow_large: bool = False) -> ArchiveReceipt:
        """Reuse only a receipt saved in this scope by this exact archive for these bytes."""
        if not isinstance(body, bytes):
            raise TypeError("immutable model body required")
        if self._saved is None:
            receipt = (archive.save("model_request", body, allow_large_model_request=True)
                       if allow_large else archive.save("model_request", body))
            if (receipt.kind != "model_request" or receipt.body_bytes != len(body)
                    or receipt.body_sha256 != hashlib.sha256(body).hexdigest()):
                raise ValueError("model archive receipt mismatch")
            self._saved = archive, body, receipt
        owner, original, receipt = self._saved
        if owner is not archive or original != body:
            raise ValueError("request archive identity mismatch")
        return receipt

    def defer(self, publish: Callable[[], None], revoke: Callable[[str], None]) -> None:
        self._pending.append((publish, revoke))

    def cancel(self, reason: str) -> None:
        self._failure = self._failure or reason

    def finish(self) -> None:
        self._saved = None
        pending, self._pending = self._pending, []
        failure = self._failure or (DEADLINE if self.expired() else None)
        for publish, revoke in pending:
            if failure:
                try:
                    revoke(failure)
                except Exception as error:
                    # Preserve the original refusal if the secondary audit
                    # also fails. Do not include exception contents.
                    logging.getLogger(__name__).warning("corrective audit failed (%s)", type(error).__name__)
            else:
                publish()


_current: ContextVar[RequestBudget | None] = ContextVar("guard_request_budget", default=None)


def current_budget() -> RequestBudget | None:
    return _current.get()


def clamp_deadline(deadline: float | None) -> float | None:
    active = _current.get()
    if active is None:
        return deadline
    return active.inspect_by if deadline is None else min(active.inspect_by, deadline)


@contextmanager
def request_scope(*, started: float | None = None, seconds: float = REQUEST_SECONDS,
                  inspection_seconds: float = INSPECTION_SECONDS) -> Iterator[RequestBudget]:
    """Only the outermost caller can make a decision available for reuse."""
    active = _current.get()
    if active is not None:
        yield active
        return
    budget = RequestBudget(time.monotonic() if started is None else started, seconds, inspection_seconds)
    token = _current.set(budget)
    try:
        yield budget
    except BaseException:
        budget.cancel("OUTER_REQUEST_FAILED")
        raise
    finally:
        _current.reset(token)
        budget.finish()
