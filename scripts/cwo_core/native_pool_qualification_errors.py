"""Shared refusal type for contained pool configuration and filesystem checks."""

from collections.abc import Callable


class PoolContainmentError(ValueError):
    """A contained pool worker rejected configuration or lost original custody."""


class PoolPatchRefused(PoolContainmentError):
    """The proposed diff failed the strict checked-patch parser."""


def require(condition: object, message: str) -> None:
    if not condition:
        raise PoolContainmentError(message)


class PoolQualificationAdapterError(ValueError):
    """The original qualification authority, observation or settlement differed."""


class OrdinaryWithdrawalUnavailable(PoolQualificationAdapterError):
    """The original turn is unavailable for ordinary withdrawal."""


class OrdinaryWithdrawalDeferred(OrdinaryWithdrawalUnavailable):
    """Retry the original selection when its boundary is ready."""

    def __init__(self, reason: str, ready: Callable[[], bool]) -> None:
        super().__init__(reason)
        self.ready = ready


def require_pool_qualification(condition, reason) -> None:
    if not condition:
        raise PoolQualificationAdapterError("pool-qualification-adapter-" + reason)
