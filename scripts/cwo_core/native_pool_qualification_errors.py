"""Shared refusal type for contained pool configuration and filesystem checks."""

class PoolContainmentError(ValueError):
    """A contained pool worker rejected configuration or lost original custody."""


class PoolPatchRefused(PoolContainmentError):
    """The proposed diff failed the strict checked-patch parser."""


def require(condition: object, message: str) -> None:
    if not condition:
        raise PoolContainmentError(message)


class PoolQualificationAdapterError(ValueError):
    """The original qualification authority, observation or settlement differed."""


def require_pool_qualification(condition, reason) -> None:
    if not condition:
        raise PoolQualificationAdapterError("pool-qualification-adapter-" + reason)
