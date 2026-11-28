"""Shared refusal type for contained pool configuration and filesystem checks."""


class PoolContainmentError(ValueError):
    """A contained pool worker rejected configuration or lost original custody."""


def require(condition: object, message: str) -> None:
    if not condition:
        raise PoolContainmentError(message)
