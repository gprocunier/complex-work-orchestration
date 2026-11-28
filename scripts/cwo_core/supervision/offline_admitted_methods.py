"""Original method identity checks for offline admitted N1 objects."""

from cwo_core.supervision.transport.errors import OfflineHostError


class OfflineAdmittedN1Error(OfflineHostError):
    """A refused bridge operation; attached observations confer no authority."""

    def __init__(self, message, *, native_report=None, verification=None):
        super().__init__(message)
        self.native_report = native_report
        self.verification = verification


def _require(condition, reason):
    if not condition:
        raise OfflineAdmittedN1Error(reason)


def _method_table(cls):
    return {
        name: (getattr(cls, name), isinstance(descriptor, staticmethod))
        for name, descriptor in vars(cls).items()
        if callable(getattr(cls, name))
    }


def _original_methods(value, cls, methods):
    _require(type(value) is cls, "The exact original library object is required.")
    for name, (original, static) in methods.items():
        bound = getattr(value, name)
        observed = bound if static else getattr(bound, "__func__", None)
        _require(observed is original and (static or getattr(bound, "__self__", None) is value),
                 "Original bound library methods are required.")


method_table = _method_table
require = _require
require_original_methods = _original_methods
