"""Compatibility path for the registered app-server transport."""

import sys

from cwo_core.supervision.transport import registered as _implementation

sys.modules[__name__] = _implementation
