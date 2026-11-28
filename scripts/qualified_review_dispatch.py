"""Compatibility import for finite registered review dispatch."""

import sys

from cwo_core.supervision import registered_review as _implementation

sys.modules[__name__] = _implementation
