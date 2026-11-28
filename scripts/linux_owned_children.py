"""Compatibility path for the retained Linux child controller."""

import sys

from cwo_core import ownership_producer as _implementation

sys.modules[__name__] = _implementation
