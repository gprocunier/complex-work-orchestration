"""Compatibility path for the registered provider relay."""

import sys

from cwo_core.supervision import registered_provider_network as _implementation

sys.modules[__name__] = _implementation
