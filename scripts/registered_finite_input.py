"""Compatibility import for registered finite input."""
import sys
from cwo_core.supervision import registered_finite_input

sys.modules[__name__] = registered_finite_input
