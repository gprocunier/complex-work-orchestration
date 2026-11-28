"""Compatibility import for registered finite tool calls."""
import sys
from cwo_core.supervision import registered_finite_tool_calls

sys.modules[__name__] = registered_finite_tool_calls
