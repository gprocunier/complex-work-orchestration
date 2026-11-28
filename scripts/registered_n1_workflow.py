"""Compatibility import for registered n1 workflow."""
import sys
from cwo_core.supervision import registered_n1_workflow

sys.modules[__name__] = registered_n1_workflow
