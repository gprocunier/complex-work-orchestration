"""Compatibility import for registered n1 qualification."""
import sys
from cwo_core.supervision import registered_n1_qualification

sys.modules[__name__] = registered_n1_qualification
