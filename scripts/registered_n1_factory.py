"""Compatibility import for the factory selected by the signed flat entry."""
import sys
from cwo_core.supervision import registered_n1

sys.modules[__name__] = registered_n1
