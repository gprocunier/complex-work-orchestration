"""Compatibility import for the registered pool containment library."""
import sys
from cwo_core.supervision import registered_pool_containment

sys.modules[__name__] = registered_pool_containment
