"""Compatibility import for the registered pool callback capability library."""
import sys
from cwo_core.supervision import registered_pool_qualification_capability

sys.modules[__name__] = registered_pool_qualification_capability
