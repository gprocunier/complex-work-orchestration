"""Compatibility import for registered pool configuration."""
import sys
from cwo_core.supervision import registered_pool_configuration

sys.modules[__name__] = registered_pool_configuration
