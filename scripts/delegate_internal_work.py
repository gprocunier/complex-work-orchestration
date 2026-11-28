"""Compatibility import for delegate internal work."""
import sys
from cwo_core.supervision import delegate_internal_work

sys.modules[__name__] = delegate_internal_work
