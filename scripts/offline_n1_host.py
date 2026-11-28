"""Compatibility import for offline n1 host."""
import sys
from cwo_core.supervision import offline_n1_host

sys.modules[__name__] = offline_n1_host
