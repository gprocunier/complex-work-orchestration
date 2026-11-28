"""Compatibility import for offline admitted n1."""
import sys
from cwo_core.supervision import offline_admitted_n1

sys.modules[__name__] = offline_admitted_n1
