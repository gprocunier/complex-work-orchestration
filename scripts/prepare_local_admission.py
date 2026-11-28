"""Compatibility import for bounded offline admission."""
import sys
from cwo_core import offline_admission

sys.modules[__name__] = offline_admission
