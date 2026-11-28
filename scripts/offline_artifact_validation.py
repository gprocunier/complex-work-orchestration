"""Compatibility import for offline artifact validation."""
import sys
from cwo_core.supervision import offline_artifact_validation

sys.modules[__name__] = offline_artifact_validation
