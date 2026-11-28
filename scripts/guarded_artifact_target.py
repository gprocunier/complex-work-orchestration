"""Compatibility import for guarded artifact target."""
# cwo-publisher-source-sha256: ac37a7427327d6497aa5c5d1e031a6aa14ec02287f5e2d2e0cc0e5fd89a025bb
# cwo-publisher-cleanup-sha256: 7d92d401338566a231fbbda5067700607c81da07c420b620f5efad97424e7118
import sys
from cwo_core.supervision import guarded_artifact_target

sys.modules[__name__] = guarded_artifact_target
