"""Compatibility import for registered worker login config."""
import sys
from cwo_core.supervision import registered_worker_login_config

sys.modules[__name__] = registered_worker_login_config
