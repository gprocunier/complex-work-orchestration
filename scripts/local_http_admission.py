"""Compatibility import for ordinary local HTTP workload admission."""

import sys

from cwo_core import local_http_admission as _implementation

sys.modules[__name__] = _implementation
