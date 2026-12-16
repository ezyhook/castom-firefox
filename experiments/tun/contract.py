"""Compatibility import for the experiment's now-shared pure contract."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'payload/app/core'))
from network_mode import (NETWORK_CONTRACT, NETWORK_MODES, validate_mode,
                          network_mode, edit_mode, supports_tun, start_fields,
                          start_order, stop_order, check_active_status,
                          network_preferences)
