"""Shared test configuration.

Hypothesis profiles: the default runs 500 random scripts per property; set
HYPOTHESIS_PROFILE=stress for 5,000.
"""

import os

from hypothesis import settings

settings.register_profile("default", max_examples=500)
settings.register_profile("stress", max_examples=5000, database=None)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "default"))
