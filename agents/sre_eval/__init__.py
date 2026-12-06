"""Evaluation harness (Phase 3) - separate from the investigation service.

* Only this package may read the ground truth; ``sre_agents`` never imports it (checked by
  ``tests/unit/test_isolation.py``) and the orchestrator image does not contain it.
* It captures Prometheus interactions and replays them offline, runs investigations on identical
  data with different agent profiles, scores them and checks that nothing from the ground truth
  ever reaches the LLM.
* It never calls a hosted LLM: only the deterministic ``offline`` provider, recorded transcripts or
  scripted providers.
"""

__version__ = "0.1.0"
