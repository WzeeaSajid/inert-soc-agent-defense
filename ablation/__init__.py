"""INERT field-ablation defense (owner: Abeer). See docs/ablation_api.md."""
from ablation.api import ABLATION_VERSION, STRATEGIES, ablate

__all__ = ["ablate", "STRATEGIES", "ABLATION_VERSION"]
