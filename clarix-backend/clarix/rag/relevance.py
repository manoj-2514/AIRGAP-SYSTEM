"""Shared relevance thresholds for gated retrieval and slash commands."""

from __future__ import annotations

from .embedder import HASH_MODEL

RELATIVE_CUT = 0.8


def filter_relevant(candidates: list[dict], settings) -> tuple[list[dict], float, int]:
    """Apply model-specific absolute floors, then a shared relative floor.

    Returns surviving candidates, the best score among candidates above their
    absolute floor, and the number rejected by either relevance check.
    """
    above_floor = [
        chunk for chunk in candidates
        if chunk["score"] >= (
            settings.rag_min_score_lexical
            if chunk.get("model") == HASH_MODEL
            else settings.rag_min_score_neural
        )
    ]
    best = max((chunk["score"] for chunk in above_floor), default=0.0)
    relative_cut = getattr(settings, "rag_relative_cut", RELATIVE_CUT)
    kept = [chunk for chunk in above_floor if chunk["score"] >= relative_cut * best]
    return kept, best, len(candidates) - len(kept)
