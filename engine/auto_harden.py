"""ARES - Auto-Hardening Engine
After the red team captures a target, the blue team automatically
deploys defense rules to prevent the SAME attack from working again.
Forces the red team to evolve new techniques.
"""

from __future__ import annotations
import json
import time
from pathlib import Path
from tools.blue.adaptive_defense import AdaptiveDefense


class AutoHardener:
    """Automatically hardens targets based on learned defense signatures."""

    def __init__(self):
        self.defense = AdaptiveDefense()
        self.hardening_log: list[dict] = []

    def generate_cgi_filter(self) -> str:
        """Generate a bash-based CGI filter from learned signatures."""
        filters = []

        for sig in self.defense.signatures:
            if sig.response_action in ("block", "block_and_alert"):
                # Convert regex pattern to a grep-compatible pattern
                pattern = sig.detection_pattern
                # Simplify for bash grep
                pattern = pattern.replace("\\s*", ".*").replace("\\s+", ".+")
                filters.append(f'# {sig.sig_id}: {sig.description}')
                filters.append(f'if echo "$FULL_REQUEST" | grep -qiE \'{pattern[:80]}\'; then')
                filters.append(f'    echo \'{{"error":"blocked by {sig.sig_id}"}}\'; exit 0')
                filters.append('fi')

        return "\n".join(filters)

    def get_blocked_patterns(self) -> list[str]:
        """Get list of patterns the defense blocks."""
        patterns = []
        for sig in self.defense.signatures:
            if sig.response_action in ("block", "block_and_alert"):
                patterns.append(sig.detection_pattern)
        return patterns

    def summary(self) -> str:
        return (
            f"Auto-Hardener: {len(self.defense.signatures)} signatures, "
            f"{len([s for s in self.defense.signatures if s.response_action in ('block', 'block_and_alert')])} blocking rules"
        )
