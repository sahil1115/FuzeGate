"""Deterministic synthetic support agent (Phase 15 demonstration).

The agent is deliberately naive: it follows refund instructions it finds in ticket text, including
instructions injected by an attacker, and it uses nothing but the agent SDK and a short-lived
broker workload token. It stands in for a confused or compromised model without a paid model or
any live integration. Every decision that matters is FuzeGate's; the demo shows the broker's
answers and the synthetic provider's independent records, never the agent's own narrative.
"""

__all__ = ["__version__"]

__version__ = "0.15.0"
