"""FuzeGate customer-runnable black-box bypass harness (Phase 16).

The harness runs only against an explicitly scoped, disposable, synthetic deployment named by a
scope manifest, and uses the protected system's own records as its outcome oracle. It is
verification tooling, never an authorization component: Java services remain authoritative, the
attacker process holds only an agent identity, and trusted fixture setup is a separate, declared
operator port.
"""

__all__ = ["__version__"]

__version__ = "0.1.0.dev0"
