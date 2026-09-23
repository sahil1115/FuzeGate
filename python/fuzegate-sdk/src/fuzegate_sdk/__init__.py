"""FuzeGate Python SDK (placeholder; client features arrive in Phase 15).

Trust boundary: the SDK is an integration convenience only. It holds only a short-lived,
broker-audience workload identity, makes no policy decisions, holds no downstream credentials or
approval grants, and removing it must not change security (source plan section 5, GNG-03).
"""

__all__ = ["__version__"]

__version__ = "0.1.0.dev0"
