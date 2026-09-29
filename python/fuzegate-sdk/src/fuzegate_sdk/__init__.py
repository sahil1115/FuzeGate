"""FuzeGate Python agent SDK (Phase 15 local prototype; ADR-0021, docs/sdk.md).

Trust boundary: the SDK is an integration convenience only. It holds only a short-lived,
broker-audience workload identity, makes no policy decisions, holds no downstream credentials or
approval grants, and removing it must not change security (source plan section 5, GNG-03).

Importing the package does nothing. The client lives in submodules:
``fuzegate_sdk.client.BrokerClient``, ``fuzegate_sdk.proposals`` (request builders),
``fuzegate_sdk.tasks.TaskHandle``, ``fuzegate_sdk.models`` and ``fuzegate_sdk.errors``.
"""

__all__ = ["__version__"]

__version__ = "0.1.0.dev0"
