"""Keep D03 and the API independent of the optional LLM/vector stack."""
from importlib import import_module

_MODULES = {
    "RouterAgent": "router", "AnomalyAgent": "anomaly_agent",
    "QueryAgent": "query_agent", "RecommendationAgent": "recommendation_agent",
    "ComplianceAgent": "compliance_agent", "IncidentAgent": "incident_agent",
}
__all__ = list(_MODULES)


def __getattr__(name):
    if name not in _MODULES:
        raise AttributeError(name)
    return getattr(import_module(f".{_MODULES[name]}", __name__), name)
