"""Legacy tool name retained for callers without D01 scope. Never train on requests."""
from langchain_core.tools import tool


@tool
def anomaly_detection_tool(user_name: str | None = None, days: int = 30) -> dict:
    """Use the authenticated /api/v2/users/changes report for C05 results."""
    return {"success": False, "error_code": "WORKFLOW_UNAVAILABLE"}
