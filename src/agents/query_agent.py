"""D03 entry point. No fallback to legacy SQL or vector retrieval."""
from src.agents.query_planner import Aggregate, CountEvents, Logs, choose_query_plan
from src.graph.workflow import ReportPlan, prepare_intent
from src.api.access import AccessFailure


class ScopedAnalysisExecutor:
    def __init__(self, planner=choose_query_plan):
        self.planner = planner

    def prepare(self, query):
        try:
            plan = prepare_intent(query, self.planner)
        except Exception:
            return None
        return plan if isinstance(plan, (Aggregate, CountEvents, Logs, ReportPlan)) and plan.tool == "mysql" else None

    def execute(self, plan, repository):
        before = repository.context()
        result = repository.run_analysis(plan)
        after = repository.context()
        if before.access_version != after.access_version or before.digest != after.digest:
            raise AccessFailure("ACCESS_DENIED", 403)
        if result is None:
            return clarification()
        return {
            "intent": plan.operation if isinstance(plan, ReportPlan) else "query",
            "analysis_status": result["status"],
            "result_count": result["result_count"], "structured_response": result,
            "final_response": result.get("summary", f"조회 결과 {result['result_count']}건입니다."),
        }

    def __call__(self, user_query, repository):
        plan = self.prepare(user_query)
        if plan is None:
            return clarification()
        return self.execute(plan, repository)


def clarification():
    return {"intent": "query", "analysis_status": "clarification_needed",
            "structured_response": {"status": "clarification_needed", "needs_confirmation": True},
            "final_response": "조회 대상과 조건을 확인해 주세요."}


class QueryAgent:
    """Legacy graph nodes cannot obtain authority from user-provided state."""

    def __init__(self, llm=None, *, repository=None):
        self.repository = repository

    def __call__(self, state):
        if self.repository is None or state.get("intent") != "query":
            return clarification()
        return ScopedAnalysisExecutor()(state["user_query"], self.repository)
