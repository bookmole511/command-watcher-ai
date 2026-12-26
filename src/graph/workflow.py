"""One-shot intent dispatch. Authority comes only from a bound repository."""
import re
from datetime import datetime, timedelta, timezone
from typing import Literal

from src.agents.query_planner import Logs, QueryPlan


class ReportPlan(QueryPlan):
    operation: Literal["compliance", "recommendation"]


AUDIT = re.compile(r"컴플라이언스|감사|준수|규정\s*위반|\bcompliance\b", re.I)
RECOMMEND = re.compile(r"추천|\brecommendations?\b", re.I)


def prepare_intent(query, planner):
    audit, recommend = AUDIT.search(query), RECOMMEND.search(query)
    if not audit and not recommend:
        return planner(query)
    if audit and recommend:
        return None
    rest = (AUDIT if audit else RECOMMEND).sub(" ", query)
    rest = re.sub(r"보고서|점검|명령어?|할 효율적인|패턴|알려줘|해줘|리포트|report", " ", rest)
    filters = planner(rest.strip() + " 로그")
    if not isinstance(filters, Logs) or any((filters.command_contains, filters.outcome,
            filters.exit_code is not None, filters.limit != 20)):
        return None
    end = filters.end or datetime.now(timezone.utc)
    start = filters.start or end - timedelta(days=30)
    return ReportPlan(operation="compliance" if audit else "recommendation",
                      user_name=filters.user_name, host_id=filters.host_id,
                      start=start, end=end, days=(end - start).days)


class CommandWatcherWorkflow:
    def __init__(self, llm=None, tools=None, prompts=None, *, repository=None):
        self.repository = repository

    def invoke(self, user_query, thread_id=None):
        from src.agents.query_agent import ScopedAnalysisExecutor, clarification
        if self.repository is None:
            return clarification()
        self.repository.context()
        return ScopedAnalysisExecutor()(user_query, self.repository)
