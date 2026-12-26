"""Presentation only. Scoped queries live in access.query_execution."""
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class RecommendationResult(BaseModel):
    """추천 결과의 구조화된 표현 (디버깅/추후 API 확장용)"""
    target_user: Optional[str] = Field(None, description="추천 대상 사용자 (없으면 전체 분석)")
    days: int = Field(30, description="분석 대상 기간(일)")
    focus_areas: List[str] = Field(default_factory=list, description="쿼리에서 감지된 관심 영역 (docker, python 등)")
    user_top_commands: List[Dict[str, Any]] = Field(default_factory=list)
    user_recent_sequence: List[Dict[str, Any]] = Field(default_factory=list, description="사용자의 실제 최근 명령 시퀀스 샘플")
    global_top_reliable: List[Dict[str, Any]] = Field(default_factory=list, description="전체적으로 성공률 높은 인기 명령어")
    failure_patterns: List[Dict[str, Any]] = Field(default_factory=list)
    summary_stats: Dict[str, Any] = Field(default_factory=dict)
    data_quality: str = "ok"
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


# Only reviewed read-only commands can be surfaced. Never replay arguments.
CATALOG = ("pwd", "ls", "id", "whoami", "date", "uname", "df", "du")


def recommendation_report(plan, stats, commands, recent, reliable):
    status = "complete" if stats["total_events"] else "empty"
    stats.update(user_command_types=len(commands), recent_commands_count=len(recent),
                 has_personal_data=bool(plan.user_name and commands))
    report = RecommendationResult(
        target_user=plan.user_name, days=plan.days, user_top_commands=commands,
        user_recent_sequence=recent, global_top_reliable=reliable,
        failure_patterns=[item for item in commands if item["failure_count"]],
        summary_stats=stats, data_quality="ok" if stats["known"] else "sparse")
    rate = stats["success_rate_display"] or "판정 불가"
    return dict(operation=plan.operation, status=status, result_count=stats["total_events"],
                summary=f"성공률 {rate}, 미상 {stats['unknown']}건",
                recommendation=report.model_dump())


class RecommendationAgent:
    def __init__(self, llm=None, *, repository=None):
        self.repository = repository

    def __call__(self, state):
        from src.agents.query_agent import ScopedAnalysisExecutor, clarification
        executor = ScopedAnalysisExecutor()
        plan = executor.prepare(state["user_query"])
        if self.repository is None or not plan or plan.operation != "recommendation":
            return clarification()
        return executor.execute(plan, self.repository)
