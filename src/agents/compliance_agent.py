"""Presentation only. Scoped queries live in access.query_execution."""
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class ComplianceViolation(BaseModel):
    rule_id: str
    rule_name: str
    severity: str
    category: str
    command: str
    user_name: str
    timestamp: str
    count: int = 1
    details: Optional[str] = None
    event_id: str | None = None
    rule_hit_id: str | None = None
    scope_id: str | None = None


class ComplianceResult(BaseModel):
    """컴플라이언스 감사 전체 결과"""
    compliance_score: Optional[float] = Field(
        default=None, ge=0, le=100, description="0~100점 (높을수록 준수). 판정 불가면 null"
    )
    analysis_status: str = "complete"
    score: float | None = None
    total_events: int | None = None
    quarantined_events: int | None = None
    matched_events: int | None = None
    rule_hit_count: int | None = None
    highest_severity: str | None = None
    summary_stats: dict | None = None
    collection: dict | None = None
    incomplete_sources: list[str] = Field(default_factory=list)
    total_violations: int | None
    severity_breakdown: Dict[str, int] | None = Field(default_factory=dict)
    violations: List[ComplianceViolation] | None = Field(default_factory=list)
    top_violating_users: List[Dict[str, Any]] | None = Field(default_factory=list)
    summary: str
    recommendations: List[str] = Field(default_factory=list)
    report_markdown: str = ""
    analysis_period_days: int = 30
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


def compliance_report(plan, stats, hits, collection):
    missing = [key for key, value in (("events", stats), ("rule_hits", hits),
               ("collection", collection)) if value is None]
    if collection and collection["gap"]:
        missing.append("collection_gap")
    total = stats["total_events"] if stats is not None else None
    status = "unavailable" if missing else "complete" if total else "empty"
    matched = len({(h.scope_id, h.event_id) for h in hits}) if hits is not None else None
    score = round(100 * (total - matched) / total, 2) if status == "complete" else None
    summary = ("필수 자료 불완전으로 판정 불가" if missing else
               "기간 내 이벤트 없음" if not total else
               f"전체 {total}건 중 {matched}건에 규칙 {len(hits)}회 적중")
    report = dict(compliance_score=score, score=score, analysis_status=status,
                  total_events=total, matched_events=matched, summary=summary,
                  quarantined_events=(stats.get("quarantined_events")
                                      if stats is not None else None),
                  analysis_period_days=plan.days, report_markdown="## 감사 결과\n" + summary,
                  timestamp=datetime.now(timezone.utc).isoformat(), summary_stats=stats,
                  incomplete_sources=missing, collection=collection, recommendations=[],
                  total_violations=None, rule_hit_count=None, severity_breakdown=None,
                  violations=None, top_violating_users=None, highest_severity=None)
    if hits is not None:
        severity = Counter(h.severity for h in hits)
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        users = Counter(h.actor_name for h in hits)
        report.update(
            total_violations=len(hits), rule_hit_count=len(hits),
            highest_severity=max(severity, key=lambda s: rank.get(s.lower(), 0), default=None),
            severity_breakdown=dict(severity),
            violations=[dict(rule_id=h.rule_id, rule_name=h.rule_id, severity=h.severity,
                             category="detector", command="[redacted]", user_name=h.actor_name,
                             timestamp=h.occurred_at.replace(tzinfo=timezone.utc).isoformat(),
                             count=1, details=None, event_id=h.event_id, scope_id=h.scope_id,
                             rule_hit_id=h.rule_hit_id) for h in hits],
            top_violating_users=[dict(user_name=user, count=n) for user, n in users.most_common(10)],
            recommendations=["적중 이벤트의 근거를 검토하세요."] if hits else [])
    return dict(operation=plan.operation, status=status, result_count=total, score=score,
                summary=summary, compliance=ComplianceResult(**report).model_dump())


class ComplianceAgent:
    """Offline A03 adapter for already aggregated, injected results. No SQL."""
    def __init__(self, llm=None, mysql_tool=None):
        self.provider = mysql_tool

    def __call__(self, state):
        score, status = None, "unavailable"
        try:
            parts = [self.provider.invoke({"operation": op})
                     for op in ("violations", "failures", "totals")]
            if all(p.get("success") is True and isinstance(p.get("data"), list) for p in parts):
                total = sum(r["total_commands"] for r in parts[2]["data"])
                status = "complete" if total else "empty"
                if total:
                    score = max(0, 100 * (1 - len(parts[0]["data"]) / total))
        except Exception:
            pass
        return {"analysis_status": status, "structured_response": {
            "compliance": {"compliance_score": score, "analysis_status": status}}}
