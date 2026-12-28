"""Deterministic D03 grammar. Only validated plans can reach the repository."""
from datetime import datetime, timedelta, timezone
import re
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

MYSQL_TOOL = "mysql"
CHROMA_TOOL = "chroma"
CHROMA_STATS_TOOL = "chroma_stats"


COMMAND_HINTS = [
    "sudo",
    "rm -rf",
    "pip install torch",
    "docker ps",
    "cat /var/log/auth.log",
    "ps aux | grep python",
    "python train.py",
    "python inference.py",
    "cp model.pth /backup/",
    "ls -la",
    "free -h",
    "df -h",
    "htop",
    "top",
]


class QueryPlan(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    tool: Literal["mysql", "chroma", "chroma_stats", "none"] = MYSQL_TOOL
    reason: str = "structured"
    user_name: str | None = Field(None, max_length=128)
    command_contains: str | None = Field(None, max_length=256)
    host_id: str | None = Field(None, max_length=128)
    start: AwareDatetime | None = None
    end: AwareDatetime | None = None
    days: int | None = None
    outcome: Literal["success", "failure", "unknown"] | None = None
    exit_code: int | None = Field(None, ge=-2147483648, le=2147483647)
    limit: int = Field(20, ge=1, le=200)

    @model_validator(mode="after")
    def validate_filters(self):
        if (self.start is None) != (self.end is None) or (self.start and self.start >= self.end):
            raise ValueError("invalid interval")
        if self.outcome and self.exit_code is not None:
            raise ValueError("conflicting outcomes")
        if self.command_contains is not None and not self.command_contains.strip():
            raise ValueError("empty command")
        return self

    @property
    def params(self):
        return self.model_dump(exclude_none=True) | {"include_users": self.tool == CHROMA_STATS_TOOL}

    @property
    def sql(self):
        """Legacy offline harness labels only. Never a statement or API field."""
        if self.tool != MYSQL_TOOL:
            return None
        labels = {
            "count_events": "COUNT(*)",
            "user_count": "COUNT(DISTINCT user_name)",
            "user_list": "GROUP BY user_name",
            "command_count_by_user": "GROUP BY user_name | ORDER BY command_count DESC",
            "failed_count_by_user": "GROUP BY user_name | ORDER BY failed_count DESC",
            "command_frequency": "GROUP BY command | ORDER BY command_count DESC",
            "client_ip_frequency": "GROUP BY client_ip | ORDER BY access_count DESC",
            "host_frequency": "GROUP BY host_id",
            "list_logs": "ORDER BY timestamp DESC",
        }
        # Offline checks compare expression labels. SQLAlchemy formats literals,
        # and the runtime executor never reads this compatibility property.
        from sqlalchemy import column

        predicates = []
        if self.outcome == "failure":
            predicates.append(column("exit_code") != 0)
        if self.user_name:
            predicates.append(column("user_name") == self.user_name)
        if self.command_contains in COMMAND_HINTS:
            predicates.append(column("command").like(f"%{self.command_contains}%"))
        labels_for_filters = [str(expr.compile(compile_kwargs={"literal_binds": True}))
                              for expr in predicates]
        return " | ".join([labels[self.operation], *labels_for_filters])


class CountEvents(QueryPlan):
    operation: Literal["count_events"] = "count_events"
    limit: Literal[1] = 1


class Logs(QueryPlan):
    operation: Literal["list_logs"] = "list_logs"


class Aggregate(QueryPlan):
    operation: Literal["command_count_by_user", "failed_count_by_user", "command_frequency",
                       "host_frequency", "client_ip_frequency", "user_list", "user_count"]
    limit: int = Field(10, ge=1, le=200)


class Stopped(QueryPlan):
    operation: Literal["clarification_needed", "semantic_search", "chroma_user_count",
                       "chroma_user_list", "unsupported"] = "clarification_needed"
    tool: Literal["none", "chroma", "chroma_stats"] = "none"
    reason: str = "needs_confirmation"


def choose_query_plan(query: str, *, now=None) -> QueryPlan:
    try:
        return _parse(" ".join(query.split()), now or datetime.now(timezone.utc))
    except (ValueError, OverflowError, TypeError, AttributeError):
        return Stopped()


def _parse(q, now):
    if not q or len(q) > 8192 or re.search(r"\bTOP\b(?!\s*\d)", q):
        return Stopped()
    if re.search(r"chroma", q, re.I):
        op = "chroma_user_list" if "목록" in q else "chroma_user_count"
        return Stopped(tool=CHROMA_STATS_TOOL, operation=op)
    if re.search("비슷|유사|맥락|의미|패턴", q):
        return Stopped(tool=CHROMA_TOOL, operation="semantic_search")

    rest = q
    fields = {}

    def take(pattern):
        nonlocal rest
        matches = list(re.finditer(pattern, rest, re.I))
        if len(matches) > 1:
            raise ValueError("ambiguous")
        if matches:
            match = matches[0]
            rest = rest[:match.start()] + " " + rest[match.end():]
            return match
        return None

    # Consume quoted command text before interpreting dates or user names.
    quoted = take(r"""["']([^"']+)["']""")
    if quoted:
        if not quoted[1].strip():
            return Stopped()
        fields["command_contains"] = quoted[1]

    # UTC half-open intervals. Explicit final calendar date is inclusive.
    now = now.astimezone(timezone.utc)
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    period = take(r"어제|오늘|(?:최근|지난)\s*(\d{1,5})\s*일간?|"
                  r"(\d{4}-\d\d-\d\d)(?:\s*(?:~|부터|to|–|-)\s*(\d{4}-\d\d-\d\d)(?:까지)?)?")
    if period:
        if period[1]:
            days = int(period[1])
            fields["days"] = days
            start, end = now - timedelta(days=days), now
        elif period[2]:
            start = datetime.fromisoformat(period[2]).replace(tzinfo=timezone.utc)
            end = datetime.fromisoformat(period[3] or period[2]).replace(tzinfo=timezone.utc) + timedelta(days=1)
        else:
            start = midnight - timedelta(days=int(period[0] == "어제"))
            end = start + timedelta(days=1)
        if end <= start or start.year < 1000:
            return Stopped()
        fields.update(start=start, end=end)

    top = take(r"(?<!\w)(?:top|상위)\s*(\d+)(?:개|건)?")
    if top:
        fields["limit"] = int(top[1])
    status = take(r"(?:exit[ _]?code|종료\s*코드)\s*(?:is\s+null|!=\s*0|==?\s*[+-]?\d+|[+-]?\d+|미상|알\s*수\s*없음)"
                  r"|미상(?:인)?(?:\s*종료\s*코드)?|실패(?:한)?|성공(?:한)?")
    if status:
        value = status[0].lower()
        if "실패" in value or "!=" in value:
            fields["outcome"] = "failure"
        elif "성공" in value:
            fields["outcome"] = "success"
        elif number := re.search(r"[+-]?\d+$", value):
            fields["exit_code"] = int(number[0])
        else:
            fields["outcome"] = "unknown"

    group = take(r"(사용자|계정|명령어?|호스트|ip|아이피)\s*별")
    host = take(r"(?:host|호스트)\s*[:=]\s*([a-z0-9_.-]+)")
    if host:
        fields["host_id"] = host[1]
    command = take(r"(?<![a-z0-9_])(?:"
                   + "|".join(map(re.escape, COMMAND_HINTS)) + r")(?![a-z0-9_])")
    if command:
        if quoted:
            return Stopped()
        fields["command_contains"] = command[0]
    explicit_user = take(r"(?:사용자|계정|user)\s*[:=]\s*([a-z0-9_.-]+)")
    if explicit_user:
        fields["user_name"] = explicit_user[1]
    user = take(r"(?<![a-z0-9_.-])(?:사용자\s*[:=]?\s*|계정\s*[:=]?\s*)?"
                r"(admin|user[a-z0-9_.-]+|[a-z][a-z_.-]*\d+[a-z0-9_.-]*)(?![a-z0-9_.-])")
    if user:
        if explicit_user:
            return Stopped()
        fields["user_name"] = user[1]

    total = take(r"몇\s*(?:번|건)(?:이야|인가요)?|건수|총\s*횟수")
    count = re.search(r"사용자\s*수|몇\s*명", rest)
    users = re.search(r"사용자\s*목록", rest)
    ranking = top or re.search("가장|상위|많이|많은|빈도|횟수|통계|집계", rest)
    ip = re.search(r"\bip|아이피", rest, re.I)
    people = re.search("누구|사람|사용자는", rest)
    # Only grammar words and particles can remain. No fallback broad query.
    residue = re.sub(
        r"사용자|명령어?|로그|기록|내역|이력|목록|확인|검색|조회|전체|최근순|최신순|"
        r"클라이언트|접속한|아이피|IP|사용한|사용된|실행한|실행|사용|가장|많이|많은|"
        r"상위|횟수|빈도|통계|집계|건수|사람|누구야?|누가|뭐야|알려줘|보여줘|찾아줘|"
        r"해주세요|해줘|해|몇 명|수|에게|에서|으로|부터는|했던|했어|한|된|인|"
        r"[이가은는을를의에로야만좀\s?!.]", "", rest, flags=re.I)
    if re.search("최신순|최근순", rest) and (group or ranking or users or count or total):
        return Stopped()
    if residue or (count and (group or ranking)) or (group and ip):
        return Stopped()
    if (total or count) and not (fields or re.search("사용자|로그|명령|이력|내역", rest)):
        return Stopped()
    if total and not group:
        if ranking or count or ip or users:
            return Stopped()
        return CountEvents(**fields)
    if count:
        op = "user_count"
    elif group:
        op = {"사용자": "command_count_by_user", "계정": "command_count_by_user",
              "호스트": "host_frequency", "ip": "client_ip_frequency",
              "아이피": "client_ip_frequency", "명령": "command_frequency",
              "명령어": "command_frequency"}[group[1].lower()]
    elif users and not ranking:
        op = "user_list"
    elif ip:
        op = "client_ip_frequency"
    elif ranking and (people or (command or quoted) and not re.search("명령", rest)):
        op = "command_count_by_user"
    elif ranking and not fields and not re.search("로그|명령|이력|내역", rest):
        return Stopped()
    elif ranking:
        op = "command_frequency"
    elif fields or re.search("로그|명령|이력|내역", rest):
        # A bare period ("어제") means that period's logs, like "어제 로그".
        return Logs(**fields)
    else:
        return Stopped()
    if op == "command_count_by_user" and fields.get("outcome") == "failure":
        op = "failed_count_by_user"
    return Aggregate(operation=op, **fields)
