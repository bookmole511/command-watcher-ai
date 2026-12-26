"""Only closed, reproducible claims may cross the model boundary."""
import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Facts(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)
    analysis_id: str
    result_count: int = Field(ge=0)
    status: Literal["complete", "empty"]
    event_ids: list[str] = Field(default_factory=list)
    success_rate: float | None = Field(None, ge=0, le=100)
    rule_hit_count: int | None = Field(None, ge=0)
    severity: Literal["Critical", "High", "Medium", "Low"] | None = None

    def sentences(self):
        n = self.result_count
        choices = [f"조회 결과는 {n}건입니다.", f"조회 결과가 {n}건입니다."]
        if n <= 10:
            word = "영 한 두 세 네 다섯 여섯 일곱 여덟 아홉 열".split()[n]
            choices.append(f"조회 결과는 {word} 건입니다.")
        if self.success_rate is not None:
            choices.append(f"성공률은 {self.success_rate:.1f}%입니다.")
        if self.rule_hit_count is not None:
            choices.append(f"규칙 적중은 {self.rule_hit_count}건입니다.")
        return choices

    def prompt(self):
        return ("근거 JSON을 그대로 복사하고 text 필드에 허용 문장 하나를 추가하세요. "
                "JSON 객체 하나만 반환하세요. 근거 " + self.model_dump_json(exclude_none=True)
                + " 허용 문장 " + json.dumps(self.sentences(), ensure_ascii=False))

    def report(self):
        return {"title": "분석 결과", "columns": ["항목", "값"],
                "rows": [[k, v] for k, v in self.model_dump(exclude_none=True).items()]}


class Explanation(Facts):
    text: str = Field(max_length=256)


def unique_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate field")
    return obj


def verify(raw, facts):
    # E02 plain sentences are accepted only by exact, count-specific match.
    try:
        if not isinstance(raw, str) or len(raw) > 8192:
            return None
        data = (dict(facts.model_dump(), text=raw) if raw in facts.sentences()
                else json.loads(raw, object_pairs_hook=unique_fields))
        item = Explanation.model_validate(data)
        if item.model_dump(exclude={"text"}) == facts.model_dump() and item.text in facts.sentences():
            return item.text
    except (ValueError, RecursionError, OverflowError):
        pass
    return None
