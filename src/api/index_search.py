"""E01. Trust only freshly authorized relational records, never vector payloads."""
from datetime import timezone
from threading import Lock

from fastapi import Request
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select, tuple_

from src.access.index_worker import recorded
from src.access.repository import ScopedRepository, event_predicate
from src.access.schema import events, index_deletions
from src.api.access import AccessFailure, READ_ROLES
from src.api.access_router import principal_for
from src.api.contracts import sanitize_public_payload
from src.tools.chroma_retriever import document, open_index


class Search(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    query: str = Field(min_length=1, max_length=1024)
    scope_id: str | None = Field(None, min_length=1, max_length=128)
    start: AwareDatetime | None = None
    end: AwareDatetime | None = None
    top_k: int = Field(6, ge=1, le=50)

    @model_validator(mode="after")
    def interval(self):
        if self.start and self.end and self.start >= self.end:
            raise ValueError("Invalid interval")
        return self


class SearchRepository(ScopedRepository):
    def _allowed(self, conn, ctx, body, candidates):
        e = events.c
        stmt = select(e.scope_id, e.host_id, e.actor_id, e.event_id, e.occurred_at,
                      e.command_redacted).where(
            event_predicate(ctx), ~recorded(index_deletions),
            tuple_(e.scope_id, e.event_id).in_(list(candidates)))
        if body.scope_id:
            stmt = stmt.where(e.scope_id == body.scope_id)
        if body.start:
            stmt = stmt.where(e.occurred_at >= body.start.astimezone(timezone.utc).replace(tzinfo=None))
        if body.end:
            stmt = stmt.where(e.occurred_at < body.end.astimezone(timezone.utc).replace(tzinfo=None))
        return {(r.scope_id, r.event_id): document(r) for r in conn.execute(stmt)}

    def allowed_keys(self, body, candidates):
        """SQL reauthorization verdicts for candidate backfill (Dot #63).

        Only the allowed (scope_id, event_id) pairs are returned; the
        final items are still built by authorized() below, which
        re-checks every pair again before anything is exposed.
        """
        return self._run("investigations.search",
                         lambda conn, ctx: set(self._allowed(conn, ctx, body, candidates)))

    def authorized(self, body, candidates):
        def read(conn, ctx):
            allowed = self._allowed(conn, ctx, body, candidates)
            if not allowed:
                return []
            e = events.c
            names = {(r.scope_id, r.event_id): r.actor_name for r in conn.execute(
                select(e.scope_id, e.event_id, e.actor_name).where(
                    event_predicate(ctx), ~recorded(index_deletions),
                    tuple_(e.scope_id, e.event_id).in_(list(allowed))))}
            return [dict(user_name=names[key], content=allowed[key][0], metadata=allowed[key][1], similarity_score=score)
                    for key, score in candidates.items() if key in allowed and key in names][:body.top_k]
        return self._run("investigations.search", read)


def install_search(app, index):
    lock = Lock()
    app.state.investigation_index = index

    @app.post("/api/v2/investigations/search")
    def search(body: Search, request: Request):
        try:
            store, identity = principal_for(request)
            repo = SearchRepository(store, identity, request.state.request_id)
            before = repo.context()
            scopes = {g.scope_id for g in before.grants if g.role in READ_ROLES}
            if body.scope_id:
                if body.scope_id not in scopes:
                    raise AccessFailure("ACCESS_DENIED", 403)
                scopes = {body.scope_id}
            with lock:
                if app.state.investigation_index is None:
                    app.state.investigation_index = open_index()
                adapter = app.state.investigation_index
            # Dot #63: let the index backfill with reauthorized
            # candidates instead of trimming to top_k before the SQL
            # check, which let unauthorized hits crowd out results.
            candidates = adapter.candidates(
                body.query, scopes, body.start, body.end, body.top_k,
                authorize=lambda cands: repo.allowed_keys(body, cands))
            items = repo.authorized(body, candidates)
            after = repo.context()
            if (before.access_version, before.digest) != (after.access_version, after.digest):
                raise AccessFailure("ACCESS_DENIED", 403)
            return dict(status="complete" if items else "empty", result_count=len(items),
                        items=sanitize_public_payload(items))
        except AccessFailure:
            raise
        except Exception:
            raise AccessFailure("WORKFLOW_UNAVAILABLE", 503) from None
