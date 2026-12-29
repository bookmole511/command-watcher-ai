"""D01 authentication and scoped read endpoints (no LLM or raw SQL route)."""
from __future__ import annotations

from collections import OrderedDict
from threading import Lock
import time

from fastapi import APIRouter, Request, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, SecretStr, ValidationError
from starlette.requests import ClientDisconnect

from src.access.db import configured_engine, local_settings
from src.api.access import AccessFailure, AccessStore
from src.access.repository import ScopedRepository

MAX_LOGIN_BYTES=8192


class LoginRequest(BaseModel):
    username: str=Field(min_length=1,max_length=64)
    password: SecretStr=Field(min_length=1,max_length=1024)


class LoginLimiter:
    """Small bounded per-peer burst limiter; account lockout is persistent."""
    def __init__(self,limit=10,window=60,max_peers=1024):
        self._lock=Lock()
        self._entries=OrderedDict()
        self.limit,self.window,self.max_peers=limit,window,max_peers

    def allow(self,peer):
        now=time.monotonic()
        with self._lock:
            for k,(start,_) in list(self._entries.items()):
                if now-start>=self.window:
                    del self._entries[k]
            entry=self._entries.get(peer)
            if entry is None:
                if len(self._entries)>=self.max_peers:
                    return False
                entry=(now,0)
            start,count=entry
            if count>=self.limit:
                return False
            self._entries[peer]=(start,count+1)
            return True


def store_for(request: Request) -> AccessStore:
    with request.app.state.access_lock:
        if request.app.state.access_store is None:
            try:
                cfg=local_settings()
                request.app.state.access_store=AccessStore(configured_engine(),
                    session_seconds=int(cfg.get("WATCHER_SESSION_SECONDS","28800")))
            except Exception:
                raise AccessFailure("ACCESS_STORE_UNAVAILABLE",503) from None
        return request.app.state.access_store


def principal_for(request: Request):
    # No identity headers, body claims or client-selected role are trusted.
    authorization=request.headers.get("authorization","")
    pieces=authorization.split()
    if len(pieces)!=2 or pieces[0].lower()!="bearer" or len(pieces[1])>128:
        # If the store is configured, record missing credentials without revealing DB state.
        try:
            store_for(request).audit_denial(operation="session.check",reason="missing_credentials",
                                             request_id=request.state.request_id)
        except Exception:
            pass
        raise AccessFailure("AUTH_REQUIRED",401)
    try:
        store=store_for(request)
        identity=store.authenticate(pieces[1],request.state.request_id)
        return store,identity
    except AccessFailure:
        raise
    except Exception:
        raise AccessFailure("ACCESS_STORE_UNAVAILABLE",503) from None


def repository_for(request):
    store,identity=principal_for(request)
    return ScopedRepository(store,identity,request.state.request_id)


async def login_body(request):
    data=bytearray()
    declared=request.headers.get("content-length")
    if declared is not None:
        try:
            n=int(declared)
            if n<0: raise ValueError
        except ValueError:
            raise AccessFailure("INVALID_REQUEST",422) from None
        if n>MAX_LOGIN_BYTES:
            raise AccessFailure("REQUEST_TOO_LARGE",413)
    try:
        async for chunk in request.stream():
            if len(data)+len(chunk)>MAX_LOGIN_BYTES:
                raise AccessFailure("REQUEST_TOO_LARGE",413)
            data.extend(chunk)
        return LoginRequest.model_validate_json(bytes(data))
    except (ValidationError,UnicodeError,ClientDisconnect,ValueError):
        raise AccessFailure("INVALID_REQUEST",422) from None


def create_access_router():
    from starlette.concurrency import run_in_threadpool
    router=APIRouter(prefix="/api/v2",tags=["access"])

    @router.post("/auth/login")
    async def login(request: Request):
        # Do not trust forwarded addresses; this is the transport peer.
        peer=request.client.host if request.client else "unknown"
        if not request.app.state.login_limiter.allow(peer):
            try:
                await run_in_threadpool(lambda: store_for(request).audit_denial(
                    operation="login",reason="rate_limited",request_id=request.state.request_id))
            except Exception:
                pass
            raise AccessFailure("RATE_LIMITED",429)
        body=await login_body(request)
        try:
            token=await run_in_threadpool(lambda:store_for(request).login(
                body.username,body.password.get_secret_value(),request.state.request_id))
        except AccessFailure:
            raise
        except Exception:
            raise AccessFailure("ACCESS_STORE_UNAVAILABLE",503) from None
        if token is None:
            raise AccessFailure("AUTH_REQUIRED",401)
        return {"access_token":token,"token_type":"bearer"}

    @router.post("/auth/logout")
    def logout(request: Request):
        store,identity=principal_for(request)
        try:
            store.logout(identity,request.state.request_id)
        except Exception:
            raise AccessFailure("ACCESS_STORE_UNAVAILABLE",503) from None
        return {"success":True}

    @router.get("/auth/me")
    def me(request: Request):
        store,identity=principal_for(request)
        ctx=store.current(identity,request.state.request_id)
        from src.api.access import READ_ROLES
        return {"user_id":ctx.user_id,"username":ctx.username,"roles":sorted(ctx.roles),
                "scopes": sorted({g.scope_id for g in ctx.grants if g.role in READ_ROLES})}

    @router.get("/events/summary")
    def summary(request: Request,scope_id:str|None=Query(default=None,max_length=128),
                host_id:str|None=Query(default=None,max_length=128),
                actor_id:str|None=Query(default=None,max_length=128)):
        return repository_for(request).summary(scope_id=scope_id,host_id=host_id,actor_id=actor_id)

    @router.get("/events")
    def event_list(request: Request,scope_id:str|None=Query(default=None,max_length=128),
                   host_id:str|None=Query(default=None,max_length=128),
                   actor_id:str|None=Query(default=None,max_length=128),limit:int=Query(default=50,ge=1,le=200)):
        return {"items":repository_for(request).list_events(scope_id=scope_id,host_id=host_id,
                                                           actor_id=actor_id,limit=limit)}

    @router.get("/events/{event_id}")
    def event_detail(request: Request,event_id:str,scope_id:str|None=Query(default=None,max_length=128)):
        if len(event_id)>128:
            # Authenticate before answering; malformed/out-of-scope look identical.
            principal_for(request)
            raise AccessFailure("OBJECT_NOT_FOUND",404)
        return repository_for(request).detail(event_id,scope_id=scope_id)

    @router.get("/analyses/{analysis_id}")
    def analysis_detail(request: Request,analysis_id:str):
        from src.api.contracts import sanitize_public_payload
        return sanitize_public_payload(repository_for(request).get_analysis(analysis_id))

    return router
