"""E02 single-slot, offline llama-server client.

W17 (deferred, documented): on timeout/cancel the HTTP request is
cancelled and the connection closed, but there is no llama-server API to
stop an in-flight generation on the shared server short of terminating
it, which would break the Detector sharing the same -np 1 server. The
server-side generation therefore ends when llama-server notices the
disconnect or finishes; the client slot is released only after the
cancelled request has unwound locally. See ops/llama-server/README.md.
W21 (deferred, documented): separate explain-worker processes each hold
their own client queue; llama-server -np 1 serializes generation across
processes, so cross-process priority is best-effort only.
"""
import asyncio
from dataclasses import dataclass
from enum import IntEnum
import heapq
from ipaddress import ip_address, ip_network
from itertools import count
import math
import re
from threading import Lock
from urllib.parse import urlsplit

import httpx

from src.access.db import local_settings
from src.prompts import PROMPTS


class Priority(IntEnum):
    ALERT = 0
    INTERACTIVE = 10
    BACKGROUND = 20


PRIVATE = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))


def _endpoint(url, allowed):
    # Pin aliases to literal addresses without consulting DNS, including localhost.
    parsed = urlsplit(url)
    if (not url.isascii() or any(ch.isspace() for ch in url) or
            parsed.scheme != "http" or not parsed.hostname or parsed.path not in ("", "/")
            or any(ch in url for ch in "@?#%\\") or parsed.port == 0):
        raise ValueError("Invalid internal endpoint")
    host = parsed.hostname
    if host == "localhost":
        host = "127.0.0.1"
    aliases = {}
    networks = []
    for entry in allowed:
        name, sep, target = entry.partition("=")
        if sep:
            if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9.-]*", name) or name.lower() == "localhost":
                raise ValueError("Invalid internal alias")
            aliases[name.lower()] = str(ip_address(target))
        network = ip_network(target if sep else entry)
        if not any(network.version == net.version and network.subnet_of(net) for net in PRIVATE):
            raise ValueError("Only private networks may be approved")
        networks.append(network)
    address = ip_address(aliases.get(host, host))
    if not address.is_loopback and not any(address in net for net in networks):
        raise ValueError("Destination not approved")
    literal = f"[{address}]" if address.version == 6 else str(address)
    return f"http://{literal}:{parsed.port or 80}"


@dataclass(frozen=True)
class InferenceConfig:
    model_id: str
    base_url: str = "http://127.0.0.1:8080"
    allowed_hosts: tuple[str, ...] = ()
    connect_timeout: float = 1.0
    read_timeout: float = 20.0
    total_timeout: float = 30.0
    max_concurrency: int = 1

    def __post_init__(self):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", self.model_id):
            raise ValueError("One approved model ID required")
        if self.max_concurrency != 1 or not all(math.isfinite(v) and v > 0 for v in
                (self.connect_timeout, self.read_timeout, self.total_timeout)):
            raise ValueError("Invalid inference limits")
        object.__setattr__(self, "base_url", _endpoint(self.base_url, self.allowed_hosts))

    @classmethod
    def from_env(cls):
        cfg = local_settings()
        hosts = cfg.get("WATCHER_LLM_ALLOWED_HOSTS", "").split(",")
        return cls(model_id=cfg.get("WATCHER_LLM_MODEL_ID", ""),
                   base_url=cfg.get("WATCHER_LLM_BASE_URL", cls.base_url),
                   allowed_hosts=tuple(h.strip() for h in hosts if h.strip()),
                   connect_timeout=float(cfg.get("WATCHER_LLM_CONNECT_TIMEOUT", 1)),
                   read_timeout=float(cfg.get("WATCHER_LLM_READ_TIMEOUT", 20)),
                   total_timeout=float(cfg.get("WATCHER_LLM_TOTAL_TIMEOUT", 30)))


_HANGUL = re.compile(r"[\uac00-\ud7a3]")
# Scheme/www/hostname/IP forms only: bare decimals such as a copied
# success_rate (66.7) in the E03 facts JSON are not URLs.
_URL_LIKE = re.compile(
    r"(?i)(?:https?|ftp)://|www\."
    r"|\b[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)*\."
    r"(?:com|net|org|io|kr|co|info|biz|me|dev|app|internal|local|lan)\b"
    r"|\b\d{1,3}(?:\.\d{1,3}){3}\b")


def validate_generation_text(content):
    """W16: Korean output with no URL leak, checked in generate() itself.

    Returns "complete", "empty" (W20: caller substitutes the fixed table),
    or "rejected". The text itself is never echoed in a rejection.
    """
    if not isinstance(content, str) or len(content) > 8192:
        return "rejected"
    if not content.strip():
        return "empty"
    if not _HANGUL.search(content) or _URL_LIKE.search(content):
        return "rejected"
    return "complete"


class InternalLlamaClient:
    """One application instance. Queue time counts against the caller's budget.

    W19: waiters sleep on per-ticket asyncio events woken by the slot
    holder, never on a polling loop. W18: health() takes the same single
    slot (background priority) instead of bypassing it.
    """
    def __init__(self, config, *, transport=None):
        self.config = config
        self.transport = transport
        self._lock = Lock()
        self._tickets = count()
        self._pending = []  # heap of (priority, sequence, event, loop)
        self._active = False

    def _http(self):
        c = self.config
        return httpx.AsyncClient(base_url=c.base_url, transport=self.transport,
            timeout=httpx.Timeout(c.read_timeout, connect=c.connect_timeout),
            trust_env=False, follow_redirects=False)

    def _wake_next_locked(self):
        if self._active or not self._pending:
            return
        _priority, _seq, event, loop = self._pending[0]
        try:
            loop.call_soon_threadsafe(event.set)
        except RuntimeError:
            pass  # waiter's loop is gone; its finally removes the ticket

    async def _acquire(self, priority):
        loop = asyncio.get_running_loop()
        event = asyncio.Event()
        ticket = (Priority(priority), next(self._tickets), event, loop)
        with self._lock:
            heapq.heappush(self._pending, ticket)
            self._wake_next_locked()
        try:
            while True:
                with self._lock:
                    if not self._active and self._pending \
                            and self._pending[0] is ticket:
                        heapq.heappop(self._pending)
                        self._active = True
                        return ticket
                event.clear()
                # Re-check after clearing so a wake racing the clear is
                # not lost: the holder wakes only the heap head, and if
                # we became head+free after clearing, acquire now.
                with self._lock:
                    if not self._active and self._pending \
                            and self._pending[0] is ticket:
                        heapq.heappop(self._pending)
                        self._active = True
                        return ticket
                await event.wait()
        except BaseException:
            with self._lock:
                if ticket in self._pending:
                    self._pending.remove(ticket)
                    heapq.heapify(self._pending)
                self._wake_next_locked()
            raise

    def _release(self):
        with self._lock:
            self._active = False
            self._wake_next_locked()

    async def health(self):
        async def probe():
            await self._acquire(Priority.BACKGROUND)
            try:
                async with self._http() as client:
                    response = await client.get("/health")
                    return (response.status_code == 200
                            and response.json().get("status") == "ok")
            finally:
                self._release()
        try:
            return await asyncio.wait_for(
                probe(), min(2, self.config.total_timeout))
        except Exception:
            return False

    async def _generate(self, prompt, priority, cancel, deadline):
        await self._acquire(priority)
        try:
            if cancel is not None and cancel.is_set():
                return {"status": "cancelled"}
            if asyncio.get_running_loop().time() >= deadline:
                return {"status": "unavailable"}
            async with self._http() as client:
                response = await client.post("/v1/chat/completions", json={
                    "model": self.config.model_id, "max_tokens": 256, "stream": False,
                    "messages": [{"role": "system", "content": PROMPTS["internal"]},
                                 {"role": "user", "content": prompt}]})
                response.raise_for_status()
                body = response.json()
                if body.get("model") != self.config.model_id:
                    raise ValueError("Unapproved response")
                content = body["choices"][0]["message"]["content"]
                verdict = validate_generation_text(content)
                if verdict != "complete":
                    # W20/W16: empty or rejected output is a distinct
                    # outcome; callers substitute the fixed table instead
                    # of retrying or surfacing the text.
                    return {"status": verdict}
                return {"status": "complete", "text": content}
        finally:
            self._release()

    async def generate(self, prompt, *, model_id=None, priority=Priority.INTERACTIVE,
                       cancel=None, timeout=None):
        if model_id is not None and model_id != self.config.model_id:
            raise ValueError("Unapproved model")
        budget = self.config.total_timeout
        if timeout is not None:
            if not math.isfinite(timeout) or timeout <= 0:
                raise ValueError("Invalid timeout")
            budget = min(timeout, budget)
        if cancel is not None and cancel.is_set():
            return {"status": "cancelled"}
        loop = asyncio.get_running_loop()
        deadline = loop.time() + budget
        task = asyncio.create_task(self._generate(prompt, priority, cancel, deadline))
        try:
            while True:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    return {"status": "unavailable"}
                # The queue itself never polls (W19); this short wait only
                # observes a caller-supplied threading cancel token.
                done, _ = await asyncio.wait([task], timeout=min(remaining, 0.01) if cancel else remaining)
                if cancel is not None and cancel.is_set():
                    return {"status": "cancelled"}
                if done and loop.time() <= deadline:
                    return task.result()
        except Exception:
            return {"status": "unavailable"}
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


def router_model():
    """Adapter for the synchronous, local evaluation harness only."""
    from langchain_core.runnables import RunnableLambda
    client = InternalLlamaClient(InferenceConfig.from_env())

    def invoke(prompt):
        result = asyncio.run(client.generate(prompt.to_string()))
        if result["status"] != "complete":
            raise RuntimeError("Inference unavailable")
        return result["text"]

    return RunnableLambda(invoke)
