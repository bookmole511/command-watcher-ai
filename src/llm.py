"""E02 single-slot, offline llama-server client."""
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


class InternalLlamaClient:
    """One application instance. Queue time counts against the caller's budget."""
    def __init__(self, config, *, transport=None):
        self.config = config
        self.transport = transport
        self._lock = Lock()
        self._tickets = count()
        self._pending = []
        self._active = False

    def _http(self):
        c = self.config
        return httpx.AsyncClient(base_url=c.base_url, transport=self.transport,
            timeout=httpx.Timeout(c.read_timeout, connect=c.connect_timeout),
            trust_env=False, follow_redirects=False)

    async def health(self):
        async def probe():
            async with self._http() as client:
                response = await client.get("/health")
                return response.status_code == 200 and response.json().get("status") == "ok"
        try:
            return await asyncio.wait_for(probe(), min(2, self.config.total_timeout))
        except Exception:
            return False

    async def _generate(self, prompt, priority, cancel, deadline):
        with self._lock:
            ticket = (Priority(priority), next(self._tickets))
            heapq.heappush(self._pending, ticket)
        acquired = False
        try:
            while True:
                with self._lock:
                    if not self._active and self._pending[0] == ticket:
                        heapq.heappop(self._pending)
                        self._active = acquired = True
                        break
                await asyncio.sleep(0.01)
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
                if not isinstance(content, str) or not content.strip() or len(content) > 8192:
                    raise ValueError("Invalid generation")
                return {"status": "complete", "text": content}
        finally:
            with self._lock:
                if acquired:
                    self._active = False
                else:
                    self._pending.remove(ticket)
                    heapq.heapify(self._pending)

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
