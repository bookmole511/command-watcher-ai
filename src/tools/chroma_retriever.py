"""E01 investigation-only adapter. Candidate metadata is never an authorization."""
from datetime import timezone
from hashlib import blake2b
from math import isfinite, sqrt
import os
from pathlib import Path
import re
from threading import Lock
from typing import Protocol

COLLECTION = "investigation_events"
DIRECTORY = Path(__file__).resolve().parents[2] / "data" / "investigation_index"
# W11: candidates below this cosine similarity are not results at all.
# Operators tune it in the project-local .env; invalid values fail closed.
MIN_SIMILARITY_ENV = "WATCHER_INDEX_MIN_SIMILARITY"
DEFAULT_MIN_SIMILARITY = 0.05
# Dot #61: exact-fallback scan bounds. Page through the filtered set
# and fail closed (unavailable) rather than loading it all at once or
# silently truncating when the cap is exceeded.
EXACT_PAGE_SIZE = 512
EXACT_SCAN_CAP = 20000


def configured_min_similarity(value=None):
    if value is None:
        raw = os.getenv(MIN_SIMILARITY_ENV)
        if raw is None or not raw.strip():
            return DEFAULT_MIN_SIMILARITY
        value = float(raw)
    value = float(value)
    if not isfinite(value) or not -1.0 <= value <= 1.0:
        raise ValueError("Invalid minimum similarity")
    return value
# Only approved executable names. Arguments, raw text and paths never enter Chroma.
CONCEPTS = {
    "삭제 제거 delete remove": "rm rmdir unlink shred",
    "파일 복사 이동 copy move": "cp mv rsync scp",
    "권한 변경 permission": "chmod chown sudo su",
    "접속 원격 login": "ssh telnet login",
    "설치 패키지 install": "pip apt npm yum dnf",
    "다운로드 전송 download": "curl wget ftp",
    "목록 조회 파일 list": "ls find cat grep head tail pwd",
    "프로세스 process": "ps top kill systemctl",
    "네트워크 network": "ip netstat ping ss",
    "개발 실행 run": "python python3 java docker git bash sh",
}
LABELS = {cmd: label for label, commands in CONCEPTS.items() for cmd in commands.split()}


class Embedder(Protocol):
    def embed_query(self, text: str) -> list[float]: ...


class LocalEmbedder:
    """Small offline concept and token features. No learned dependencies."""
    def embed_query(self, text):
        vector = [0.0] * 512
        for word in re.findall(r"\w+", text.lower()) or ["unknown"]:
            for token in [word, *LABELS.get(word, "").split()]:
                bucket = int.from_bytes(blake2b(token.encode(), digest_size=2).digest(), "big")
                vector[bucket % len(vector)] += 1
        norm = sqrt(sum(x*x for x in vector))
        return [x / norm for x in vector]


def document_id(scope, event):
    return f"log_{len(scope)}_{scope}_{event}"


def document(row):
    command = row.command_redacted
    content = command if command in LABELS else "[redacted]"
    metadata = dict(scope_id=row.scope_id, event_id=row.event_id, host_id=row.host_id,
                    actor_id=row.actor_id, occurred_at_ts=row.occurred_at.replace(
                        tzinfo=timezone.utc).timestamp())
    return content, metadata


class InvestigationIndex:
    """Chroma adapter that notices external index-worker writes (W12/W13).

    When opened from a local directory, each search first compares a
    cheap fingerprint (relative path, size, mtime) of the index files.
    If the CLI index-worker rewrote the index, or the collection was
    deleted/recreated externally, the client and collection are reopened
    before querying instead of serving a stale handle (or 503) until the
    API restarts. Injected clients without a directory keep the original
    single-handle behaviour, except that a failed query still retries
    once after reopening the collection by name.
    """

    def __init__(self, client, embedder: Embedder, *, create=False,
                 directory=None, client_factory=None, min_similarity=None):
        self.client, self.embedder = client, embedder
        self.directory = Path(directory) if directory is not None else None
        self._client_factory = client_factory
        self.min_similarity = configured_min_similarity(min_similarity)
        self._lock = Lock()
        if create:
            self.collection = self._create()
        else:
            self.collection = client.get_collection(name=COLLECTION, embedding_function=None)
        self._fingerprint = self._directory_fingerprint()

    def _create(self):
        return self.client.get_or_create_collection(name=COLLECTION, embedding_function=None,
                                                    metadata={"hnsw:space": "cosine"})

    def _directory_fingerprint(self):
        if self.directory is None or not self.directory.is_dir():
            return None
        entries = []
        for path in sorted(self.directory.rglob("*")):
            try:
                if path.is_file():
                    stat = path.stat()
                    entries.append((path.relative_to(self.directory).as_posix(),
                                    stat.st_size, stat.st_mtime_ns))
            except OSError:
                entries.append((path.relative_to(self.directory).as_posix(),
                                -1, -1))
        return tuple(entries)

    def _reopen(self):
        """Reopen client (when local) and collection; recreate if deleted."""
        if self._client_factory is not None:
            self.client = self._client_factory()
        try:
            self.collection = self.client.get_collection(
                name=COLLECTION, embedding_function=None)
        except Exception:
            # W13: externally deleted collection. Recreate it empty so the
            # next index-worker run repopulates it (its count()==0 check
            # resets the member ledger); search meanwhile returns empty
            # rather than a stale-handle 503.
            self.collection = self._create()
        self._fingerprint = self._directory_fingerprint()

    def _refresh_if_changed(self):
        if self.directory is None:
            return
        current = self._directory_fingerprint()
        if current != self._fingerprint:
            self._reopen()

    def rebuild(self):
        with self._lock:
            self.client.delete_collection(name=COLLECTION)
            self.collection = self._create()
            self._fingerprint = self._directory_fingerprint()

    def upsert(self, rows):
        docs, metadata = zip(*(document(row) for row in rows))
        ids = [document_id(r.scope_id, r.event_id) for r in rows]
        with self._lock:
            self.collection.upsert(ids=ids,
                                   documents=list(docs), metadatas=list(metadata),
                                   embeddings=[self.embedder.embed_query(doc) for doc in docs])
            if set(self.collection.get(ids=ids, include=[])["ids"]) != set(ids):
                raise RuntimeError("Incomplete index write")
            self._fingerprint = self._directory_fingerprint()

    def remove(self, keys):
        ids = [document_id(*key) for key in keys]
        with self._lock:
            self.collection.delete(ids=ids)
            if self.collection.get(ids=ids, include=[])["ids"]:
                raise RuntimeError("Incomplete index deletion")
            self._fingerprint = self._directory_fingerprint()

    def count(self):
        with self._lock:
            self._refresh_if_changed()
            return self.collection.count()

    def candidates(self, query, scopes, start, end, limit):
        terms = [{"scope_id": {"$in": sorted(scopes)}}]
        for value, op in ((start, "$gte"), (end, "$lt")):
            if value is not None:
                terms.append({"occurred_at_ts": {op: value.timestamp()}})
        embedding = self.embedder.embed_query(query)
        where = terms[0] if len(terms) == 1 else {"$and": terms}
        with self._lock:
            self._refresh_if_changed()
            try:
                result = self.collection.query(
                    query_embeddings=[embedding], n_results=limit * 4,
                    where=where, include=["metadatas", "distances"])
            except Exception:
                # Stale handle after an external delete/recreate: reopen
                # once and retry; a second failure propagates as 503.
                self._reopen()
                result = self.collection.query(
                    query_embeddings=[embedding], n_results=limit * 4,
                    where=where, include=["metadatas", "distances"])
            self._fingerprint = self._directory_fingerprint()
        if not isinstance(result, dict) or result.get("error"):
            raise ValueError("Invalid search response")
        hits = {}
        for key, meta, distance in zip(result["ids"][0], result["metadatas"][0],
                                      result["distances"][0], strict=True):
            pair = (meta["scope_id"], meta["event_id"])
            if document_id(*pair) != key or not isfinite(distance):
                raise ValueError("Invalid candidate")
            similarity = 1.0 - float(distance)
            # W11: below-threshold hits are no result, not a weak result.
            if pair[0] in scopes and similarity >= self.min_similarity:
                hits[pair] = similarity
        if len(hits) < limit:
            # Filtered ANN recall drops as the collection grows: a narrow
            # time window can return empty despite an exact indexed match
            # (181 empty_result in the combined 30/s retest). The metadata
            # filter itself is exact, so re-check that filtered set with
            # exact cosine scores before declaring no result. Threshold
            # and scope checks are unchanged.
            qnorm = sqrt(sum(x * x for x in embedding)) or 1.0
            scanned = offset = 0
            while True:
                with self._lock:
                    exact = self.collection.get(
                        where=where, include=["metadatas", "embeddings"],
                        limit=EXACT_PAGE_SIZE, offset=offset)
                ids = exact["ids"]
                if not ids:
                    break
                scanned += len(ids)
                if scanned > EXACT_SCAN_CAP:
                    raise RuntimeError(
                        "Exact search scan cap exceeded; narrow the window")
                for key, meta, vector in zip(ids, exact["metadatas"],
                                             exact["embeddings"], strict=True):
                    pair = (meta["scope_id"], meta["event_id"])
                    if document_id(*pair) != key or pair[0] not in scopes:
                        continue
                    vnorm = sqrt(sum(float(x) * float(x) for x in vector)) or 1.0
                    similarity = sum(float(a) * b for a, b in
                                     zip(vector, embedding, strict=True)) / (vnorm * qnorm)
                    if isfinite(similarity) and similarity >= self.min_similarity:
                        hits[pair] = max(hits.get(pair, similarity), similarity)
                # Bound candidate memory: only the best `limit` can win.
                if len(hits) > limit:
                    hits = dict(sorted(hits.items(), key=lambda kv: -kv[1])[:limit])
                offset += len(ids)
                if len(ids) < EXACT_PAGE_SIZE:
                    break
        return dict(sorted(hits.items(), key=lambda kv: -kv[1]))


def open_index(*, create=False, directory=None):
    import chromadb
    from chromadb.config import Settings
    directory = Path(directory) if directory is not None else DIRECTORY

    def client_factory():
        return chromadb.PersistentClient(
            path=str(directory),
            settings=Settings(anonymized_telemetry=False))

    return InvestigationIndex(client_factory(), LocalEmbedder(), create=create,
                              directory=directory,
                              client_factory=client_factory)


def chroma_retriever(*args, **kwargs):
    """Legacy unscoped agent entry point is disabled."""
    raise PermissionError("Scoped investigation search required")
