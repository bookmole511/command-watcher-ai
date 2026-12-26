"""E01 investigation-only adapter. Candidate metadata is never an authorization."""
from datetime import timezone
from hashlib import blake2b
from math import isfinite, sqrt
from pathlib import Path
import re
from typing import Protocol

COLLECTION = "investigation_events"
DIRECTORY = Path(__file__).resolve().parents[2] / "data" / "investigation_index"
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
    def __init__(self, client, embedder: Embedder, *, create=False):
        self.client, self.embedder = client, embedder
        if create:
            self.collection = self._create()
        else:
            self.collection = client.get_collection(name=COLLECTION, embedding_function=None)

    def _create(self):
        return self.client.get_or_create_collection(name=COLLECTION, embedding_function=None,
                                                    metadata={"hnsw:space": "cosine"})

    def rebuild(self):
        self.client.delete_collection(name=COLLECTION)
        self.collection = self._create()

    def upsert(self, rows):
        docs, metadata = zip(*(document(row) for row in rows))
        ids = [document_id(r.scope_id, r.event_id) for r in rows]
        self.collection.upsert(ids=ids,
                               documents=list(docs), metadatas=list(metadata),
                               embeddings=[self.embedder.embed_query(doc) for doc in docs])

        if set(self.collection.get(ids=ids, include=[])["ids"]) != set(ids):
            raise RuntimeError("Incomplete index write")

    def remove(self, keys):
        ids = [document_id(*key) for key in keys]
        self.collection.delete(ids=ids)
        if self.collection.get(ids=ids, include=[])["ids"]:
            raise RuntimeError("Incomplete index deletion")

    def candidates(self, query, scopes, start, end, limit):
        terms = [{"scope_id": {"$in": sorted(scopes)}}]
        for value, op in ((start, "$gte"), (end, "$lt")):
            if value is not None:
                terms.append({"occurred_at_ts": {op: value.timestamp()}})
        result = self.collection.query(query_embeddings=[self.embedder.embed_query(query)],
            n_results=limit * 4, where=terms[0] if len(terms) == 1 else {"$and": terms},
            include=["metadatas", "distances"])
        if not isinstance(result, dict) or result.get("error"):
            raise ValueError("Invalid search response")
        hits = {}
        for key, meta, distance in zip(result["ids"][0], result["metadatas"][0],
                                      result["distances"][0], strict=True):
            pair = (meta["scope_id"], meta["event_id"])
            if document_id(*pair) != key or not isfinite(distance):
                raise ValueError("Invalid candidate")
            if pair[0] in scopes:
                hits[pair] = 1.0 - float(distance)
        return hits


def open_index(*, create=False):
    import chromadb
    from chromadb.config import Settings
    client = chromadb.PersistentClient(path=str(DIRECTORY), settings=Settings(anonymized_telemetry=False))
    return InvestigationIndex(client, LocalEmbedder(), create=create)


def chroma_retriever(*args, **kwargs):
    """Legacy unscoped agent entry point is disabled."""
    raise PermissionError("Scoped investigation search required")
