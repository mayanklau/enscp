"""
RAG Engine — ChromaDB/Qdrant + sentence-transformers
Provides domain-specific knowledge retrieval for all agents.
"""
import hashlib
import structlog
from typing import Optional
from sentence_transformers import SentenceTransformer
from qdrant_client import AsyncQdrantClient
from qdrant_client.models import (
    Distance, VectorParams, PointStruct,
    Filter, FieldCondition, MatchValue, SearchRequest
)

from app.config import settings

log = structlog.get_logger()

# RAG collections per domain
COLLECTIONS = {
    "firewall": "rag_firewall",
    "email_gateway": "rag_email_gateway",
    "proxy_web_gw": "rag_proxy",
    "casb": "rag_casb",
    "cloud_security": "rag_cloud",
    "load_balancer": "rag_load_balancer",
    "nac_ise": "rag_nac",
    "ndr_ids": "rag_ndr",
    "soc_l1": "rag_soc",
    "global": "rag_global",  # MITRE ATT&CK, CIS, shared TTPs
}

VECTOR_SIZE = 384  # all-MiniLM-L6-v2


class RAGEngine:
    """Singleton RAG engine for all domain agents."""

    _instance: Optional["RAGEngine"] = None

    def __init__(self):
        self._client: Optional[AsyncQdrantClient] = None
        self._embedder: Optional[SentenceTransformer] = None
        self._initialized = False

    @classmethod
    def get_instance(cls) -> "RAGEngine":
        if not cls._instance:
            cls._instance = cls()
        return cls._instance

    async def initialize(self):
        if self._initialized:
            return

        self._client = AsyncQdrantClient(
            host=settings.QDRANT_HOST,
            port=settings.QDRANT_PORT,
        )

        # Load embedding model (CPU-efficient)
        self._embedder = SentenceTransformer(settings.EMBEDDING_MODEL)

        # Ensure all collections exist
        existing = {c.name for c in await self._client.get_collections()}
        for name, collection_id in COLLECTIONS.items():
            if collection_id not in existing:
                await self._client.create_collection(
                    collection_name=collection_id,
                    vectors_config=VectorParams(
                        size=VECTOR_SIZE,
                        distance=Distance.COSINE,
                    ),
                )
                log.info("rag.collection.created", collection=collection_id)

        self._initialized = True
        log.info("rag.initialized", collections=len(COLLECTIONS))

    def _embed(self, text: str) -> list[float]:
        return self._embedder.encode(text, normalize_embeddings=True).tolist()

    async def retrieve(
        self,
        query: str,
        domain: str,
        top_k: int = None,
        score_threshold: float = None,
    ) -> list[dict]:
        """Retrieve relevant documents for a query in a domain."""
        if not self._initialized:
            await self.initialize()

        top_k = top_k or settings.RAG_TOP_K
        score_threshold = score_threshold or settings.RAG_SCORE_THRESHOLD
        collection = COLLECTIONS.get(domain, COLLECTIONS["soc_l1"])

        query_vector = self._embed(query)

        # Search domain collection
        results = await self._client.search(
            collection_name=collection,
            query_vector=query_vector,
            limit=top_k,
            score_threshold=score_threshold,
            with_payload=True,
        )

        # Also search global collection (MITRE ATT&CK, CIS)
        global_results = await self._client.search(
            collection_name=COLLECTIONS["global"],
            query_vector=query_vector,
            limit=3,
            score_threshold=score_threshold,
            with_payload=True,
        )

        all_results = results + global_results

        return [
            {
                "id": str(r.id),
                "score": round(r.score, 4),
                "content": r.payload.get("content", ""),
                "source": r.payload.get("source", ""),
                "doc_type": r.payload.get("doc_type", ""),
                "vendor": r.payload.get("vendor", ""),
            }
            for r in sorted(all_results, key=lambda x: x.score, reverse=True)[:top_k]
        ]

    async def ingest(
        self,
        chunks: list[dict],
        domain: str,
    ) -> int:
        """Ingest document chunks into a domain collection."""
        if not self._initialized:
            await self.initialize()

        collection = COLLECTIONS.get(domain, COLLECTIONS["soc_l1"])
        points = []

        for chunk in chunks:
            content = chunk["content"]
            doc_id = hashlib.md5(content.encode()).hexdigest()
            vector = self._embed(content)

            points.append(PointStruct(
                id=doc_id,
                vector=vector,
                payload={
                    "content": content,
                    "source": chunk.get("source", ""),
                    "doc_type": chunk.get("doc_type", "documentation"),
                    "vendor": chunk.get("vendor", ""),
                    "domain": domain,
                    "chunk_index": chunk.get("chunk_index", 0),
                },
            ))

        await self._client.upsert(collection_name=collection, points=points)
        log.info("rag.ingest.complete", domain=domain, chunks=len(points))
        return len(points)

    def format_context(self, docs: list[dict]) -> str:
        """Format retrieved docs into LLM context string."""
        if not docs:
            return ""
        parts = ["[RETRIEVED KNOWLEDGE BASE CONTEXT]\n"]
        for i, doc in enumerate(docs, 1):
            parts.append(
                f"[Doc {i} | {doc['source']} | score={doc['score']}]\n{doc['content']}\n"
            )
        return "\n".join(parts)
