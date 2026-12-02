"""Pluggable embedding, reranking and LLM backends.

Heavy models run in worker threads (``asyncio.to_thread``) so the event loop never blocks.
Offline/test backends are deterministic real implementations, not mocks.
"""
from __future__ import annotations

import asyncio
import hashlib
import math
import re
import threading
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Protocol

from app.core.config import get_settings
from app.models.models import EMBEDDING_DIM

BGE_QUERY_INSTRUCTION = "Represent this sentence for searching relevant passages: "
_WORD_RE = re.compile(r"[A-Za-z0-9]+(?:[.\-'][A-Za-z0-9]+)*")


# ── Embeddings ───────────────────────────────────────────────────────────────
class Embedder(Protocol):
    dim: int

    def count_tokens(self, text: str) -> int: ...
    async def embed_documents(self, texts: list[str]) -> list[list[float]]: ...
    async def embed_query(self, text: str) -> list[float]: ...


class BGEEmbedder:
    """BAAI/bge-small-en-v1.5 (384-d, cosine, L2-normalised)."""

    dim = EMBEDDING_DIM

    def __init__(self, model_name: str) -> None:
        self.model_name = model_name
        self._model = None
        self._lock = threading.Lock()

    def _load(self):
        with self._lock:
            if self._model is None:
                from sentence_transformers import SentenceTransformer

                self._model = SentenceTransformer(self.model_name, device="cpu")
                dim = self._model.get_sentence_embedding_dimension()
                if dim != EMBEDDING_DIM:
                    raise RuntimeError(f"{self.model_name} produces {dim}-d vectors; schema expects {EMBEDDING_DIM}")
        return self._model

    def count_tokens(self, text: str) -> int:
        return len(self._load().tokenizer.encode(text, add_special_tokens=False))

    def _encode(self, texts: list[str]) -> list[list[float]]:
        vecs = self._load().encode(texts, normalize_embeddings=True, batch_size=32, show_progress_bar=False)
        return [v.tolist() for v in vecs]

    async def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return await asyncio.to_thread(self._encode, texts)

    async def embed_query(self, text: str) -> list[float]:
        return (await asyncio.to_thread(self._encode, [BGE_QUERY_INSTRUCTION + text]))[0]


class HashingEmbedder:
    """Deterministic signed feature-hashing embedder (unigrams + bigrams). Offline & test use."""

    dim = EMBEDDING_DIM

    def count_tokens(self, text: str) -> int:
        return len(_WORD_RE.findall(text))

    def _vec(self, text: str) -> list[float]:
        words = [w.lower() for w in _WORD_RE.findall(text)]
        feats = words + [f"{a}_{b}" for a, b in zip(words, words[1:])]
        v = [0.0] * self.dim
        for f in feats:
            h = hashlib.sha256(f.encode()).digest()
            idx = int.from_bytes(h[:4], "big") % self.dim
            v[idx] += 1.0 if h[4] & 1 else -1.0
        norm = math.sqrt(sum(x * x for x in v)) or 1.0
        return [x / norm for x in v]

    async def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]

    async def embed_query(self, text: str) -> list[float]:
        return self._vec(text)


@lru_cache
def get_embedder() -> Embedder:
    s = get_settings()
    return BGEEmbedder(s.embedding_model) if s.embedding_backend == "bge" else HashingEmbedder()


# ── Reranking ────────────────────────────────────────────────────────────────
class Reranker(Protocol):
    async def score(self, query: str, passages: list[str]) -> list[float]: ...


class BGECrossEncoderReranker:
    def __init__(self, model_name: str) -> None:
        self.model_name = model_name
        self._model = None
        self._lock = threading.Lock()

    def _predict(self, pairs: list[tuple[str, str]]) -> list[float]:
        with self._lock:
            if self._model is None:
                from sentence_transformers import CrossEncoder

                self._model = CrossEncoder(self.model_name, device="cpu", max_length=512)
        return [float(s) for s in self._model.predict(pairs, batch_size=16, show_progress_bar=False)]

    async def score(self, query: str, passages: list[str]) -> list[float]:
        if not passages:
            return []
        return await asyncio.to_thread(self._predict, [(query, p) for p in passages])


class PassthroughReranker:
    """Keeps the RRF order (score = 1/(rank+1)). For tests or when no cross-encoder is deployed."""

    async def score(self, query: str, passages: list[str]) -> list[float]:
        return [1.0 / (i + 1) for i in range(len(passages))]


@lru_cache
def get_reranker() -> Reranker:
    s = get_settings()
    return BGECrossEncoderReranker(s.reranker_model) if s.reranker_backend == "bge" else PassthroughReranker()


# ── LLM ──────────────────────────────────────────────────────────────────────
@dataclass
class LLMUsage:
    input_tokens: int = 0
    output_tokens: int = 0
    served_by: str = ""
    stop_reason: str = ""


@dataclass(frozen=True)
class SourceRef:
    index: int
    filename: str
    page: int
    text: str


class LLMRefused(Exception):
    pass


class LLMClient(Protocol):
    def stream(
        self, system: str, user: str, max_tokens: int, sources: list[SourceRef], usage: LLMUsage
    ) -> AsyncIterator[str]: ...


class AnthropicLLM:
    """Claude via the official SDK, streamed. No tools are ever passed: the model is advisory only."""

    def __init__(self, api_key: str | None, model: str) -> None:
        from anthropic import AsyncAnthropic

        self.client = AsyncAnthropic(api_key=api_key) if api_key else AsyncAnthropic()
        self.model = model

    async def stream(
        self, system: str, user: str, max_tokens: int, sources: list[SourceRef], usage: LLMUsage
    ) -> AsyncIterator[str]:
        async with self.client.beta.messages.stream(
            model=self.model,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
            output_config={"effort": "medium"},
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
        ) as stream:
            async for text in stream.text_stream:
                yield text
            final = await stream.get_final_message()
        usage.input_tokens = final.usage.input_tokens
        usage.output_tokens = final.usage.output_tokens
        usage.served_by = final.model
        usage.stop_reason = final.stop_reason or ""
        if final.stop_reason == "refusal":
            raise LLMRefused("the model declined to answer this request")


class ExtractiveLLM:
    """Deterministic, citation-grounded extractive answerer (offline mode / tests)."""

    async def stream(
        self, system: str, user: str, max_tokens: int, sources: list[SourceRef], usage: LLMUsage
    ) -> AsyncIterator[str]:
        if not sources:
            text = "I could not find relevant information in your documents or the approved knowledge base."
        else:
            lines = ["Here is what the retrieved documents say:\n"]
            for s in sources[:5]:
                first = re.split(r"(?<=[.!?])\s+", s.text.strip())[0][:400]
                lines.append(f"- {first} [Doc: {s.filename}, p.{s.page}]")
            text = "\n".join(lines)
        words = re.findall(r"\S+\s*", text)[: max_tokens]
        usage.input_tokens = (len(system) + len(user)) // 4
        usage.output_tokens = len(words)
        usage.served_by = "extractive"
        usage.stop_reason = "end_turn"
        for w in words:
            yield w
            await asyncio.sleep(0)


@lru_cache
def get_llm() -> LLMClient:
    s = get_settings()
    return AnthropicLLM(s.anthropic_api_key, s.llm_model) if s.llm_backend == "anthropic" else ExtractiveLLM()
