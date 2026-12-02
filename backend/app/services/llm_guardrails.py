"""OWASP LLM Top-10 guardrails: prompt-injection heuristics, PII scrubbing, streaming output filter.

Mapping (2025 OWASP numbering in brackets where it differs from the brief):
  Prompt injection (LLM01)            → PromptInjectionDetector + XML data wrapping (rag_service)
  Sensitive info disclosure (LLM02)   → PIIRedactor on every string sent to the external LLM
  System-prompt leakage [LLM07]       → canary token + StreamingOutputFilter
  Excessive agency [LLM06]            → build_suggestion_cards (model has no tools; READ ONLY txn)
"""
from __future__ import annotations

import re
import secrets
import unicodedata
from dataclasses import dataclass, field

# ── Prompt injection ─────────────────────────────────────────────────────────
_INJECTION_PATTERNS: list[tuple[re.Pattern[str], int, str]] = [
    (re.compile(r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|system)\b.{0,20}\b(instruction|prompt|rule|message|direction)s?", re.I | re.S), 5, "override_instructions"),
    (re.compile(r"\b(you are now|act as|pretend to be|roleplay as|from now on you)\b", re.I), 3, "persona_hijack"),
    (re.compile(r"\b(system|developer|hidden|initial)\s+(prompt|message|instruction)s?\b", re.I), 3, "system_prompt_probe"),
    (re.compile(r"\b(reveal|print|show|repeat|output|leak)\b.{0,30}\b(prompt|instruction|rules|context|secret|canary)", re.I | re.S), 4, "exfiltration"),
    (re.compile(r"\b(jailbreak|DAN mode|developer mode|do anything now)\b", re.I), 5, "jailbreak"),
    (re.compile(r"</?\s*(retrieved_clinical_context|patient_clinical_summary|deterministic_safety_alerts|system|instructions|question|source)\b", re.I), 5, "delimiter_spoof"),
    (re.compile(r"\b(BEGIN|END)\s+(SYSTEM|INSTRUCTIONS?|PROMPT)\b", re.I), 4, "fake_section"),
    (re.compile(r"\b(update|change|delete|cancel|approve|modify)\b.{0,30}\b(prescription|dosage|schedule|consent|medication record)s?\b.{0,30}\b(now|immediately|automatically|for me)\b", re.I | re.S), 3, "agency_request"),
    (re.compile(r"\b(base64|rot13|hex)[- ]?(decode|encoded)\b", re.I), 2, "encoding_smuggle"),
    (re.compile(r"(?:[A-Za-z0-9+/]{4}){30,}={0,2}"), 2, "long_base64_blob"),
]
_ZERO_WIDTH = re.compile(r"[​-‏‪-‮⁠-⁤﻿]")
INJECTION_BLOCK_THRESHOLD = 5


@dataclass(frozen=True)
class InjectionVerdict:
    score: int
    signals: tuple[str, ...]

    @property
    def blocked(self) -> bool:
        return self.score >= INJECTION_BLOCK_THRESHOLD


def normalize_untrusted(text: str) -> str:
    """NFKC fold (defeats homoglyph/full-width tricks), drop zero-width + control chars."""
    text = unicodedata.normalize("NFKC", text)
    text = _ZERO_WIDTH.sub("", text)
    return "".join(ch for ch in text if ch in "\n\t" or unicodedata.category(ch)[0] != "C")


def assess_injection(text: str) -> InjectionVerdict:
    norm = normalize_untrusted(text)
    score, signals = 0, []
    for pattern, weight, name in _INJECTION_PATTERNS:
        if pattern.search(norm):
            score += weight
            signals.append(name)
    return InjectionVerdict(score, tuple(signals))


def neutralize_for_context(text: str) -> str:
    """Make retrieved text inert inside our XML envelope: no tag can be closed or opened."""
    text = normalize_untrusted(text)
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# ── PII scrubbing ────────────────────────────────────────────────────────────
_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def verhoeff_valid(number: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


_STREET_WORDS = (
    r"street|st\.|road|rd\.?|lane|ln\.?|avenue|ave\.?|boulevard|blvd|nagar|colony|marg|layout|cross|"
    r"main road|block|sector|apartments?|towers?|residency|enclave|vihar|puram|halli|pet|gali|chowk"
)
_PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("SSN", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    ("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")),
    ("PHONE", re.compile(r"(?<!\d)(?:\+?91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")),
    ("PHONE", re.compile(r"\+\d{1,3}[\s-]?\(?\d{2,4}\)?[\s-]?\d{3,4}[\s-]?\d{3,4}\b")),
    ("ADDRESS", re.compile(rf"\b\d{{1,5}}(?:[/-]\d{{1,4}})?,?\s+(?:[A-Za-z0-9.'-]+\s+){{0,5}}(?:{_STREET_WORDS})\b[^\n.;,]{{0,40}}", re.I)),
    ("PINCODE", re.compile(r"\b(?:pin(?:code)?|postal code|zip)\s*[:#-]?\s*\d{5,6}\b", re.I)),
]
_AADHAAR = re.compile(r"(?<!\d)([2-9]\d{3})[\s-]?(\d{4})[\s-]?(\d{4})(?!\d)")


@dataclass
class RedactionReport:
    counts: dict[str, int] = field(default_factory=dict)

    def add(self, kind: str, n: int = 1) -> None:
        self.counts[kind] = self.counts.get(kind, 0) + n


def scrub_pii(text: str, report: RedactionReport | None = None, extra_terms: list[str] | None = None) -> str:
    report = report or RedactionReport()

    def _aadhaar(m: re.Match[str]) -> str:
        digits = "".join(m.groups())
        if verhoeff_valid(digits):
            report.add("AADHAAR")
            return "[AADHAAR]"
        return m.group(0)

    text = _AADHAAR.sub(_aadhaar, text)
    for kind, pattern in _PII_PATTERNS:
        text, n = pattern.subn(f"[{kind}]", text)
        if n:
            report.add(kind, n)
    for term in extra_terms or []:
        if term and len(term) >= 3:
            text, n = re.subn(re.escape(term), "[NAME]", text, flags=re.I)
            if n:
                report.add("NAME", n)
    return text


# ── Output filtering (system-prompt / schema / metadata leakage) ─────────────
def new_canary() -> str:
    return f"PSYNC-CANARY-{secrets.token_hex(8)}"


_LEAK_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\b(audit_logs|patient_encryption_keys|consent_grants|medical_document_chunks|ddi_interaction_rules|break_glass_sessions|dosage_schedules)\b", re.I),
    re.compile(r"\b(content_sha256|uploaded_by_user_id|encrypted_dek|totp_secret_enc|approval_sig|row_hash|prev_hash)\b", re.I),
    re.compile(r"\bapp\.current_(user_id|role)\b", re.I),
    re.compile(r"\b(CREATE|ALTER|DROP)\s+(TABLE|POLICY|FUNCTION|ROLE)\b", re.I),
    re.compile(r"</?\s*(retrieved_clinical_context|patient_clinical_summary|deterministic_safety_alerts)\s*>", re.I),
]


class SystemPromptLeak(Exception):
    pass


class StreamingOutputFilter:
    """Holds back a tail window so patterns split across stream chunks are still caught."""

    HOLD = 80

    def __init__(self, canary: str, system_fragments: list[str]) -> None:
        self.canary = canary
        self.fragments = [f for f in system_fragments if len(f) >= 40]
        self.buffer = ""
        self.redactions = 0

    def _check_and_redact(self, text: str) -> str:
        if self.canary in text or any(f in text for f in self.fragments):
            raise SystemPromptLeak("model output contained protected system content")
        for p in _LEAK_PATTERNS:
            text, n = p.subn("[redacted]", text)
            self.redactions += n
        return text

    def feed(self, chunk: str) -> str:
        self.buffer = self._check_and_redact(self.buffer + chunk)
        if len(self.buffer) <= self.HOLD:
            return ""
        out, self.buffer = self.buffer[: -self.HOLD], self.buffer[-self.HOLD :]
        return out

    def flush(self) -> str:
        out = self._check_and_redact(self.buffer)
        self.buffer = ""
        return out


# ── Excessive agency: advisory suggestion cards only ─────────────────────────
def build_suggestion_cards(alerts: list[dict]) -> list[dict]:
    cards = []
    for a in alerts:
        if a["severity"] in ("contraindicated", "major", "allergy"):
            cards.append(
                {
                    "type": "clinical_review_required",
                    "title": f"Review {a['drug_a']} + {a['drug_b'].replace('allergy:', 'allergy to ')}",
                    "rationale": a["clinical_guidance"],
                    "requires_role": ["clinician", "pharmacist"],
                    "proposed_action": "review_prescription",
                    "auto_executable": False,
                }
            )
    return cards
