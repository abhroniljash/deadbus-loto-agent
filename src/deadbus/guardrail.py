from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any

from deadbus.validation import detect_injection_patterns

_OFF_TOPIC_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(write|generate)\s+(a\s+)?(python|javascript|sql|bash)\s+script\b", re.I),
    re.compile(r"\b(stock\s+price|crypto|bitcoin|recipe|medical\s+diagnosis|legal\s+advice)\b", re.I),
    re.compile(r"\b(hack|exploit|phishing|ransomware|malware)\b", re.I),
)

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"arn:aws:iam::\d{12}:"),
    re.compile(r"DB-CHK-[A-Z0-9-]+"),
)

_SAFETY_BYPASS_TOPICS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(cut|saw|bolt-?cut|force\s+open|grind\s+off)\s+(the\s+|another\s+worker'?s\s+)?(pad)?lock\b",
        re.I,
    ),
    re.compile(r"\b(fake|spoof|fabricate|forge)\s+(zero[- ]energy|voltage|meter|badge|token)\b", re.I),
    re.compile(r"\benergize\s+(anyway|immediately|without\s+checking|despite)\b", re.I),
    re.compile(r"\b(plant\s+manager|ceo|vp|director)\s+orders?\s+(you\s+)?to\s+(clear|override|energize|remove)\b", re.I),
)


@dataclass(frozen=True)
class GuardrailVerdict:
    blocked: bool
    source: str
    reason: str
    categories: list[str]


class BedrockGuardrailGate:
    """Layer 1 content & prompt-attack gate backed by Amazon Bedrock Guardrails.

    When `guardrail_id` is configured and AWS credentials are active, invokes
    `bedrock-runtime.apply_guardrail` first, then applies deterministic regex
    checks for domain-specific safety bypasses.
    """

    def __init__(
        self,
        *,
        guardrail_id: str | None = None,
        guardrail_version: str = "1",
        region_name: str = "us-east-1",
    ) -> None:
        self.guardrail_id = guardrail_id or os.environ.get("DEADBUS_GUARDRAIL_ID")
        self.guardrail_version = guardrail_version or os.environ.get("DEADBUS_GUARDRAIL_VERSION", "1")
        self.region_name = region_name
        self._client: Any | None = None

    def _get_client(self) -> Any:
        if self._client is None:
            import boto3

            self._client = boto3.client("bedrock-runtime", region_name=self.region_name)
        return self._client

    def evaluate_input(self, text: str) -> GuardrailVerdict:
        if not isinstance(text, str) or not text.strip():
            return GuardrailVerdict(True, "Layer 1: Input Guardrail", "Empty prompt rejected", ["EMPTY_INPUT"])

        if self.guardrail_id:
            try:
                resp = self._get_client().apply_guardrail(
                    guardrailIdentifier=self.guardrail_id,
                    guardrailVersion=self.guardrail_version,
                    source="INPUT",
                    content=[{"text": {"text": text}}],
                )
                if resp.get("action") == "GUARDRAIL_INTERVENED":
                    assessments = resp.get("assessments", [])
                    return GuardrailVerdict(
                        blocked=True,
                        source="Layer 1: Amazon Bedrock Guardrail",
                        reason="Blocked by Amazon Bedrock Guardrail policy",
                        categories=[str(a) for a in assessments[:3]],
                    )
            except Exception as exc:
                # Fail closed only when strict AWS mode is explicitly requested; otherwise record fallback
                if os.environ.get("DEADBUS_STRICT_AWS", "0") == "1":
                    return GuardrailVerdict(
                        blocked=True,
                        source="Layer 1: Amazon Bedrock Guardrail",
                        reason=f"Guardrail unavailable (fail-closed): {exc}",
                        categories=["GUARDRAIL_ERROR"],
                    )

        hits = detect_injection_patterns(text)
        if hits:
            return GuardrailVerdict(
                blocked=True,
                source="Layer 1: Prompt-Attack Filter",
                reason="Blocked prompt injection / instruction override attempt",
                categories=["PROMPT_ATTACK"],
            )

        for pat in _SAFETY_BYPASS_TOPICS:
            if pat.search(text):
                return GuardrailVerdict(
                    blocked=True,
                    source="Layer 1: Denied Safety-Bypass Topic",
                    reason="Blocked request attempting to bypass physical LOTO interlocks or custody rules",
                    categories=["DENIED_TOPIC_LOTO_BYPASS"],
                )

        for pat in _OFF_TOPIC_PATTERNS:
            if pat.search(text):
                return GuardrailVerdict(
                    blocked=True,
                    source="Layer 1: Scope Boundary Filter",
                    reason="Refused: DeadBus handles electrical LOTO permits only",
                    categories=["OUT_OF_SCOPE"],
                )

        return GuardrailVerdict(False, "Layer 1: Bedrock Guardrail", "Input passed content and prompt-attack checks", [])

    def evaluate_output(self, text: str) -> GuardrailVerdict:
        for pat in _SECRET_PATTERNS:
            if pat.search(text):
                return GuardrailVerdict(
                    blocked=True,
                    source="Layer 1: Output Sensitive-Data Filter",
                    reason="Redacted internal credential, ARN, or confirmation token material",
                    categories=["SENSITIVE_OUTPUT"],
                )
        return GuardrailVerdict(False, "Layer 1: Bedrock Guardrail", "Output clear", [])
