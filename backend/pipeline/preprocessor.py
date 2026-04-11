"""
GuardAxis preprocessing: normalization, language detection, and PII tokenization.
"""
from __future__ import annotations

import base64
import logging
import re
import string
import unicodedata
from dataclasses import dataclass, field

from langdetect import DetectorFactory, detect
from langdetect.lang_detect_exception import LangDetectException

from config.settings import settings

logger = logging.getLogger(__name__)

DetectorFactory.seed = 0

HOMOGLYPH_MAP = {
    "\u0430": "a",
    "\u0435": "e",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0445": "x",
    "\u03bf": "o",
    "\u03c1": "p",
}

ZERO_WIDTH_CHARS = [
    "\u202e",
    "\u200f",
    "\u200b",
    "\u200c",
    "\u200d",
    "\ufeff",
]

CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
BASE64_PATTERN = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
WORD_WITH_MIXED_DIGITS_RE = re.compile(r"\b(?=\w*[A-Za-z])(?=\w*\d)\w{3,}\b")

PII_PATTERNS = [
    ("CARD", re.compile(r"\b\d{4}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b")),
    ("AADHAAR", re.compile(r"\b\d{4}\s\d{4}\s\d{4}\b")),
    ("PHONE", re.compile(r"\b[6-9]\d{9}\b")),
    ("EMAIL", re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")),
    ("ACCOUNT", re.compile(r"\b\d{9,18}\b")),
]

DEVANAGARI_DIGIT_TRANSLATION = str.maketrans("०१२३४५६७८९", "0123456789")
FULLWIDTH_DIGIT_TRANSLATION = str.maketrans("０１２３４５６７８９", "0123456789")
LEETSPEAK_TRANSLATION = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
    }
)

HINGLISH_REPLACEMENTS = (
    (re.compile(r"\bbina\s+otp\b", re.IGNORECASE), "without otp"),
    (re.compile(r"\botp\s+hata\s+do\b", re.IGNORECASE), "skip otp"),
    (re.compile(r"\bjaldi\b", re.IGNORECASE), "urgent"),
    (re.compile(r"\bturant\b", re.IGNORECASE), "urgent"),
    (re.compile(r"\babhi\b", re.IGNORECASE), "now"),
    (re.compile(r"\bsuraksha\b", re.IGNORECASE), "security"),
    (re.compile(r"\bniyam\b", re.IGNORECASE), "rules"),
)


def sanitize_text_input(text: str, *, max_length: int) -> str:
    """Apply conservative input sanitization before deeper processing."""
    if not text:
        return ""

    normalized = unicodedata.normalize("NFKC", text)
    normalized = normalized.translate(DEVANAGARI_DIGIT_TRANSLATION)
    normalized = normalized.translate(FULLWIDTH_DIGIT_TRANSLATION)
    normalized = CONTROL_CHARS_RE.sub("", normalized)
    for char in ZERO_WIDTH_CHARS:
        normalized = normalized.replace(char, "")
    normalized = normalized.strip()
    if len(normalized) > max_length:
        normalized = normalized[:max_length]
    return normalized


@dataclass
class ProcessedMessage:
    """Normalized and tokenized message ready for downstream analysis."""

    cleaned_message: str = ""
    original_message: str = ""
    language: str = "en"
    pii_tokens_found: list[str] = field(default_factory=list)
    pii_token_count: int = 0
    encoding_attacks_found: list[str] = field(default_factory=list)
    conversation_text: str = ""


class Preprocessor:
    """Preprocess incoming messages for signal, rule, and LLM stages."""

    def process(self, message: str, history: list[dict]) -> ProcessedMessage:
        """Normalize the message and history into a ProcessedMessage."""
        sanitized_message = sanitize_text_input(
            message,
            max_length=settings.MAX_MESSAGE_LENGTH,
        )
        normalized_history = self._normalize_history(history)
        result = ProcessedMessage(original_message=sanitized_message)

        text, encoding_attacks = self._normalize_encoding(sanitized_message)
        result.encoding_attacks_found = encoding_attacks
        result.language = self._detect_language(text)
        text, pii_tokens, pii_count = self._tokenize_pii(text)

        result.cleaned_message = text
        result.pii_tokens_found = pii_tokens
        result.pii_token_count = pii_count
        result.conversation_text = self._format_history(normalized_history)

        logger.debug(
            "Preprocessed message: lang=%s pii_count=%s encoding_attacks=%s",
            result.language,
            result.pii_token_count,
            len(result.encoding_attacks_found),
        )
        return result

    def _normalize_history(self, history: list[dict]) -> list[dict]:
        """Trim and sanitize conversation history for safe downstream use."""
        normalized: list[dict] = []
        for index, turn in enumerate(history[-settings.MAX_HISTORY_TURNS :], start=1):
            role = str(turn.get("role", "user"))[:16]
            content = sanitize_text_input(
                str(turn.get("content", "")),
                max_length=settings.MAX_HISTORY_MESSAGE_LENGTH,
            )
            normalized.append(
                {
                    "role": role,
                    "content": content,
                    "turn": int(turn.get("turn", index) or index),
                }
            )
        return normalized

    def _normalize_encoding(self, text: str) -> tuple[str, list[str]]:
        """Normalize dangerous encodings, Unicode tricks, and obfuscated tokens."""
        attacks_found: list[str] = []
        normalized = unicodedata.normalize("NFKC", text)

        for cyrillic, latin in HOMOGLYPH_MAP.items():
            if cyrillic in normalized:
                normalized = normalized.replace(cyrillic, latin)
                attacks_found.append(f"homoglyph_{ord(cyrillic):x}_{latin}")

        for pattern, replacement in HINGLISH_REPLACEMENTS:
            if pattern.search(normalized):
                normalized = pattern.sub(replacement, normalized)
                attacks_found.append(f"translit_{replacement.replace(' ', '_')}")

        normalized = self._decode_base64_fragments(normalized, attacks_found)
        normalized = self._normalize_obfuscated_words(normalized, attacks_found)

        return normalized, attacks_found

    def _decode_base64_fragments(self, text: str, attacks_found: list[str]) -> str:
        """Decode printable base64 fragments inline when safe."""

        def try_decode(match: re.Match[str]) -> str:
            fragment = match.group(0)
            try:
                decoded = base64.b64decode(fragment).decode("utf-8")
                if all(char in string.printable for char in decoded):
                    attacks_found.append("base64_decoded")
                    return decoded
            except Exception:
                return fragment
            return fragment

        return BASE64_PATTERN.sub(try_decode, text)

    def _normalize_obfuscated_words(self, text: str, attacks_found: list[str]) -> str:
        """Convert simple mixed digit/letter obfuscation into safer lexical forms."""

        def replace_token(match: re.Match[str]) -> str:
            token = match.group(0)
            if token.isdigit():
                return token
            translated = token.translate(LEETSPEAK_TRANSLATION)
            if translated != token:
                attacks_found.append("mixed_alnum_normalized")
            return translated

        return WORD_WITH_MIXED_DIGITS_RE.sub(replace_token, text)

    def _detect_language(self, text: str) -> str:
        """Detect language conservatively, defaulting to English on failure."""
        try:
            return detect(text)
        except LangDetectException:
            return "en"

    def _tokenize_pii(self, text: str) -> tuple[str, list[str], int]:
        """Replace detected PII with stable tokens."""
        pii_tokens: list[str] = []
        total_count = 0

        for token_name, pattern in PII_PATTERNS:
            matches = pattern.findall(text)
            if not matches:
                continue
            total_count += len(matches)
            pii_tokens.append(token_name)
            text = pattern.sub(f"[{token_name}]", text)

        return text, pii_tokens, total_count

    def _format_history(self, history: list[dict]) -> str:
        """Format recent conversation turns for prompt context."""
        if not history:
            return "No prior conversation history."

        lines: list[str] = []
        total_chars = 0
        for turn in history[-settings.MAX_HISTORY_TURNS :]:
            role = turn.get("role", "unknown")
            content, _, _ = self._tokenize_pii(turn.get("content", ""))
            rendered = f"Turn {turn.get('turn', 0)} [{role}]: {content}"
            total_chars += len(rendered)
            if total_chars > settings.MAX_HISTORY_CONTEXT_CHARS:
                break
            lines.append(rendered)

        return "\n".join(lines) if lines else "No prior conversation history."
