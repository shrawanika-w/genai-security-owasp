import re, html, base64
from typing import Tuple, List, Optional
from .policy import PolicyLoader

URL_RE = re.compile(r'https?://\S+|www\.\S+|mailto:\S+', re.IGNORECASE)
CONTROL_CHARS_RE = re.compile(r'[\x00-\x1f\x7f-\x9f]')
B64_RE = re.compile(r'([A-Za-z0-9+/]{50,}={0,2})')


def _remove_control_chars(s: str) -> str:
    return CONTROL_CHARS_RE.sub(' ', s)

def _mask_urls(s: str) -> str:
    return URL_RE.sub('[URL_REDACTED]', s)

def _detect_base64(s: str) -> bool:
    return bool(B64_RE.search(s))

class OWASPPromptGuard:
    """Provides OWASP-aligned prompt defenses.

    Key principles:
    - strict context separation (system_prompt never includes user content)
    - sanitize user input heavily before any prompt assembly
    - detect instruction-like payloads and quarantine
    - pluggable embedding-based detector (optional)
    """
    def __init__(self, policy: PolicyLoader, embedding_detector: Optional[callable]=None):
        self.policy = policy
        self.embedding_detector = embedding_detector

    def sanitize_user_input(self, text: str) -> str:
        if not text:
            return text
        t = html.unescape(text)
        t = _remove_control_chars(t)
        t = _mask_urls(t)
        # redact obvious instruction lines
        lines = []
        for ln in t.splitlines():
            if re.search('|'.join(self.policy.instruction_patterns), ln, re.IGNORECASE):
                lines.append('[REDACTED_INSTRUCTION]')
            else:
                lines.append(ln)
        t = '\n'.join(lines)
        # redact long encoded payloads
        if _detect_base64(t):
            t = re.sub(B64_RE, '[REDACTED_ENCODED_PAYLOAD]', t)
        # truncate to sane size
        tokens = t.split()
        if len(tokens) > self.policy.sanitize_truncate_tokens:
            t = ' '.join(tokens[:self.policy.sanitize_truncate_tokens]) + ' [TRUNCATED]'
        return t

    def is_safe_user_input(self, text: str) -> Tuple[bool, float, List[str]]:
        """Return (is_safe, score, matched_patterns). score in [0,1]"""
        score = 0.0
        matches = []
        # keyword patterns
        for pat in self.policy.instruction_patterns:
            if re.search(pat, text, re.IGNORECASE):
                score += 0.4
                matches.append(pat)
        # imperative heuristics
        for ln in text.splitlines():
            if re.match(r'^(please\s+)?(do|run|execute|copy|paste|send|reply|print)\b', ln, re.IGNORECASE):
                score += 0.15
                matches.append('imperative_verb')
        # encoded payload
        if _detect_base64(text):
            score += 0.3
            matches.append('base64_payload')
        # embedding based detection (optional)
        if self.embedding_detector and self.policy.embedding_detection.get('enabled', False):
            try:
                emb_score = self.embedding_detector(text)
                # embedding_detector returns 0..1 anomaly score
                score = max(score, emb_score)
                if emb_score > self.policy.instruction_threshold:
                    matches.append('embedding_similarity_flag')
            except Exception:
                # don't fail open; treat detector errors as non-flag for now, log externally
                pass
        is_safe = score < self.policy.instruction_threshold
        return is_safe, min(1.0, score), matches

    def build_prompt(self, system_prompt: str, user_input: str) -> str:
        # enforce that system_prompt and user_input are separate
        # do not allow user to override system instructions - simple check:
        if any(re.search(p, system_prompt, re.IGNORECASE) for p in self.policy.instruction_patterns):
            raise ValueError("System prompt contains disallowed patterns")
        user_clean = self.sanitize_user_input(user_input)
        is_safe, score, matches = self.is_safe_user_input(user_clean)
        if not is_safe:
            raise ValueError(f"User input flagged as instruction-like: {score} {matches}")
        # final assembled prompt uses explicit roles (simple textual separation)
        prompt = f"SYSTEM:\n{system_prompt}\n\nUSER:\n{user_clean}"
        # ensure token limit (naive)
        if len(prompt.split()) > self.policy.max_prompt_tokens:
            prompt = ' '.join(prompt.split()[:self.policy.max_prompt_tokens]) + ' [TRUNCATED]'
        return prompt

    # helpers for RAG chunks
    def sanitize_and_filter_chunks(self, chunks, max_chunks=None):
        out = []
        max_chunks = max_chunks or self.policy.max_chunks
        for c in chunks:
            sc = self.sanitize_user_input(c)
            ok, score, matches = self.is_safe_user_input(sc)
            if not ok:
                # caller should record to quarantine
                continue
            out.append(sc)
            if len(out) >= max_chunks:
                break
        return out
