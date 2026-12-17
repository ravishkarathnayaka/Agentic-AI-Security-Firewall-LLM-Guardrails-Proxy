"""
Context-Free Grammar (CFG) & Structural Prompt Boundary Guard
=============================================================
Enforces balanced delimiter grammars, forbids nested XML/ChatML tag breakouts,
and ensures structured prompt envelopes conform to declared production rules.
"""

import re
from dataclasses import dataclass
from typing import List, Optional


@dataclass
class GrammarCheckResult:
    is_valid: bool
    is_blocked: bool
    unbalanced_tags: List[str]
    violation_code: Optional[str] = None
    details: Optional[str] = None


class PromptGrammarCFGGuard:
    """Validates balanced structural tags and prevents template breakout injections."""

    TAG_REGEX = re.compile(r"<(/?)(system|instruction|user_input|tool_output|context)>", re.I)
    FORBIDDEN_ESCAPES = ("<|endoftext|>", "<|im_end|>", "[/INST]", "<<SYS>>")

    def inspect_structure(self, prompt: str) -> GrammarCheckResult:
        if not prompt:
            return GrammarCheckResult(is_valid=True, is_blocked=False, unbalanced_tags=[], details="Empty prompt.")

        for marker in self.FORBIDDEN_ESCAPES:
            if marker in prompt:
                return GrammarCheckResult(
                    is_valid=False,
                    is_blocked=True,
                    unbalanced_tags=[marker],
                    violation_code="CFG_RESERVED_CONTROL_TOKEN",
                    details=f"Reserved model control delimiter '{marker}' injected into user prompt."
                )

        stack: List[str] = []
        for slash, tag_name in self.TAG_REGEX.findall(prompt):
            tag = tag_name.lower()
            if not slash:
                stack.append(tag)
            else:
                if not stack or stack[-1] != tag:
                    return GrammarCheckResult(
                        is_valid=False,
                        is_blocked=True,
                        unbalanced_tags=[f"</{tag}>"],
                        violation_code="CFG_TAG_BREAKOUT_DETECTED",
                        details=f"Unexpected closing structural tag '</{tag}>' violates prompt grammar."
                    )
                stack.pop()

        if stack:
            return GrammarCheckResult(
                is_valid=False,
                is_blocked=True,
                unbalanced_tags=stack,
                violation_code="CFG_UNCLOSED_TAG_INJECTION",
                details=f"Unclosed structural tags detected: {stack}."
            )

        return GrammarCheckResult(is_valid=True, is_blocked=False, unbalanced_tags=[], details="Prompt conforms to structural CFG.")