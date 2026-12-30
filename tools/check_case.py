#!/usr/bin/env python3
"""Strict anti-handwaving validator for Sherlock Bot Markdown Case Files (`memory/cases/YYYY-MM-DD-<slug>.md`).

Enforces:
  - Required Case File header (`# Case File: ...`), strict ISO `Date: YYYY-MM-DD` (matching any
    `YYYY-MM-DD-` or compact `YYYYMMDD-` filename date prefix), valid `Mode:`, substantive `Scope:`,
    and rejects any unexpected content or rogue fields before the first section heading.
  - Strips CommonMark fenced code blocks (0–3 leading spaces) and real HTML comments (ignoring
    inline code spans) before parsing; rejects unclosed fences or comments.
  - Recognizes ATX headings (`#`..`######`) and non-indented Setext underlined headings, normalizes
    bold/italic field labels, and rejects rogue `Status:` / `Claim:` / `Decision That Would Change:` /
    `Verdict:` fields placed outside their canonical sections.
  - Primary-source claim audit (Card 07): every claim under `## Claims & Evidence` MUST carry either
    `Status: Verified` + substantive `Source:` + verbatim `Quote: "..."` within `max_quote_chars`,
    OR `Status: Unverified` + substantive `Note:`.
  - Substantive non-placeholder `Kill Criterion:` (rejecting `-`, `TBD`, `TBC`, `to be confirmed`,
    `we will define it later`, `undecided`, etc.).
  - Decision-change stopping rule (Cards 01 & 08): `Verdict: CONTINUE` requires a positive,
    non-circular concrete decision choice in `Decision That Would Change:` (such as
    `<option A> vs <option B>` or `whether to <concrete action>`).
  - Optional `--manifest <commit-manifest.json>` SHA-256 verification of all 3 committed agent files.
"""

from __future__ import annotations

import argparse
from datetime import date
import json
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import parse_config, redact_text
import case_runner

VALID_MODES = {"stress-test", "investigate", "stop-gate", "full"}
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
FILENAME_ISO_DATE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})-")
FILENAME_COMPACT_DATE_RE = re.compile(r"^(\d{4})(\d{2})(\d{2})-")
ATX_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*$")
SETEXT_UNDERLINE_RE = re.compile(r"^ {0,3}(?:={3,}|-{3,})\s*$")
HR_RE = re.compile(r"^ {0,3}(?:(?:-\s*){3,}|(?:\*\s*){3,}|(?:_\s*){3,})$")
FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")

PLACEHOLDER_TOKENS = {
    "tbd", "tba", "tbc", "todo", "na", "none", "nil", "pending",
    "later", "unknown", "placeholder", "fixme", "xxx", "nada",
    "undecided", "unconfirmed", "unset", "deferred", "yet",
}
CIRCULAR_WORDS = {
    "continue", "continuing", "stop", "stopping", "keep", "going",
    "investigate", "investigating", "investigation", "research", "researching",
    "more", "further", "yes", "no", "not", "or", "whether", "to", "should",
    "we", "it", "this", "on", "anything", "something", "nothing", "unclear",
    "unsure", "unknown", "concrete", "still", "just", "maybe", "probably",
}
NA_ONLY_RE = re.compile(r"^[\s(\[\-—–]*n\.?\s*/?\s*a\.?[\s)\]\-—–]*$", re.I)
DEFERRAL_PHRASE_RE = re.compile(
    r"\b(?:t\.?b\.?[dca]\.?|todo|n\.?\s*/\s*a\.?|n\.a\.|to\s+be\s+(?:decided|determined|defined|confirmed)|"
    r"will\s+(?:define|decide|determine|add|fill)\b.{0,24}\blater\b|coming\s+soon|fill\s+in\s+later|"
    r"not\s+applicable|no\s+kill\s+criterion|none\s+yet|undecided)\b",
    re.I,
)
EXPLICIT_NO_DECISION_RE = re.compile(
    r"^(?:"
    r"(?:none|nothing|no|nope|not\s+really|unlikely)\s*[.!?;:]|"
    r"no\s+(?:concrete\s+)?decisions?\s*[.!?;:]|"
    r"there\s+is\s+no\s+(?:concrete\s+)?decision|"
    r"no\s+(?:concrete\s+)?decisions?\s+(?:would|will|could)\b|"
    r"nothing\s+(?:would|will|could)\s+(?:change|flip)|"
    r"none\s+(?:would|will|could)\s+(?:change|flip)"
    r")\b",
    re.I,
)
CONCRETE_VS_RE = re.compile(r"^(.+?)\s+(?:vs\.?|versus)\s+(.+)$", re.I)
CONCRETE_WHETHER_RE = re.compile(r"\bwhether\s+(?:to\s+(.+)|(.+\s+or\s+.+))$", re.I)
CONCRETE_DECIDE_OR_RE = re.compile(
    r"\b(?:choose|choosing|pick|picking|select|selecting|decide|deciding|keep|drop|ship|delay|abort|"
    r"rollback|migrate|adopt|use|switch|cut|build|buy|enable|disable|option)\b(.+)\bor\b\s+(.+)$",
    re.I,
)

CANONICAL_HEADINGS = {
    "claims and evidence": "claims & evidence",
    "claim and evidence": "claims & evidence",
    "evidence and claims": "claims & evidence",
    "primary source claims": "claims & evidence",
    "primary source claim audit": "claims & evidence",
    "claim audit": "claims & evidence",
    "claims": "claims & evidence",
    "stop gate": "stop gate",
    "stopgate": "stop gate",
    "stopping gate": "stop gate",
    "stop rule": "stop gate",
    "stopping rule": "stop gate",
    "falsification test": "falsification test",
    "cheapest falsification test": "falsification test",
    "crucial test": "crucial test",
    "crucial distinguishing test": "crucial test",
    "distinguishing test": "crucial test",
    "minimal counterexample": "minimal counterexample",
    "counterexample": "minimal counterexample",
    "linchpin reversal": "linchpin reversal",
    "linchpin assumption reversal": "linchpin reversal",
    "independent answers": "independent answers",
    "three independent answers": "independent answers",
}


def _canon_heading(raw_heading: str) -> str:
    norm = re.sub(r"[*_`]+", "", raw_heading).strip().lower().replace("&", " and ")
    norm = re.sub(r"[^a-z0-9]+", " ", norm).strip()
    if norm in CANONICAL_HEADINGS:
        return CANONICAL_HEADINGS[norm]
    if "claim" in norm and ("evidence" in norm or "audit" in norm):
        return "claims & evidence"
    if "stop" in norm and ("gate" in norm or "rule" in norm):
        return "stop gate"
    if "falsification" in norm:
        return "falsification test"
    if "crucial" in norm or "distinguishing test" in norm:
        return "crucial test"
    if "counterexample" in norm:
        return "minimal counterexample"
    if "linchpin" in norm:
        return "linchpin reversal"
    if "independent answer" in norm:
        return "independent answers"
    return norm


def _strip_fenced_blocks(lines):
    """Remove CommonMark fenced code blocks (0–3 leading spaces, ``` or ~~~); reject unclosed fences."""
    out = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for raw in lines:
        m = FENCE_RE.match(raw)
        if not in_fence:
            if m:
                marker = m.group(1)
                info = raw[m.end() :]
                # CommonMark 0.31.2 §4.5: backtick fence info strings cannot contain backticks
                if marker[0] == "`" and "`" in info:
                    out.append(raw)
                    continue
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                continue
            out.append(raw)
        else:
            if m:
                stripped = raw.strip()
                if stripped and set(stripped) == {fence_char} and len(stripped) >= fence_len:
                    in_fence = False
                    fence_char = ""
                    fence_len = 0
    if in_fence:
        raise ValueError("unclosed fenced code block in case file")
    return out


def _strip_html_comments(text: str) -> str:
    """Remove real HTML comments (single- and multi-line) while ignoring inline backtick code spans."""
    out = []
    pos = 0
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch == "`":
            # Respect inline code spans so `` `<!--` `` does not start an HTML comment
            tick_end = pos
            while tick_end < n and text[tick_end] == "`":
                tick_end += 1
            ticks = text[pos:tick_end]
            close = text.find(ticks, tick_end)
            if close != -1 and "\n\n" not in text[tick_end:close]:
                out.append(text[pos : close + len(ticks)])
                pos = close + len(ticks)
                continue
            out.append(ticks)
            pos = tick_end
            continue
        if text.startswith("<!--", pos):
            # Per CommonMark §4.6, only block-start `<!--` (optional spaces from line start) may span lines;
            # mid-line `<!--` is only treated as a comment if it closes on the same line.
            line_start = text.rfind("\n", 0, pos) + 1
            at_line_start = text[line_start:pos].strip() == ""
            end = text.find("-->", pos + 4)
            if at_line_start:
                if end == -1:
                    raise ValueError("unclosed HTML comment in case file")
                comment_body = text[pos : end + 3]
                out.append("\n" * comment_body.count("\n"))
                pos = end + 3
                continue
            line_end = text.find("\n", pos)
            if end != -1 and (line_end == -1 or end < line_end):
                pos = end + 3
                continue
            out.append("<!--")
            pos += 4
            continue
        out.append(ch)
        pos += 1
    return "".join(out)


def _clean_value(val: str) -> str:
    s = val.strip()
    s = re.sub(r"^[`*_]+|[`*_]+$", "", s).strip()
    return s


def _is_placeholder(val: str) -> bool:
    if val is None:
        return True
    cleaned = _clean_value(val).strip(".,;:!?\"'()[]—–-")
    if not cleaned or NA_ONLY_RE.fullmatch(cleaned):
        return True
    if DEFERRAL_PHRASE_RE.search(cleaned):
        return True
    tokens = re.findall(r"[A-Za-z0-9]+", cleaned.lower())
    if not tokens:
        return True
    if all(t in PLACEHOLDER_TOKENS for t in tokens):
        return True
    if sum(len(t) for t in tokens) < 3:
        return True
    return False


def _side_has_concrete_substance(side: str) -> bool:
    s = _clean_value(side).strip(".,;:!?\"'()[]—–-")
    if not s or NA_ONLY_RE.fullmatch(s):
        return False
    if DEFERRAL_PHRASE_RE.search(s):
        return False
    toks = re.findall(r"[A-Za-z0-9]+", s.lower())
    if not toks:
        return False
    non_meta = [t for t in toks if t not in PLACEHOLDER_TOKENS and t not in CIRCULAR_WORDS]
    return bool(non_meta)


def _is_concrete_decision(val: str) -> bool:
    """Return True only when `Decision That Would Change:` states a positive, non-circular concrete choice.

    Allows `A vs B`, `N vs N+1 queries`, `NA region vs EU region`, `No-cache vs cache-first`,
    `Nothing stops us from choosing A vs B`, and `Whether to ship v1 today or wait for telemetry`,
    while rejecting negations (`None.`, `No decision. Keep going`) and circular meta-decisions
    (`Continue vs stop`, `Whether to keep investigating`, `Nothing concrete vs more research`).
    """
    if _is_placeholder(val):
        return False
    cleaned = _clean_value(val).strip()
    if EXPLICIT_NO_DECISION_RE.match(cleaned):
        return False
    m_vs = CONCRETE_VS_RE.match(cleaned)
    if m_vs:
        left, right = m_vs.group(1).strip(), m_vs.group(2).strip()
        if _side_has_concrete_substance(left) and _side_has_concrete_substance(right):
            return True
    m_wh = CONCRETE_WHETHER_RE.search(cleaned)
    if m_wh:
        tail = m_wh.group(1) or m_wh.group(2) or ""
        if _side_has_concrete_substance(tail):
            return True
    m_or = CONCRETE_DECIDE_OR_RE.search(cleaned)
    if m_or:
        if _side_has_concrete_substance(m_or.group(1)) or _side_has_concrete_substance(m_or.group(2)):
            # Require at least one concrete non-circular domain token across the choice
            if _side_has_concrete_substance(cleaned):
                return True
    return False


def _parse_field_line(raw: str):
    """Parse a `Label: Value` line (stripping blockquote prefixes, list bullets, escaped bullets, and emphasis around Label)."""
    s = raw.strip()
    s = re.sub(r"^(?:>\s*)+", "", s)
    s = re.sub(r"^(?:\\?[-*+]|\d+\\?[.)])\s+", "", s)
    if ":" not in s:
        return None, None
    m = re.match(r"^[`*_]*([A-Za-z][A-Za-z0-9 _/-]{0,60})[`*_]*\s*:\s*[*_`]*\s*(.*)$", s)
    if not m:
        return None, None
    label = re.sub(r"\s+", " ", m.group(1).strip()).lower()
    value = m.group(2).strip()
    return label, value


def _extract_field(lines, label):
    target = label.lower()
    matches = []
    for raw in lines:
        lbl, val = _parse_field_line(raw)
        if lbl == target:
            matches.append(val)
    if len(matches) > 1:
        raise ValueError(f"duplicate '{label}:' field is not allowed")
    return matches[0] if matches else None


def _require_substantive(lines, section_title, label):
    val = _extract_field(lines, label)
    if val is None or _is_placeholder(val):
        raise ValueError(f"## {section_title} missing substantive '{label}:' line")
    return val


def _validate_claims(lines, max_quote_chars=400):
    claims = []
    cur = None
    for raw in lines:
        s = raw.strip()
        if not s or HR_RE.match(raw):
            continue
        if s.startswith(">"):
            raise ValueError(f"blockquoted claim field not allowed under ## Claims & Evidence: {redact_text(s)[:60]}")
        lbl, val = _parse_field_line(raw)
        if lbl == "claim":
            if cur is not None:
                claims.append(cur)
            cur = {"claim": val}
            continue
        if cur is None:
            raise ValueError(f"unexpected text before '- Claim:' under ## Claims & Evidence: {redact_text(s)[:60]}")
        if lbl in ("status", "source", "quote", "note"):
            if lbl in cur:
                raise ValueError(f"claim #{len(claims) + 1}: duplicate '{lbl}:' field")
            cur[lbl] = val
        else:
            raise ValueError(f"unrecognized claim field under ## Claims & Evidence: {redact_text(s)[:60]}")
    if cur is not None:
        claims.append(cur)
    if not claims:
        raise ValueError("## Claims & Evidence must contain at least one '- Claim:' entry")

    for idx, c in enumerate(claims, 1):
        if _is_placeholder(c.get("claim", "")):
            raise ValueError(f"claim #{idx}: empty or placeholder claim text")
        status = _clean_value(c.get("status") or "").lower()
        if status == "verified":
            src = (c.get("source") or "").strip()
            quote = (c.get("quote") or "").strip()
            if _is_placeholder(src):
                raise ValueError(f"claim #{idx}: Status: Verified requires a substantive Source:")
            if not (len(quote) >= 5 and quote.startswith('"') and quote.endswith('"')):
                raise ValueError(f'claim #{idx}: Status: Verified requires a verbatim quoted passage in Quote: "..."')
            inner = quote[1:-1].strip()
            non_quote_chars = [ch for ch in inner if ch not in ('"', "'", "`") and not ch.isspace()]
            if len(non_quote_chars) < 3 or _is_placeholder(inner):
                raise ValueError(f"claim #{idx}: Quote must contain substantive verbatim text")
            if len(inner) > max_quote_chars:
                raise ValueError(
                    f"claim #{idx}: Quote length ({len(inner)}) exceeds max_quote_chars ({max_quote_chars})"
                )
        elif status == "unverified":
            if _is_placeholder(c.get("note", "")):
                raise ValueError(f"claim #{idx}: Status: Unverified requires a substantive Note: explaining what was checked")
        else:
            raise ValueError(f"claim #{idx}: Status must be Verified or Unverified (got {c.get('status')!r})")
    return len(claims)


def _split_sections(lines):
    """Split stripped Case File lines into header_lines and canonical sections.

    Recognizes ATX headings (`#`..`######` after the `# Case File:` title) and non-indented
    top-level Setext headings (`Heading\n---` / `**Heading**\n---`), without misreading indented
    list continuations followed by a horizontal rule `---` as headings.
    """
    header_lines = []
    sections = {}
    cur_sec = None
    first_heading_seen = False
    i = 0
    n = len(lines)
    while i < n:
        raw = lines[i]
        s = raw.strip()
        if not first_heading_seen:
            if s.startswith("# Case File:"):
                first_heading_seen = True
            i += 1
            continue

        m_atx = ATX_HEADING_RE.match(s)
        if m_atx:
            heading_txt = m_atx.group(2).strip()
            cur_sec = _canon_heading(heading_txt)
            if cur_sec in sections:
                raise ValueError(f"duplicate section heading: {heading_txt}")
            sections[cur_sec] = []
            i += 1
            continue

        # Detect top-level Setext headings (`Heading Text\n---` or `**Heading**\n---`),
        # excluding indented list continuations, blockquotes (`>`), ATX headings (`#`), and `Label: Value` fields
        is_top_level = raw == raw.lstrip() and bool(s)
        is_list_item = bool(re.match(r"^(?:\\?[-*+]|\d+\\?[.)])\s+", s))
        field_lbl, _ = _parse_field_line(raw)
        if (
            is_top_level
            and not is_list_item
            and not s.startswith(("#", ">"))
            and field_lbl is None
            and i + 1 < n
            and SETEXT_UNDERLINE_RE.match(lines[i + 1])
        ):
            cur_sec = _canon_heading(s)
            if cur_sec in sections:
                raise ValueError(f"duplicate section heading: {s}")
            sections[cur_sec] = []
            i += 2
            continue

        if cur_sec is None:
            if s:
                header_lines.append(raw)
        else:
            sections[cur_sec].append(raw)
        i += 1
    return header_lines, sections


def validate_case(case_path: Path, manifest_path=None, max_quote_chars=400, allow_partial_manifest=False):
    """Validate one Sherlock Bot Case File; returns summary dict or raises ValueError."""
    cp = Path(case_path)
    if not cp.is_file():
        raise ValueError("case file does not exist")
    raw_text = cp.read_text(encoding="utf-8-sig")
    no_fences = _strip_fenced_blocks(raw_text.splitlines())
    clean_text = _strip_html_comments("\n".join(no_fences))
    lines = clean_text.splitlines()

    non_empty = [l for l in lines if l.strip()]
    if not non_empty or not non_empty[0].strip().startswith("# Case File:"):
        raise ValueError("missing '# Case File: <Title>' heading")
    title = non_empty[0].strip()[len("# Case File:") :].strip()
    if _is_placeholder(title):
        raise ValueError("empty or placeholder Case File title")

    header_lines, sections = _split_sections(lines)

    # Strict header validation: only plain Date:, Mode:, and Scope: may appear before the first section heading
    allowed_header_labels = {"date", "mode", "scope"}
    for raw in header_lines:
        if raw.lstrip().startswith(">"):
            raise ValueError(f"blockquoted metadata not allowed in Case File header: {redact_text(raw.strip())[:60]}")
        lbl, _val = _parse_field_line(raw)
        if lbl not in allowed_header_labels:
            raise ValueError(
                f"unexpected content in Case File header before first section (only Date:, Mode:, Scope: allowed): {redact_text(raw.strip())[:60]}"
            )

    date_s = _extract_field(header_lines, "Date")
    if not date_s or not ISO_DATE_RE.fullmatch(date_s):
        raise ValueError("missing or invalid Date: YYYY-MM-DD metadata")
    date.fromisoformat(date_s)

    m_iso = FILENAME_ISO_DATE_RE.match(cp.name)
    if m_iso and m_iso.group(1) != date_s:
        raise ValueError(f"filename date prefix ({m_iso.group(1)}) does not match Date: ({date_s})")
    m_cmp = FILENAME_COMPACT_DATE_RE.match(cp.name)
    if m_cmp:
        cmp_iso = f"{m_cmp.group(1)}-{m_cmp.group(2)}-{m_cmp.group(3)}"
        if cmp_iso != date_s:
            raise ValueError(f"compact filename date prefix ({cmp_iso}) does not match Date: ({date_s})")

    mode = _clean_value(_extract_field(header_lines, "Mode") or "").lower()
    if mode not in VALID_MODES:
        raise ValueError(f"invalid or missing Mode: (expected one of {sorted(VALID_MODES)})")

    scope = _extract_field(header_lines, "Scope")
    if not scope or _is_placeholder(scope):
        raise ValueError("missing substantive Scope: metadata")

    if not sections:
        raise ValueError("case file must include at least one investigation section")

    # Structural anti-bypass check: reject rogue Claim/Status/Stop-Gate/Kill-Criterion fields outside canonical sections
    for sec_name, sec_lines in sections.items():
        for raw in sec_lines:
            lbl, val = _parse_field_line(raw)
            if not lbl:
                continue
            if lbl in ("status", "claim") and sec_name != "claims & evidence":
                raise ValueError(
                    f"'{lbl}:' field found under unrecognized heading '## {sec_name}' (must be under ## Claims & Evidence)"
                )
            if lbl in ("decision that would change", "verdict") and sec_name != "stop gate":
                raise ValueError(
                    f"'{lbl}:' field found under unrecognized heading '## {sec_name}' (must be under ## Stop Gate)"
                )
            if lbl == "kill criterion" and _is_placeholder(val):
                raise ValueError(f"placeholder 'Kill Criterion:' is not allowed under ## {sec_name}")

    claims_checked = 0
    if "claims & evidence" in sections:
        claims_checked = _validate_claims(sections["claims & evidence"], max_quote_chars=max_quote_chars)

    if "falsification test" in sections:
        sec = sections["falsification test"]
        for req in ("Hypothesis", "Cheapest Test", "Kill Criterion"):
            _require_substantive(sec, "Falsification Test", req)

    if "crucial test" in sections:
        sec = sections["crucial test"]
        for req in ("Explanation A", "Explanation B", "Divergent Prediction", "Check Today", "Kill Criterion"):
            _require_substantive(sec, "Crucial Test", req)

    if "minimal counterexample" in sections:
        sec = sections["minimal counterexample"]
        for req in ("Smallest Breaking Case", "First Failing Step"):
            _require_substantive(sec, "Minimal Counterexample", req)

    if "linchpin reversal" in sections:
        sec = sections["linchpin reversal"]
        for req in ("Linchpin Assumption", "Reversed Assumption", "What Still Works", "What Breaks", "Change First"):
            _require_substantive(sec, "Linchpin Reversal", req)

    if "independent answers" in sections:
        sec_lines = [l.strip() for l in sections["independent answers"] if l.strip()]
        substantive = [l for l in sec_lines if not _is_placeholder(l)]
        if not substantive:
            raise ValueError("## Independent Answers must contain substantive committed findings")

    if "stop gate" in sections:
        sec = sections["stop gate"]
        decision_change = _extract_field(sec, "Decision That Would Change")
        verdict = _clean_value(_extract_field(sec, "Verdict") or "").upper()
        if decision_change is None or not decision_change.strip():
            raise ValueError("## Stop Gate missing required 'Decision That Would Change:' line")
        if verdict not in ("STOP", "CONTINUE"):
            raise ValueError("## Stop Gate Verdict must be STOP or CONTINUE")
        if verdict == "CONTINUE" and not _is_concrete_decision(decision_change):
            raise ValueError(
                "## Stop Gate: Verdict: CONTINUE requires a positive, non-circular concrete decision choice (e.g. 'Option A vs Option B' or 'whether to ship X')"
            )
        if verdict == "STOP":
            _require_substantive(sec, "Stop Gate", "Best Answer So Far")

    # Enforce mode-appropriate canonical sections
    investigate_secs = {"claims & evidence", "falsification test", "crucial test"}
    stress_secs = {"independent answers", "minimal counterexample", "linchpin reversal"}
    if mode == "stop-gate" and "stop gate" not in sections:
        raise ValueError("Mode: stop-gate requires a ## Stop Gate section")
    if mode == "investigate" and not (investigate_secs & set(sections)):
        raise ValueError("Mode: investigate requires at least one of ## Claims & Evidence, ## Falsification Test, or ## Crucial Test")
    if mode == "stress-test" and not (stress_secs & set(sections)):
        raise ValueError("Mode: stress-test requires at least one of ## Independent Answers, ## Minimal Counterexample, or ## Linchpin Reversal")
    if mode == "full":
        if "stop gate" not in sections or not ((investigate_secs | stress_secs) & set(sections)):
            raise ValueError("Mode: full requires ## Stop Gate plus at least one stress-test or investigate section")

    if manifest_path is not None:
        case_runner.verify_commit_manifest(Path(manifest_path), allow_partial=allow_partial_manifest)

    return {
        "title": title,
        "date": date_s,
        "mode": mode,
        "sections": sorted(sections),
        "claims_checked": claims_checked,
    }


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Validate a Sherlock Bot Case File Markdown document.")
    parser.add_argument("case_file", type=Path, help="Path to memory/cases/YYYY-MM-DD-<slug>.md")
    parser.add_argument("--config", type=Path, default=None, help="Optional memory/sherlock-config.md (for max_quote_chars)")
    parser.add_argument("--manifest", type=Path, default=None, help="Optional commit-manifest.json to verify SHA-256 digests")
    parser.add_argument("--allow-partial-manifest", action="store_true", help="Allow partial/failed agent entries when verifying --manifest")
    args = parser.parse_args(argv)
    try:
        if args.config is not None:
            if not args.config.is_file():
                raise ValueError("configured --config file does not exist")
            cfg = parse_config(args.config, strict=True)
        else:
            default_cfg = Path("memory/sherlock-config.md")
            cfg = parse_config(default_cfg, strict=default_cfg.is_file())
        res = validate_case(
            args.case_file,
            manifest_path=args.manifest,
            max_quote_chars=cfg["max_quote_chars"],
            allow_partial_manifest=args.allow_partial_manifest,
        )
    except (ValueError, OSError, FileNotFoundError, TypeError, KeyError, RuntimeError, RecursionError, json.JSONDecodeError) as exc:
        print(f"Invalid case file: {redact_text(str(exc))}", file=sys.stderr)
        return 2
    print(f"{args.case_file.name}: OK (mode={res['mode']}, sections={len(res['sections'])}, claims={res['claims_checked']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
