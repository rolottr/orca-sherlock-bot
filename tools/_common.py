#!/usr/bin/env python3
"""Shared helpers, strict config parser, linear-time redaction, inode path checks, and private I/O for Sherlock Bot."""

from __future__ import annotations

from collections import deque
import hashlib
import math
import os
from pathlib import Path
import re
import shutil
import sys

# CLIs with verified non-interactive read-only enforcement flags in case_runner.py
SUPPORTED_CLIS = ("claude", "codex", "agy", "pi")
# CLIs detected for visibility only (no verified non-interactive read-only flag; never auto-run)
UNVERIFIED_CLIS = ("gemini", "opencode", "opencode2")

# Strictly linear-time O(N) secret, credential-URL, email, JWT, and home-path redaction
PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|[\s\S]*)"
)
TOKEN_BOUNDARY_RE_STR = r"(^|[^A-Za-z0-9_]|\\[nrt])"
REAL_SECRET_RE = re.compile(
    TOKEN_BOUNDARY_RE_STR
    + r"("
    r"github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_\-]{16,}|sk-ant-[A-Za-z0-9_\-]{16,}|"
    r"sk_live_[A-Za-z0-9_\-]{16,}|sk_test_[A-Za-z0-9_\-]{16,}|rk_live_[A-Za-z0-9_\-]{16,}|"
    r"rk_test_[A-Za-z0-9_\-]{16,}|xox[abprse]-[A-Za-z0-9\-]{12,}|xapp-[A-Za-z0-9\-]{12,}|"
    r"pypi-[A-Za-z0-9_\-]{16,}|SG\.[A-Za-z0-9_\-]{12,}\.[A-Za-z0-9_\-]{12,}|"
    r"gh[posur]_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,}|"
    r"ya29\.[A-Za-z0-9._\-]{20,}|"
    r"sk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{20,}|AIza[0-9A-Za-z_\-]{20,}|"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])"
    r")"
)
AUTH_HEADER_RE = re.compile(r"(?i)\b((?:Bearer|Basic)\s+)[A-Za-z0-9._\-+/=]{12,}")
URL_CRED_RE = re.compile(r"://[^\s/@:]*:[^\s/@]+@")
EMAIL_RE = re.compile(r"""(?<![^\s<>|@:/\\",;()])[^\s<>|@:/\\",;()]+?@([\w.-]+\.[A-Za-z]{2,})\b""")
VERSION_RE = re.compile(r"\d+\.\d+\.\d+(?:-[\w-]+(?:\.[\w-]+)*)?(?:\+[\w.-]+)?")
ENV_SECRET_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])["']?(?:--)?[A-Za-z0-9_.-]{0,36}(?:password|passwd|passphrase|pwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|token(?!s\b))[A-Za-z0-9_.-]{0,36}["']?\s*[:=]\s*(?:"[^"\r\n]+"?|'[^'\r\n]+'?|[^\s,"'}\]]+)"""
)
CLI_FLAG_SECRET_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_-])(--(?:[A-Za-z0-9][A-Za-z0-9_-]{0,40})?(?:password|passwd|passphrase|pwd|secret|api[_-]?key|token(?!s\b))[A-Za-z0-9_-]{0,40})\s+(?:"[^"\r\n]+"?|'[^'\r\n]+'?|[^\s"']+)"""
)
FILE_URI_HOME_RE = re.compile(
    r"(?i)file://(?:[A-Za-z0-9._-]+)?/+(?:(?:(?:private/)?(?:var/)?(?:Users|home)/[^\s\"'<>|,;)\]]+)|(?:mnt/[a-z]/Users/[^\s\"'<>|,;)\]]+)|(?:root(?:/[^\s\"'<>|,;)\]]*|\b))|(?:[A-Za-z]:[\\/]+Users[\\/]+[^\s\"'<>|,;)\]]+))"
)
QUOTED_HOME_RE = re.compile(
    r"""(?P<q>["'])(?:(?:/+(?:(?:private/)?(?:var/)?(?:Users|home)|mnt/[A-Za-z]/Users)/[^"'\r\n]+|/root(?:/[^"'\r\n]*)?(?=$|["'/]))|(?:\~/(?:[^"'\r\n]+))|(?:(?:\\\\\?\\)?[A-Za-z]:\\{1,2}Users\\{1,2}[^"'\r\n]+)|(?:\\\\wsl(?:\$|\.localhost)\\[^"'\r\n\\]+\\home\\[^"'\r\n]+))(?P=q)"""
)
POSIX_HOME_RE = re.compile(
    r"(?<![A-Za-z0-9._/])(?:/+(?:(?:private/)?(?:var/)?(?:Users|home)|mnt/[A-Za-z]/Users)/[^\s\"'<>|,;)\]]+(?: [^\s\"'<>|,;)\]/\\]+/[^\s\"'<>|,;)\]]*)*|/root(?:/[^\s\"'<>|,;)\]]*|\b))"
)
TILDE_HOME_RE = re.compile(
    r"(?<![A-Za-z0-9._/~])~/[^\s\"'<>|,;)\]]+"
)
WIN_HOME_RE = re.compile(
    r"(?<![A-Za-z0-9._\\-])(?:(?:\\\\\?\\)?[A-Za-z]:\\{1,2}Users\\{1,2}[^\s\"'<>|,;)\]]+(?: [^\s\"'<>|,;)\]/\\]+\\{1,2}[^\s\"'<>|,;)\]]*)*|\\\\wsl(?:\$|\.localhost)\\[^\s\"'<>|,;)\]]+\\home\\[^\s\"'<>|,;)\]]+)"
)
ASCII_FLOAT_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?$")
ASCII_INT_RE = re.compile(r"^[0-9]+$")
_B64URL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")


def _redact_jwts(text):
    """Strictly O(N) linear-time JWT redactor supporting arbitrary payload lengths."""
    if ".eyJ" not in text:
        return text
    out = []
    n = len(text)
    last = 0
    pos = 0
    while True:
        dot1 = text.find(".eyJ", pos)
        if dot1 == -1:
            break
        run_start = dot1
        while run_start > last and text[run_start - 1] in _B64URL:
            run_start -= 1
        h_start = text.find("eyJ", run_start, dot1)
        p_end = dot1 + 4
        while p_end < n and text[p_end] in _B64URL:
            p_end += 1
        if (
            h_start != -1
            and dot1 - h_start >= 13
            and p_end - (dot1 + 1) >= 13
            and p_end < n
            and text[p_end] == "."
        ):
            s_end = p_end + 1
            while s_end < n and text[s_end] in _B64URL:
                s_end += 1
            if s_end - (p_end + 1) >= 8:
                out.append(text[last:h_start])
                out.append("[redacted-secret]")
                last = s_end
                pos = s_end
                continue
        pos = dot1 + 4
    if last == 0:
        return text
    out.append(text[last:])
    return "".join(out)


def redact_text(text):
    if not text or not isinstance(text, str):
        return text

    def _sub_email(m):
        if m.group(0).startswith("[redacted-") or VERSION_RE.fullmatch(m.group(1)):
            return m.group(0)
        return "[redacted-email]"

    out = URL_CRED_RE.sub("://[redacted-creds]@", text)
    out = EMAIL_RE.sub(_sub_email, out)
    out = FILE_URI_HOME_RE.sub("file://[redacted-path]", out)
    out = QUOTED_HOME_RE.sub(lambda m: f"{m.group('q')}[redacted-path]{m.group('q')}", out)
    out = POSIX_HOME_RE.sub("[redacted-path]", out)
    out = TILDE_HOME_RE.sub("[redacted-path]", out)
    out = WIN_HOME_RE.sub("[redacted-path]", out)
    if "PRIVATE KEY-----" in out:
        out = PEM_BLOCK_RE.sub("[redacted-private-key]", out)
    out = REAL_SECRET_RE.sub(lambda m: f"{m.group(1)}[redacted-secret]", out)
    out = _redact_jwts(out)
    out = AUTH_HEADER_RE.sub(r"\1[redacted-auth]", out)
    out = ENV_SECRET_RE.sub("[redacted-secret]", out)
    out = CLI_FLAG_SECRET_RE.sub(r"\1 [redacted-secret]", out)
    return out


def redact_snippet(text, max_raw=4096, max_out=240):
    """Truncate raw text before redacting so large logs/stderr stay fast and bounded."""
    if not text or not isinstance(text, str):
        return ""
    return redact_text(text[:max_raw])[:max_out]


def clean_utf8(obj):
    """Replace any lone UTF-16 surrogates cleanly so strict UTF-8 JSON writes never crash."""
    if isinstance(obj, str):
        return obj.encode("utf-8", errors="replace").decode("utf-8")
    if isinstance(obj, list):
        return [clean_utf8(x) for x in obj]
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            ck = clean_utf8(k) if isinstance(k, str) else k
            if ck in out and isinstance(k, str):
                h = hashlib.sha256(k.encode("utf-8", errors="surrogatepass")).hexdigest()[:6]
                ck = f"{ck}#{h}"
            out[ck] = clean_utf8(v)
        return out
    return obj


def resolve_orca_bin():
    """Resolve Orca CLI across macOS, Linux (`orca-ide` or `orca`), and Windows (`orca.cmd`)."""
    override = os.environ.get("ORCA_CLI_COMMAND")
    if override:
        return override
    names = ("orca.cmd", "orca.exe", "orca") if sys.platform.startswith("win") else ("orca-ide", "orca")
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return "orca"


def _safe_resolve(path: Path, strict=False):
    """Resolve path safely across Python 3.9–3.13 without crashing on symlink loops."""
    try:
        return path.resolve(strict=strict)
    except (OSError, RuntimeError):
        return Path(os.path.realpath(str(path)))


def path_inode(path: Path):
    try:
        st = path.resolve(strict=True).lstat()
        return (st.st_dev, st.st_ino)
    except (OSError, RuntimeError):
        return None


def ancestor_inodes(path: Path):
    inodes = set()
    try:
        cur = path.resolve(strict=True)
    except (OSError, RuntimeError):
        return inodes
    for p in (cur, *cur.parents):
        try:
            st = p.lstat()
            inodes.add((st.st_dev, st.st_ino))
        except OSError:
            break
    return inodes


def path_overlaps(target: Path, excluded_paths):
    """Return True if target overlaps any excluded path in either direction (case- and symlink-safe)."""
    if not excluded_paths:
        return False
    t_ino = path_inode(target)
    t_anc = ancestor_inodes(target)
    t_res = _safe_resolve(target, strict=False)
    case_ins = sys.platform in ("darwin", "win32")
    t_cf = Path(str(t_res).casefold()) if case_ins else t_res
    for raw in excluded_paths:
        ep = _safe_resolve(Path(raw), strict=False)
        e_ino = path_inode(ep)
        e_anc = ancestor_inodes(ep)
        if e_ino and e_ino in t_anc:
            return True
        if t_ino and t_ino in e_anc:
            return True
        if t_res == ep or t_res.is_relative_to(ep) or ep.is_relative_to(t_res):
            return True
        if case_ins:
            e_cf = Path(str(ep).casefold())
            if t_cf == e_cf or t_cf.is_relative_to(e_cf) or e_cf.is_relative_to(t_cf):
                return True
    return False


def workdir_has_excluded_symlink(workdir: Path, excluded_paths, max_entries=100000):
    """Fail-closed breadth-first scan of workdir (including targets of symlinked dirs) for excluded symlinks.

    Raises ValueError (fail closed) if a directory cannot be listed or the scan entry cap is exceeded.
    """
    if not excluded_paths:
        return False

    root_res = _safe_resolve(Path(workdir), strict=False)
    visited_dirs = set()
    root_ino = path_inode(root_res)
    if root_ino is not None:
        visited_dirs.add(root_ino)

    queue = deque([root_res])
    scanned = 0
    while queue:
        cur = queue.popleft()
        try:
            with os.scandir(str(cur)) as it:
                entries = list(it)
        except OSError as exc:
            raise ValueError(
                f"cannot list directory inside workdir while checking excluded paths ({type(exc).__name__})"
            ) from None
        for entry in entries:
            scanned += 1
            if scanned > max_entries:
                raise ValueError(
                    f"workdir exceeds excluded-path symlink scan limit ({max_entries} entries); narrow --workdir"
                )
            try:
                is_link = entry.is_symlink()
                if not is_link and sys.platform.startswith("win"):
                    if hasattr(os.path, "isjunction") and os.path.isjunction(entry.path):
                        is_link = True
                    elif entry.is_dir(follow_symlinks=False):
                        rp = os.path.realpath(entry.path)
                        ap = os.path.abspath(entry.path)
                        if rp.casefold() != ap.casefold():
                            is_link = True
            except OSError as exc:
                raise ValueError(
                    f"cannot inspect workdir entry while checking excluded paths ({type(exc).__name__})"
                ) from None
            if is_link:
                target = Path(os.path.realpath(entry.path))
                if path_overlaps(target, excluded_paths):
                    return True
                # Follow symlinked directories (cycle-safe via inode set) so two-hop links cannot escape
                try:
                    if os.path.isdir(str(target)):
                        st = os.stat(str(target))
                        t_ino = (st.st_dev, st.st_ino)
                        if t_ino not in visited_dirs:
                            visited_dirs.add(t_ino)
                            queue.append(target)
                except OSError:
                    # Broken symlink or symlink loop: target path was already checked against excluded_paths
                    pass
                continue
            try:
                if entry.is_dir(follow_symlinks=False):
                    st = entry.stat(follow_symlinks=False)
                    d_ino = (st.st_dev, st.st_ino)
                    if d_ino not in visited_dirs:
                        visited_dirs.add(d_ino)
                        queue.append(Path(entry.path))
            except OSError as exc:
                raise ValueError(
                    f"cannot inspect workdir subdirectory while checking excluded paths ({type(exc).__name__})"
                ) from None
    return False


def _strip_item_note(raw_val):
    val = raw_val.strip()
    val = re.sub(r"^\[[ xX]\]\s+", "", val).strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("`", '"', "'"):
        return val[1:-1].strip()
    while True:
        m = re.match(r"^(.+?)(?:\s+\([^()]+\)|\s+\[[^\[\]]+\]|\s+[-—–]\s+.+)$", val)
        if not m:
            break
        nxt = m.group(1).strip()
        if len(nxt) >= 2 and nxt[0] == nxt[-1] and nxt[0] in ("`", '"', "'"):
            return nxt[1:-1].strip()
        if nxt == val:
            break
        val = nxt
    return val


def _normalize_path_entry(raw_val, strict=False, label="excluded path"):
    raw_stripped = raw_val.strip()
    raw_stripped = re.sub(r"^\[[ xX]\]\s+", "", raw_stripped).strip()
    if len(raw_stripped) >= 2 and raw_stripped[0] == raw_stripped[-1] and raw_stripped[0] in ("`", '"', "'"):
        val = raw_stripped[1:-1].strip()
    elif Path(os.path.expanduser(raw_stripped)).exists():
        val = raw_stripped
    else:
        val = _strip_item_note(raw_stripped)
    expanded = os.path.expanduser(val)
    p = Path(expanded)
    if not p.is_absolute():
        if strict:
            raise ValueError(f"{label} must be absolute: {redact_text(val)[:80]}")
        return None
    try:
        return str(_safe_resolve(p, strict=True)) if p.exists() else str(p)
    except OSError:
        return str(p)


def parse_config(path, strict=False):
    """Parse memory/sherlock-config.md cleanly.

    When strict=True, rejects malformed headings, stray lines, unknown/unverified CLI names,
    duplicate Judge CLI entries, non-ASCII or underscored numbers, duplicate keys, and relative paths.
    """
    cfg = {
        "agent_timeout_s": 180.0,
        "max_quote_chars": 400,
        "toolkit_path": "",
        "investigator_clis": [],
        "judge_cli": "auto",
        "excluded_paths": [],
    }
    p = Path(path) if path else None
    if not p or not p.is_file():
        if strict:
            raise ValueError("sherlock-config.md is required in strict mode")
        return cfg

    section = ""
    section_level = 0
    seen_keys = set()
    seen_judge = False
    heading_re = re.compile(r"^(#{1,6})\s+(.+)$")
    bullet_re = re.compile(r"^(?:[-*+]|\d+[.)])\s+(.+)$")
    forbidden_heading_re = re.compile(r"[/\\~$:]")
    known_keys = {"agent timeout seconds", "max quote chars", "toolkit path"}

    for raw in p.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = raw.strip()
        if not line:
            continue
        mh = heading_re.match(line)
        if mh:
            level = len(mh.group(1))
            htxt = mh.group(2).strip()
            hl = htxt.lower()
            if strict and forbidden_heading_re.search(htxt):
                raise ValueError(f"path or inline value not allowed in config heading: {redact_text(htxt)[:80]}")
            if "excluded" in hl:
                section, section_level = "excluded", level
            elif "investigator" in hl:
                section, section_level = "investigators", level
            elif "judge" in hl:
                section, section_level = "judge", level
            elif section and level > section_level:
                continue
            else:
                section, section_level = "", 0
            continue

        if section:
            mb = bullet_re.match(line)
            if not mb:
                if line.lower() in {"(none)", "none"}:
                    continue
                if strict:
                    raise ValueError(f"unrecognized entry in {section} section: {redact_text(line)[:80]}")
                continue
            val = mb.group(1).strip()
            if not val or val.lower() in {"(none)", "none"}:
                continue
            if section == "excluded":
                entry = _normalize_path_entry(val, strict=strict, label="excluded path")
                if entry and entry not in cfg["excluded_paths"]:
                    cfg["excluded_paths"].append(entry)
            elif section == "investigators":
                cli = _strip_item_note(val).lower()
                if cli not in SUPPORTED_CLIS:
                    if strict:
                        raise ValueError(
                            f"unsupported or unverified read-only investigator CLI: {redact_text(val)[:40]}"
                        )
                    continue
                if cli not in cfg["investigator_clis"]:
                    cfg["investigator_clis"].append(cli)
            elif section == "judge":
                if seen_judge and strict:
                    raise ValueError("duplicate Judge CLI entry in config")
                cli = _strip_item_note(val).lower()
                if cli != "auto" and cli not in SUPPORTED_CLIS:
                    if strict:
                        raise ValueError(
                            f"unsupported or unverified read-only judge CLI: {redact_text(val)[:40]}"
                        )
                    continue
                seen_judge = True
                cfg["judge_cli"] = cli
            continue

        if bullet_re.match(line):
            if strict:
                raise ValueError(f"list item outside known section: {redact_text(line)[:80]}")
            continue

        if ":" in line:
            k, v = line.split(":", 1)
            kl = k.strip().lower()
            val = v.strip()
            if kl in known_keys:
                if kl in seen_keys and strict:
                    raise ValueError(f"duplicate config setting: {kl}")
                seen_keys.add(kl)
                try:
                    if kl == "agent timeout seconds":
                        if not ASCII_FLOAT_RE.fullmatch(val):
                            raise ValueError("must be an ASCII number without underscores")
                        num = float(val)
                        if not math.isfinite(num) or num < 10.0 or num > 3600.0:
                            raise ValueError("must be finite between 10 and 3600")
                        cfg["agent_timeout_s"] = num
                    elif kl == "max quote chars":
                        if not ASCII_INT_RE.fullmatch(val):
                            raise ValueError("must be an ASCII integer without underscores")
                        num_i = int(val)
                        if num_i < 40 or num_i > 10000:
                            raise ValueError("must be between 40 and 10000")
                        cfg["max_quote_chars"] = num_i
                    elif kl == "toolkit path" and val.lower() != "none":
                        tp = _normalize_path_entry(val, strict=strict, label="Toolkit path")
                        if tp:
                            cfg["toolkit_path"] = tp
                except ValueError as exc:
                    if strict:
                        raise ValueError(f"invalid config value for {kl}: {exc}") from None
                continue
        if strict:
            raise ValueError(f"unrecognized line outside sections: {redact_text(line)[:80]}")

    return cfg


def write_private(path, text, overwrite=False):
    """Write an owner-only (0600) file exclusively (or atomically when overwrite=True)."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    safe_text = clean_utf8(text)
    if overwrite:
        tmp = p.with_name(f".{p.name}.tmp.{os.getpid()}")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(safe_text)
        if not sys.platform.startswith("win"):
            try:
                os.chmod(str(tmp), 0o600)
            except OSError:
                pass
        os.replace(str(tmp), str(p))
        return
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(safe_text)
    if not sys.platform.startswith("win"):
        try:
            os.chmod(str(p), 0o600)
        except OSError:
            pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
