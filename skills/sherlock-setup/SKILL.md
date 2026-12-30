---
name: sherlock-setup
description: First-run dynamic discovery of installed AI CLIs, Orca CLI, read-only investigator panel preferences, timeouts, and optional toolkit path for Sherlock Bot.
---

# Sherlock Bot Setup

Run this skill on the first session when `memory/sherlock-config.md` does not exist yet, or whenever your owner asks to update which installed CLIs Sherlock Bot uses for isolated commit-before-compare panels. Never hardcode personal paths, usernames, hostnames, private projects, timezones, or model versions.

## Step 1: Discover Installed CLIs & Host Environment (Read-Only)

Resolve the Orca CLI binary and detect installed AI CLIs cleanly without running mutating commands:

```sh
orca_bin="${ORCA_CLI_COMMAND:-$(command -v orca-ide || command -v orca || echo orca)}"
"$orca_bin" --version 2>/dev/null || true
for cli in claude codex agy pi; do
  if command -v "$cli" >/dev/null 2>&1; then
    echo "verified-readonly: $cli"
  fi
done
for cli in gemini opencode opencode2; do
  if command -v "$cli" >/dev/null 2>&1; then
    echo "detected-unverified: $cli"
  fi
done
```

If the optional companion toolkit is cloned locally, you can also run:

```sh
tools_dir="${SHERLOCK_TOOLS:-$(python3 -B -c 'import os, re; p="memory/sherlock-config.md"; t=open(p,encoding="utf-8-sig").read() if os.path.isfile(p) else ""; m=re.search(r"(?im)^[ \t]*toolkit path[ \t]*:[ \t]*(.+)$", t); v=m.group(1).strip() if m else ""; v=v[1:-1].strip() if len(v)>=2 and v[0]==v[-1] and v[0] in "`\"\x27" else (v if os.path.exists(os.path.expanduser(v)) else re.sub(r"\s+(?:\([^()]+\)|\[[^\[\]]+\]|[-—–]\s+.+)$","",v).strip().strip("`\"\x27")); print("" if v.lower()=="none" else os.path.expanduser(v))')}"
if [ -n "$tools_dir" ]; then
  python3 -B "$tools_dir/discover_clis.py"
fi
```

## Step 2: Confirm Investigator Panel & Guardrails With Owner

Present what was detected and ask your owner to confirm (concisely in chat):

1. **Allowed verified read-only investigator CLIs:** Which installed CLIs with verified non-interactive read-only flags (`claude`, `codex`, `agy`, `pi`) Sherlock Bot may launch for 3-agent commit-before-compare runs (`skills/stress-test/SKILL.md` and `skills/stop-gate/SKILL.md`).
   - CLIs without verified non-interactive read-only flags (such as `opencode`, `opencode2`, or `gemini`) are reported for visibility only and are not auto-selected by `tools/case_runner.py`.
   - With 4 distinct verified CLIs, all 3 investigators and the 4th judge run on 4 separate CLIs. With 2–3 verified CLIs, Sherlock Bot maximizes family diversity across investigators and runs the judge in a separate isolated process (reusing one CLI cleanly). With 1 CLI, Sherlock Bot still runs 3 isolated sub-processes + 1 isolated judge with distinct starting assumptions (never pretending in one shared chat context!).
2. **Per-agent timeout:** Default `180` seconds (`Agent timeout seconds: 180`).
3. **Default scope boundaries:** Confirm any local directories Sherlock Bot must never read (absolute paths saved under `## Excluded Paths`). `case_runner.py` enforces excluded paths fail-closed on `--workdir`, recursive symlinks inside `--workdir`, and `--out-dir`, injects explicit prompt guardrails into every sub-agent, and confines Claude's file tools to the workdir via `--restricted` (`codex`, `agy`, and `pi` rely on the pre-run checks plus prompt guardrails).
4. **Companion Python toolkit (optional):** If the owner cloned `https://github.com/rolottr/orca-sherlock-bot`, ask for the absolute path to its `tools/` directory (or leave as `none` to run standalone without cloning).

## Step 3: Initialize Private Config & Case Directory (`0600`)

Once confirmed, create `memory/` and `memory/cases/` with owner-only permissions (`umask 077`) and save `memory/sherlock-config.md`:

```markdown
# Sherlock Config

Agent timeout seconds: 180
Max quote chars: 400
Toolkit path: none

## Investigator CLIs
- (none)

## Judge CLI
- auto

## Excluded Paths
- (none)
```

Confirm Sherlock Bot is **on-demand and strictly read-only** (no noisy daily cron), and ask the owner which project, PR, bug, plan, or question they want to investigate first.
