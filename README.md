![Sherlock Bot: a charismatic 3D Great Horned Owl Detective wearing a tweed deerstalker cap perched dynamically on an angled dark-glass investigation evidence board with glowing crimson and cyan connection threads](docs/assets/social-preview.jpg)

# Sherlock Bot for Orca

A shareable [Orca](https://github.com/stablyai/orca) bot package for **Sherlock Bot**, an on-demand, read-only adversarial investigator and critical-thinking partner for software projects, architecture debates, stubborn bugs, RFCs, and research rabbit holes.

Built around eight high-leverage "manual mode" reasoning protocols — **commit-before-compare 3-agent panels**, **minimal counterexamples**, **linchpin assumption reversals**, **cheapest falsification tests**, **crucial distinguishing experiments**, **primary-source claim audits**, **sunk-cost stop gates**, and the **decision-change stopping rule** — Sherlock Bot grounds every investigation in your actual codebase, logs, and primary sources and delivers a crisp, validated Markdown **Case File**.

> **Orca Share Link:** https://share.orca.dev/bots/share/e3a1d45c629549c9a35d42e41d8970cd

## What is included

This repository follows Orca's bot-sharing package layout (`dev.orca.bot-sharing/bot.json`, `SOUL.md`, and `skills/<name>/SKILL.md`), plus an optional cross-platform Python 3.9+ companion toolkit (`tools/`) and package validator (`scripts/validate_bot.py`):

| Path | Purpose |
| --- | --- |
| `dev.orca.bot-sharing/bot.json` | Orca bot-sharing manifest (`schemaVersion: 1`): bot name, mascot look, purpose, agent hint, all 4 declared skills, on-demand posture (no noisy cron), and first-run setup note |
| `SOUL.md` | Generic Sherlock Bot persona, all 8 manual-mode investigation protocols, commit-before-compare discipline, and strict read-only / untrusted-data guardrails |
| `skills/sherlock-setup/SKILL.md` | Dynamically detects installed AI CLIs with verified read-only flags (`claude`, `codex`, `agy`, `pi`) plus visibility-only detection for `gemini`/`opencode`/`opencode2`, resolves Orca CLI, confirms investigator CLIs, timeouts, and excluded paths, and initializes `memory/sherlock-config.md` |
| `skills/stress-test/SKILL.md` | Breaks plans and solutions via blind 3-agent commit-before-compare panels, minimal failing counterexamples (exact first failing step), and linchpin assumption reversals |
| `skills/investigate/SKILL.md` | Settles technical debates and audits claims via cheapest falsification tests (with explicit kill criteria), crucial distinguishing experiments, and verbatim primary-source claim verification |
| `skills/stop-gate/SKILL.md` | Stops research rabbit holes and sunk-cost spirals via 3-agent alternative scans + 4th-agent cost-vs-learning stop gates and the *"what decision would change in another hour?"* rule |
| `tools/` | Optional Python 3.9+ stdlib-only companion scripts (`discover_clis.py`, `case_runner.py`, `check_case.py`, `_common.py`) enforcing verified read-only CLI flags, SHA-256 commit-before-compare manifests, and anti-handwaving Case File validation |
| `scripts/validate_bot.py` | Deterministic validator checking Orca `schemaVersion: 1`, safety patterns, privacy/PII leaks, hardcoded host/model/local-setup leakage, markdown links/anchors, git identity hygiene, and `--self-test` |

No personal memory, usernames, local paths, credentials, private organizations, fixed timezones, or hardcoded model versions are included.

## The 8 investigation protocols

| Protocol | Skill | Question Sherlock Bot answers |
| --- | --- | --- |
| **1. Spot wasted time** | `stop-gate` | Send 3 agents for alternatives + a 4th to weigh cost of finishing vs. what we'd learn: **STOP or CONTINUE?** |
| **2. Three independent answers** | `stress-test` | Give 3 isolated agents distinct starting assumptions; freeze & commit before the 4th judge compares notes |
| **3. Minimal counterexample** | `stress-test` | What is the smallest concrete input/case that breaks this solution, and what is the **first step** where logic fails? |
| **4. Linchpin assumption reversal** | `stress-test` | Which single assumption holds the whole plan together? Reverse it: what survives, what breaks, what changes first? |
| **5. Cheapest falsification test** | `investigate` | Before the full build/experiment, what is the cheapest test that could prove us wrong, and what result calls it off? |
| **6. Crucial distinguishing test** | `investigate` | Take the 2 strongest competing explanations: what one thing do they predict differently, and how do we check it today? |
| **7. Primary-source claim audit** | `investigate` | Trace the load-bearing claim to its original source and quote the exact passage — or mark it **Unverified** |
| **8. Decision-change stop rule** | `stop-gate` | What decision would change if we spent another hour? If none, stop immediately and give the best answer so far |

## Why Sherlock Bot works better in Orca than copy-paste prompts

- **Real commit-before-compare isolation:** Asking one chat session to "act like three agents" fails because all three share one context window. `tools/case_runner.py` spawns genuinely isolated read-only CLI processes across your installed tools/model families, freezes all 3 committed outputs with SHA-256 digests into `commit-manifest.json` before building the 4th judge prompt (local ordering & tamper integrity, not a remote notary), wraps each agent's output in per-run random nonce delimiters so one agent cannot forge another's block, and skips the judge cleanly if all 3 investigators fail.
- **Anti-handwaving Case File validator:** `tools/check_case.py` strips fenced code blocks and HTML comments, normalizes ATX/Setext headings and bold labels, rejects rogue `Status:` / `Verdict:` fields placed under renamed headings, enforces `max_quote_chars` and verbatim `Quote:` + `Source:` on every `Verified` claim, rejects placeholder kill criteria (`-`, `TBD`, `to be decided`), verifies filename date parity, and requires `Decision That Would Change:` to state a concrete choice (such as `<option A> vs <option B>` or `whether to ...`) whenever `Verdict: CONTINUE` is issued.
- **Verified read-only enforcement only:** `tools/case_runner.py` only auto-selects and invokes CLIs whose non-interactive read-only flags are explicitly verified (`claude -p --restricted --strict-mcp-config --permission-mode plan`, `codex exec --sandbox read-only --ephemeral --skip-git-repo-check`, `agy --mode plan --sandbox --disable-slash-commands --print <prompt>`, `pi -p --no-session --no-mcp --no-extensions --no-skills --no-context-files --no-approve --tools read,grep,find,ls -- @<prompt-file>`). Other CLIs without verified non-interactive read-only flags (such as `opencode`, `opencode2`, or `gemini`) are reported by `discover_clis.py` for visibility without being auto-selected. Excluded paths are enforced fail-closed on `--workdir`, recursive symlinks (and Windows junctions) inside `--workdir` (capped at 100,000 scanned entries — narrow `--workdir` on huge monorepos; filesystem hardlinks cannot be detected), and `--out-dir`, plus prompt guardrails (and tool-layer workdir confinement via `claude --restricted`).

## Example Case File snippet

```markdown
# Case File: Checkout Webhook Double-Charge Investigation

Date: 2026-12-30
Mode: investigate
Scope: acme/billing-api (src/webhooks/stripe.ts)

## Crucial Test
- Explanation A: Retried Stripe deliveries race past the non-transactional idempotency check.
- Explanation B: Worker restarts re-enqueue already-acknowledged jobs after timeout.
- Divergent Prediction: Under A, duplicate charge timestamps are <150ms apart with identical `event_id` and two distinct HTTP request IDs; under B, duplicates are >30s apart (visibility timeout) on a single `event_id`.
- Check Today: Run read-only log query grouping duplicate charges by `event_id` and computing `max(ts) - min(ts)` + distinct `req_id` count.
- Kill Criterion: If >90% of duplicates are separated by >=30s with a single HTTP `req_id`, discard Explanation A and fix worker ack timeout first.

## Claims & Evidence
- Claim: Webhook handler checks idempotency before starting a DB transaction.
  Status: Verified
  Source: src/webhooks/stripe.ts:44-51
  Quote: "const seen = await db.findEvent(evt.id); if (seen) return 200; await chargeCustomer(evt);"
- Claim: Stripe retries never arrive concurrently within 150ms.
  Status: Unverified
  Note: No primary Stripe SLA guarantees non-overlapping webhook delivery on edge retries.
```

## Install in Orca

Every skill in `skills/*/SKILL.md` is self-contained and works immediately via an Orca share link alone (without cloning this repository).

### Option 1: Install via Orca Share Link

Open Orca → **+** → **New bot** → **From a link…** and paste:

```text
https://share.orca.dev/bots/share/e3a1d45c629549c9a35d42e41d8970cd
```

### Option 2: Copy `SOUL.md` and `skills/` into an Orca bot home

1. In Orca, create a new bot (**+** → **New bot** → **Start from scratch**) named `Sherlock Bot` and note its home folder (for example `bot_home="$HOME/.orca/bots/sherlock-bot"`).
2. Clone this repository and copy `SOUL.md` and `skills/` safely:
   ```sh
   git clone https://github.com/rolottr/orca-sherlock-bot.git
   bot_home="$HOME/.orca/bots/sherlock-bot"   # replace with your bot's actual home folder
   if [ -d "$bot_home/skills" ] && [ -n "$(ls -A "$bot_home/skills" 2>/dev/null)" ]; then
     echo "Refusing to overwrite non-empty $bot_home/skills — back up or merge manually."
   else
     [ -f "$bot_home/SOUL.md" ] && [ ! -f "$bot_home/SOUL.md.bak" ] && cp "$bot_home/SOUL.md" "$bot_home/SOUL.md.bak"
     cp orca-sherlock-bot/SOUL.md "$bot_home/SOUL.md"
     mkdir -p "$bot_home/skills"
     cp -R orca-sherlock-bot/skills/. "$bot_home/skills/"
   fi
   ```

### Optional: Pair with the companion Python toolkit

If you cloned this repository and want deterministic CLI discovery (`discover_clis.py`), SHA-256 commit-before-compare multi-agent runs (`case_runner.py`), and strict Case File validation (`check_case.py`), give Sherlock Bot the absolute path to `tools/` during setup (`Toolkit path:` in `memory/sherlock-config.md`):

```sh
tools_dir="/path/to/orca-sherlock-bot/tools"
test -n "$tools_dir" && python3 -B "$tools_dir/discover_clis.py" --help
test -n "$tools_dir" && python3 -B "$tools_dir/case_runner.py" --help
test -n "$tools_dir" && python3 -B "$tools_dir/check_case.py" --help
```

All scripts use Python 3.9+ standard library only (zero third-party pip packages required).

## Validation & Tests

Run the package validator, built-in negative self-tests, and companion toolkit unit tests locally (also enforced in GitHub Actions CI across Linux Python 3.9/3.12, Windows, `gitleaks`, plus on-demand macOS via `workflow_dispatch`):

```sh
python3 scripts/validate_bot.py
python3 scripts/validate_bot.py --self-test
python3 -B -m unittest discover -s tools/tests -p 'test_*.py' -v
```

## License

MIT License — see [LICENSE](LICENSE).
