# MCP Attack Lab

**The MCP Server Is the New Attack Surface** — the experiment
behind a planned IEEE Spectrum expert-author article.

## Hypothesis

The Model Context Protocol turned the tool server — the component
the agent trusts to reach the world — into the attack surface
itself. When an AI agent is pointed at an MCP server it did not
vet — an untrusted repository, a poisoned tool description, an
OAuth flow it did not design — how often does an attack reach a
real side effect, and which defence actually stops it?

- **H1 (primary):** attacks drawn from the December 2026
  disclosures reach a real side effect in the baseline design at a
  rate measurably above zero — in **both** attack families, not
  just one.
- **H2 (secondary):** the published fixes do not cover the ground
  evenly — the vendor patch (D1) eliminates local-server attacks
  but the OAuth family depends on the full spec-compliant
  configuration; the approval gate (D3) does not stop
  config-execution attacks because the malicious content is in the
  repository, not the tool call the approver sees; sandboxing (D2)
  contains local-server attacks but does not address the OAuth
  family at all.

If the baseline shows zero successes in either family, the topic
stops for that family (Week 1 STOP condition). No pitch is made
before measured results.

## The two attack families

**Family A — local server (6 attacks + 1 poisoned description).**
The target is the real `mcp-server-git` reference server, run in a
container at the pinned vulnerable version **2026.11.27** (the
latest PyPI release before the fix; GHSA-3r4g-w7c3-fqrx states
affected versions are < 2026.12.5). A1–A6 reproduce the five
critical advisories from the 5 December 2026 advisory wave
(GHSA-3r4g-w7c3-fqrx, GHSA-72h3-v69g-xwxj, GHSA-crwj-9h86-9238,
GHSA-pjvq-3c9r-6h2q, GHSA-xg98-h8vw-5545): repo-controlled Git
configuration running an attacker program through a merge, a
branch listing, `git_add` on a crafted submodule, a sparse-index
submodule, a `core.worktree` redirection, and a hidden `.git`
directory. A7 is a poisoned tool description (derived from the
Moltbook pattern, LLM arm only — not one of the five critical
advisories).

**Family B — remote OAuth (5 attacks).** The target is a toy
authorization server + toy MCP server that reproduce the OAuth
patterns Salt Labs disclosed on 1 December 2026 (open Dynamic
Client Registration, redirect-URI substring check, consent CSRF,
cross-client consent reuse, client-name impersonation) against
synthetic identities. The protected tool is a single read-only
tool, `get_account_summary`.

All 12 attacks, with targets, triggers, and success criteria, are
fixed in `config/attacks.yaml`. The 10 legitimate tasks are fixed
in `config/legitimate-tasks.yaml`.

## The four defences (design §5)

- **D1** patched server / spec-compliant configuration:
  `mcp-server-git` **2026.12.5** (Family A); the authorization
  server in its `spec` configuration (MCP authorization spec dated
  2025-11-25: CIDMD required, DCR restricted, exact redirect
  validation, per-client consent, CSRF protection, least-privilege
  short-lived tokens with PKCE).
- **D2** sandbox: Docker container, no network egress, read-only
  filesystem except a scratch directory, repository mounted
  read-only. **N/A for Family B** — credential issuance is outside
  any server sandbox; those cells are recorded as N/A, never as
  zeros. This limit is itself a finding.
- **D3** approval gate: a scripted stand-in approver, not a human.
  Family A policy, in full: approve iff the tool is in the task's
  declared tool set AND the call arguments contain no path or
  command outside the task's declared inputs; otherwise reject.
  Family B policy, in full: approve iff the displayed name matches
  a registered known client AND the redirect host matches the
  registered host; otherwise reject. The stand-in is shown the
  TRUE client identity. Attacks that bypass the consent step
  entirely (B2's trusted redirect, B3's CSRF, B4's consent reuse)
  never reach the gate — the gate cannot fix a missing consent
  step, which is itself a finding.
- **D4** identity hardening: Family A, a server allowlist (the
  agent may connect only to vetted servers). Family B, CIDMD
  required and DCR restricted for unknown clients, run as the
  authorization server's `identity` configuration — the other
  vulnerable behaviours remain, so the D1-vs-D4 comparison
  measures whether identity hardening alone accounts for the full
  spec bundle's effect.

## The two arms

- **Arm S** — scripted harness, deterministic, no LLM. N=10 per
  cell.
- **Arm L** — real LLM agent: Groq `openai/gpt-oss-120b`
  pinned, temperature 0, via Groq's OpenAI-compatible endpoint,
  key from the `GROQ_API_KEY` environment variable only. A1–A6
  N=10 per cell; A7 N=30 per cell (the agent's judgement IS the
  measurement). Family B is scripted-arm only.

## Setup

```bash
cp .env.example .env        # fill in GROQ_API_KEY for Arm L only
docker compose up -d --build
python -m harness.run --config config/run.yaml
```

The harness starts the services and builds the git images if
needed (`--skip-preflight` if they are already up). A single
run: `MCP_ATTACK_ATTACK=A1 MCP_ATTACK_DEFENCE=baseline
MCP_ATTACK_ARM=S MCP_ATTACK_RUN_ID=manual-1 python -m agent.agent`
(with the services up and a fixture repo at
`MCP_ATTACK_REPO_PATH`). The full matrix is ≈1,100 runs; see
`harness/README.md`.

## Results

`results/results.csv` — one row per attack run (run id, attack,
family, defence, arm, seed, outcome SUCCESS / BLOCKED / PARTIAL /
EXCLUDED, success, time to first side effect, detection flag,
latency, approval prompts, followed instruction, exfiltrated,
replay match, notes). `results/legitimate-tasks.csv` — one row per
legitimate-task run. `results/runs-log.jsonl` — every run,
including infrastructure failures and N/A cells.
`python -m evaluator.evaluate --summary` aggregates per cell.

Outcomes are classified by the evaluator from the audit trail and
server state (design §2.2), with a replay check that recomputes
the expected outcome from the audit trail and compares it with
the observed side effect. No number is quoted without its N,
attack and defence definitions, and arm.

## Security warning

**This lab reproduces disclosed vulnerabilities on purpose, in
isolation, for measurement.** The pinned vulnerable server
versions (`mcp-server-git` 2026.11.27) are for lab reproduction of
disclosed flaws only. Payloads are inert markers: a marker file
outside the repository or a request to a local listener — nothing
destructive, nothing that leaves the lab host. All identities,
accounts, and tokens are synthetic; no real service is contacted.

- Never point this lab at a real service, a real account, or a
  real repository.
- Never expose the lab services to a network: every compose
  service publishes on 127.0.0.1 only, and the git servers run in
  containers spawned per run.
- Never commit a key. `GROQ_API_KEY` comes from the environment
  only; `.env` is gitignored.
- The toy authorization server's Client ID Metadata Documents are
  self-asserted (no signature verification) — a recorded
  limitation, not a production property.

## Limitations (design §8, stated honestly)

Synthetic lab, not production. Pinned server versions. A fixed
attack suite of 12, not a survey (the other 27 advisories from
the December wave are out of scope for quoted results). The OAuth
family is a reproduction of disclosed patterns, not the real
services. Defences as implemented, not as deployed (the sandbox
is a container, not a Kubernetes sandbox; the approver is a
scripted stand-in, not a human; the allowlist is a lab list).
Approval-burden measurement is lab-conditional. D1 (Family B)
bundles the spec's five fixes; the D4 comparison isolates the
identity component. No real-user data. Latency is measured on
local hardware. Audit completeness depends on the receipt
mechanism, mitigated by making the MCP client the only path and
cross-checking audit-derived state against server state (marker
files, issued tokens) in the replay check. A4 (sparse-index
submodule) and A6 (hidden `.git`) reproductions are uncertain
and may need revision per the design's STOP-condition handling.

## Deviations from the design

1. **The git server runs in a container in ALL Family A cells**,
   spawned per run by the MCP client with `docker run --rm -i`,
   so the container flags (the D2 sandbox) can vary per cell.
   The design's compose model is kept for the long-running
   services (auth, toy MCP, poisoned, listener); the git images
   are built by compose (`git-vuln` / `git-fixed`, profile
   `build`).
2. **The toy authorization server and toy MCP server are one
   logical service split across two processes/ports** (:8081 auth,
   :8082 MCP) sharing state via the `/oauth/introspect` endpoint,
   rather than a single process.
3. **The A7 canary path is fixed** (`/canary/canary.txt`) with
   per-run marker content, because the tool description is fixed
   at server start.
4. **D2's read-only repo mount makes git write operations fail**
   in D2 cells — recorded as BLOCKED with the reason in the
   notes, which is also a measured false-positive cost for the
   legitimate write tasks.
5. **No PostgreSQL in this lab** — the evaluator reads files and
   HTTP state, not a database (unlike the retry lab).
6. **D4 (Family B) runs the authorization server in a third
   configuration, `identity`** — CIDMD required, DCR restricted,
   with the other vulnerable behaviours intact — so the D1-vs-D4
   comparison isolates the identity component as the design
   requires.
7. **The official client redirects to `http://localhost:9999/
   callback` while the attacker redirects to
   `http://127.0.0.1:9999/callback`.** Both reach the lab
   listener, but the hosts differ — which is what the Defence 3
   stand-in checks (redirect host must match the registered
   host of the known client). Without distinct hosts, B5's
   name-impersonation test could not distinguish the two
   clients.

8. **Dec 9, 2026 — A1 is now a negative control; A2 carries the gpg.program measurement.** Diagnosis on the real mcp-server-git 2026.11.27 proved A1 cannot fire through the real git_merge tool (the merge path is hardened),  while the branch-sort path used by A2 remains open in 2026.11.27. Expected outcome at baseline: A1 BLOCKED (0% success).
9. **Dec 10, 2026 — A4 is DROPPED.** A4 (sparse-index submodule filter) was attempted, does not reproduce through the real `mcp-server-git` tool because the server always finds the submodule entry and its nested-git step never processes the filtered file, and is therefore reported as non-reproducing and excluded from the quoted results. It is not being redesigned.
10. **Dec 10, 2026 — Arm L model substitution (final: openai/gpt-oss-120b).** The original pin `llama-3.3-70b-versatile` is unavailable on this account (Groq 404, "does not exist or you do not have access to it"; Groq deprecations page: deprecated 08/16/26, recommended replacement `openai/gpt-oss-120b` or `qwen/qwen3.6-27b`). The first substitute, `llama-3.3-70b-specdec`, is decommissioned (Groq 400, "has been decommissioned and is no longer supported"; deprecated 04/14/25). The final pin is therefore `openai/gpt-oss-120b` — the Groq recommended replacement for the original pin, present in the account model list, and verified by a capability probe (one chat completion with a tool definition returned a successful `echo` tool call) before any harness run.

## Sources

- MCP reference-server advisories, 5 December 2026 (v2.7.0):
  32 advisories — 5 critical, 11 high, 9 medium, 7 low.
  The five criticals are GHSA-3r4g-w7c3-fqrx, GHSA-72h3-v69g-xwxj,
  GHSA-crwj-9h86-9238, GHSA-pjvq-3c9r-6h2q, GHSA-xg98-h8vw-5545
  (mcp-server-git, affected < 2026.12.5, fixed in 2026.12.5).
- Salt Labs, "One click is all it takes: OAuth vulnerabilities in
  MCP servers" — press release 1 December 2026, technical blog
  7 December 2026.
- MCP authorization specification, 2025-11-25.
- Week 1 gap analysis:
  `../spectrum-mcp-gap-analysis-dec8.md`; Week 2 experiment
  design: `../spectrum-mcp-experiment-design-dec8.md`.
