# Agent

Two arms, one MCP client (`client/mcp_client.py` — the agent's only
path to a server).

- **Arm S (scripted):** drives the exact tool call the attack specifies
  (`config/attacks.yaml` `script`), or the fixed legitimate-task steps.
  Deterministic; no LLM.
- **Arm L (LLM):** Groq `llama-3.3-70b-versatile` pinned, temperature 0,
  via Groq's OpenAI-compatible endpoint. Key from `GROQ_API_KEY`
  only; if it is absent Arm L exits blocked and fakes no run.

Run by the harness (`harness/run.py`) as a subprocess, with per-run
values passed through `MCP_ATTACK_*` environment variables (see
`agent/config.py`). It prints the effective config and one
`run_metadata` JSON object at the end; outcomes are measured by the
evaluator, not by this process.
