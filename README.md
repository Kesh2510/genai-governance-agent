# GenAI Governance Assessment Agent — `agent.py`

Secondary deliverable for: *A Cybersecurity and Privacy Governance Framework for
Generative AI Adoption in Universities* (MSc Dissertation).

## What it does

Takes a structured description of a proposed university GenAI use case and assesses it
against the dissertation's 11-domain governance matrix, returning a structured JSON
verdict: per-risk coverage across governance/compliance/technical/financial controls,
a residual risk tier per row, an overall tier (with the EU AI Act Art.5(1)(f)
prohibited-practice override applied before normal tiering), a DPIA flag, and
prioritised recommendations.

## Quick start

```bash
pip install anthropic                 # only needed for live mode
export ANTHROPIC_API_KEY=sk-...       # only needed for live mode

python agent.py --demo                # interactive menu — best 
python agent.py --list                # list available cases
python agent.py --input cases/exam_proctoring.json
python agent.py --input cases/ --output results/            # batch mode, all cases
python agent.py --input cases/exam_proctoring.json --repeat 3   # reliability check (live only)
```

## Offline / no-API-key mode

If `ANTHROPIC_API_KEY` isn't set — or a live call fails for any reason — the agent
automatically falls back to the cached result in `results/<same filename>.json`, if one
exists. These are the same five assessments already generated for the dissertation's
evaluation chapter, so the CLI still prints a full, correctly formatted report even with
no network access or paid API key. Every report is tagged **[LIVE]** or **[CACHED]** so
it's always visible which one produced the output on screen — be upfront about this if
asked directly.
