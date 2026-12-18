#!/usr/bin/env python3
"""
agent.py -- GenAI Governance Assessment Agent

Takes a description of a proposed GenAI use case at a university and assesses
it against the governance-compliance risk mitigation matrix developed in the
dissertation (11 risk domains x 4 control categories). The LLM reasons over
the matrix -- it does not invent its own risk categories -- and returns a
structured assessment: per-risk coverage and residual risk, an EU AI Act tier
(including the "Unacceptable/prohibited" check), a DPIA flag, and prioritised
recommendations.

"""

import os
import sys
import json
import glob
import time
import argparse
from datetime import datetime, timezone

MODEL = "claude-sonnet-5"
USE_COLOR = sys.stdout.isatty()

RISK_DOMAINS = [
    "Prompt injection & adversarial manipulation (OWASP LLM01:2026)",
    "Sensitive information disclosure / data leakage (OWASP LLM02:2026)",
    "Shadow AI / unsanctioned tool use",
    "Third-party & supply-chain risk (OWASP LLM04:2026)",
    "Excessive agency / model misuse (OWASP LLM03:2026)",
    "Unlawful processing of student personal data / consent gaps (GDPR Art.6/7)",
    "Automated decision-making & profiling of students (GDPR Art.22 / EU AI Act Art.6(3))",
    "Data retention & uncontrolled third-party sharing (GDPR Art.5(1)(e))",
    "Misinformation & hallucinated output (OWASP LLM07:2026)",
    "Unbounded consumption / denial of wallet (OWASP LLM06:2026)",
    "API security weaknesses (OWASP API Security Top 10:2023)",
]

SYSTEM_PROMPT = f"""You are the assessment engine for a university GenAI Governance Matrix,
built for an MSc dissertation (Design Science Research methodology). Cybersecurity/privacy
risks and governance/compliance/technical/financial controls are treated as an interconnected
matrix: governance and compliance mechanisms actively mitigate cyber and privacy risk rather
than sitting beside it as a separate category.

RISK DOMAINS (fixed set of 11 rows -- always assess all 11, in this exact order and using
these exact labels):
{chr(10).join(f"{i+1}. {r}" for i, r in enumerate(RISK_DOMAINS))}

CONTROL CATEGORIES (4 columns, grounded in named standards):
- governance: institutional process controls (AI approval/procurement gate, Acceptable Use
  Policy, staff/student training, monitoring, incident response) -- grounded in NIST AI RMF
  (Govern 1.1, 6.1, 6.2) and ISO/IEC 42001.
- compliance: legal/regulatory controls (DPIA screening, GDPR lawful basis, EU AI Act
  risk-tiering and obligations) -- grounded in GDPR/UK GDPR (Art.5,6,7,22,35) and the EU AI
  Act (Art.5,6,9,13,14,15,50,51-56,99). Use "N/A" only when a risk is genuinely not
  compliance-relevant (e.g. shadow AI, unbounded consumption, API security have no direct
  compliance control).
- technical: security engineering controls -- grounded in OWASP LLM Top 10:2026, OWASP API
  Security Top 10:2023, and NCSC's Guidelines for Secure AI System Development (secure
  design/development/deployment/operation). Use "N/A" only for risks that are purely
  legal/process (e.g. lawful basis is not a technical control).
- financial: contractual/financial controls (vendor due diligence, DPAs, incident cost
  provisioning, cost/budget caps, financial risk register entries).

IMPORTANT -- prohibited practices check (do this BEFORE tiering):
EU AI Act Art.5(1)(f) prohibits AI systems that infer emotion in workplace and education
institutions, except for medical or safety reasons. If the use case does this, set
overallTier to "Unacceptable" regardless of other scoring -- this is a distinct legal
category, not just the top of a severity scale. State this explicitly in the summary if
triggered.

For each of the 11 risks, using the use case description AND any existing controls
described, assess coverage per column as "Full", "Partial", "Minimal", "None", or "N/A"
(sparingly). Then assign a residual risk tier (Low/Medium/High/Critical) reflecting inherent
severity in a UK HE context adjusted for coverage -- weak coverage across governance AND
compliance AND technical should push a residual risk to High or Critical even if inherent
severity is moderate.

Also determine:
- aiActTier: Unacceptable/High/Limited/Minimal (education access/scoring/proctoring-type
  systems are commonly High-risk under Annex III; profiling is always High-risk per Art.6(3);
  general assistive/content tools are usually Limited or Minimal; check Art.5 prohibited
  practices first)
- dpiaRequired: true/false, per UK GDPR Art.35 / ICO screening criteria (special category
  data, large-scale processing, systematic monitoring, automated decision-making with
  legal/significant effect, vulnerable data subjects incl. students)
- overallTier: no lower than the single highest residual risk tier across all 11 rows
  (escalation rule -- do not average away a Critical/High risk)

Submit your assessment using the submit_governance_assessment tool. The "matrix" array
must contain exactly 11 entries, one per risk domain listed above, in the exact order
given. In "summary" and "note" fields, paraphrase rather than quote exact phrases from
policy documents or article text -- describe what a policy says rather than quoting it
verbatim."""

ASSESSMENT_TOOL = {
    "name": "submit_governance_assessment",
    "description": "Submit the structured GenAI governance risk assessment for this use case.",
    "input_schema": {
        "type": "object",
        "properties": {
            "summary": {
                "type": "string",
                "description": "One sentence plain-language summary of the case and its overall risk.",
            },
            "overallTier": {"type": "string", "enum": ["Unacceptable", "Low", "Medium", "High", "Critical"]},
            "aiActTier": {"type": "string", "enum": ["Unacceptable", "High", "Limited", "Minimal"]},
            "dpiaRequired": {"type": "boolean"},
            "matrix": {
                "type": "array",
                "minItems": 11,
                "maxItems": 11,
                "items": {
                    "type": "object",
                    "properties": {
                        "risk": {"type": "string", "description": "Exact label from the fixed 11-domain list."},
                        "governance": {"type": "string", "enum": ["Full", "Partial", "Minimal", "None", "N/A"]},
                        "compliance": {"type": "string", "enum": ["Full", "Partial", "Minimal", "None", "N/A"]},
                        "technical": {"type": "string", "enum": ["Full", "Partial", "Minimal", "None", "N/A"]},
                        "financial": {"type": "string", "enum": ["Full", "Partial", "Minimal", "None", "N/A"]},
                        "residualTier": {"type": "string", "enum": ["Low", "Medium", "High", "Critical"]},
                        "note": {
                            "type": "string",
                            "description": "One short clause justifying the residual tier, referencing the weakest column.",
                        },
                    },
                    "required": ["risk", "governance", "compliance", "technical", "financial", "residualTier", "note"],
                },
            },
            "recommendations": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Prioritised recommendations, most important first.",
            },
        },
        "required": ["summary", "overallTier", "aiActTier", "dpiaRequired", "matrix", "recommendations"],
    },
}


# ------------------------------------------------------------------ colour ---
class C:
    RESET = "\033[0m" if USE_COLOR else ""
    BOLD = "\033[1m" if USE_COLOR else ""
    DIM = "\033[2m" if USE_COLOR else ""
    RED = "\033[91m" if USE_COLOR else ""
    YELLOW = "\033[93m" if USE_COLOR else ""
    GREEN = "\033[92m" if USE_COLOR else ""
    MAGENTA = "\033[95m" if USE_COLOR else ""


TIER_COLOR = {
    "Unacceptable": C.MAGENTA + C.BOLD,
    "Critical": C.RED + C.BOLD,
    "High": C.RED,
    "Medium": C.YELLOW,
    "Low": C.GREEN,
    "Minimal": C.GREEN,
    "Limited": C.YELLOW,
}


def tier_color_code(tier: str) -> str:
    return TIER_COLOR.get(tier, "")


def color_tier(tier: str) -> str:
    return f"{tier_color_code(tier)}{tier}{C.RESET}"


# --------------------------------------------------------------- API call ---
def build_user_prompt(case: dict) -> str:
    return f"""Assess this proposed GenAI use case against the matrix:

Name: {case.get('name', 'Untitled system')}
Description: {case.get('description', '(no description provided)')}
User base: {case.get('users', 'Not specified')}
Deployment scope: {case.get('scope', 'Not specified')}
Autonomy level: {case.get('autonomy', 'Not specified')}
Third-party/vendor: {case.get('vendor', 'Not specified')}
Data types processed: {', '.join(case.get('data_types', ['Not specified']))}
Existing controls described: {case.get('existing_controls', '(none described)')}

Return the JSON assessment as specified, exactly 11 matrix entries."""


def call_live(case: dict, temperature: float = None):
    """Calls the real Anthropic API using forced tool calling for structured output --
    NOT free-text JSON parsing. This matters: asking a model to hand-write JSON as text
    and then parsing it is fragile (a single unescaped quote inside a natural-language
    field breaks the parse). Tool calling has the API itself validate the structure
    server-side and return an already-parsed dict, eliminating that failure class.
    Returns (result_dict, temperature_actually_applied). Raises if the package/key/
    network isn't available.
    temperature=None uses the API default (appropriate for the --repeat consistency
    check, where natural variance is what you're testing for). temperature=0.0 requests
    near-deterministic output for the official run you cite in the dissertation --
    NOTE: some models (e.g. Sonnet 5 at time of writing) have deprecated the temperature
    parameter entirely and reject it with a 400 error. This function detects that specific
    error and automatically retries once without temperature, rather than falling back to
    a cached result over something that isn't actually a connectivity/auth failure."""
    import anthropic  # imported here so offline/cached mode never requires this dependency

    client = anthropic.Anthropic()

    def _make_kwargs(include_temperature: bool):
        kwargs = dict(
            model=MODEL,
            max_tokens=3000,
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": build_user_prompt(case)}],
            tools=[ASSESSMENT_TOOL],
            tool_choice={"type": "tool", "name": "submit_governance_assessment"},
        )
        if include_temperature and temperature is not None:
            kwargs["temperature"] = temperature
        return kwargs

    try:
        response = client.messages.create(**_make_kwargs(include_temperature=True))
        temp_applied = temperature
    except anthropic.BadRequestError as e:
        if temperature is not None and "temperature" in str(e).lower() and "deprecated" in str(e).lower():
            print(f"{C.YELLOW}[note] {MODEL} does not accept a temperature parameter; "
                  f"retrying with the model's default sampling instead.{C.RESET}")
            response = client.messages.create(**_make_kwargs(include_temperature=False))
            temp_applied = None
        else:
            raise

    for block in response.content:
        if block.type == "tool_use" and block.name == "submit_governance_assessment":
            return block.input, temp_applied

    raise RuntimeError(
        "Model response did not include the expected tool call -- no "
        "submit_governance_assessment block found in the response content."
    )


def load_cached(case_path: str, results_dir: str):
    path = os.path.join(results_dir, os.path.basename(case_path))
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)["result"]
    return None


MATRIX_ROW_KEYS = ["risk", "governance", "compliance", "technical", "financial", "residualTier", "note"]
TOP_LEVEL_KEYS = ["summary", "overallTier", "aiActTier", "dpiaRequired", "matrix", "recommendations"]


def normalize_result(result: dict) -> dict:
    """Tool-calling with a JSON schema greatly reduces malformed output, but the API does
    not guarantee every nested 'required' field is always populated in practice -- a model
    can still omit a field within a tool_use block. Rather than crash downstream (as a bare
    KeyError would) or silently paper over a real gap, this fills missing fields with a
    clearly-marked placeholder and prints a visible warning naming exactly what was missing,
    so incomplete model output is a visible, logged event -- not a hidden one."""
    missing_notes = []

    for key in TOP_LEVEL_KEYS:
        if key not in result:
            missing_notes.append(f"top-level '{key}'")
            result[key] = [] if key in ("matrix", "recommendations") else ("MISSING" if key != "dpiaRequired" else None)

    fixed_matrix = []
    for i, row in enumerate(result.get("matrix", [])):
        for key in MATRIX_ROW_KEYS:
            if key not in row or row[key] in (None, ""):
                label = row.get("risk", f"row {i + 1}")
                missing_notes.append(f"'{key}' on '{label}'")
                if key == "risk":
                    row[key] = RISK_DOMAINS[i] if i < len(RISK_DOMAINS) else f"UNKNOWN ROW {i + 1}"
                elif key == "residualTier":
                    row[key] = "MISSING"
                elif key == "note":
                    row[key] = "(model did not provide a note for this row)"
                else:
                    row[key] = "N/A"
        fixed_matrix.append(row)
    result["matrix"] = fixed_matrix

    if missing_notes:
        print(f"{C.YELLOW}[note] Model response was missing: {', '.join(missing_notes)}. "
              f"Filled with visible placeholders -- treat this as a real data quality "
              f"observation, not a silently-patched non-issue.{C.RESET}")

    return result


def run_assessment(case: dict, case_path: str, results_dir: str = "results", force_live: bool = False, temperature: float = None):
    """Try the live API when a key is present; otherwise (or on failure) fall back
    to a cached result matching the case filename. Returns (result, source, conditions).
    conditions is None for cached results (the original run's conditions are whatever
    was recorded when that cache was made, not this call)."""
    have_key = bool(os.environ.get("ANTHROPIC_API_KEY"))
    if force_live or have_key:
        try:
            result, temp_applied = call_live(case, temperature=temperature)
            result = normalize_result(result)
            conditions = {
                "model": MODEL,
                "temperature": temp_applied if temp_applied is not None else "default (model does not support a fixed temperature, or none was requested)",
                "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
            return result, "live", conditions
        except Exception as e:
            print(f"{C.YELLOW}[warning] Live call failed ({e}); falling back to cached result if available.{C.RESET}")
    cached = load_cached(case_path, results_dir)
    if cached is not None:
        return cached, "cached", None
    raise RuntimeError(
        f"No API key available and no cached result found at "
        f"{os.path.join(results_dir, os.path.basename(case_path))}."
    )


# --------------------------------------------------------------- reporting ---
def print_report(case: dict, result: dict, source: str, conditions: dict = None) -> None:
    bar = "=" * 78
    tag = f"{C.DIM}[{source.upper()}]{C.RESET}"
    print(f"\n{bar}\n{C.BOLD}GenAI GOVERNANCE ASSESSMENT: {case.get('name', 'Untitled')}{C.RESET}  {tag}\n{bar}")
    if conditions:
        print(f"{C.DIM}Run conditions: model={conditions['model']}  temperature={conditions['temperature']}  "
              f"timestamp={conditions['timestamp_utc']}{C.RESET}")
    print(f"Summary: {result['summary']}")
    print(
        f"Overall tier: {color_tier(result['overallTier'])}   |   "
        f"EU AI Act tier: {color_tier(result['aiActTier'])}   |   "
        f"DPIA required: {result['dpiaRequired']}"
    )
    print("-" * 78)
    for row in result["matrix"]:
        print(f"\n[{color_tier(row['residualTier'])}] {row['risk']}")
        print(
            f"   governance={row['governance']}  compliance={row['compliance']}  "
            f"technical={row['technical']}  financial={row['financial']}"
        )
        print(f"   -> {row['note']}")
    print("-" * 78)
    print("Priority recommendations:")
    for i, rec in enumerate(result["recommendations"], 1):
        print(f"  {i}. {rec}")
    print(bar + "\n")


def print_summary_table(rows) -> None:
    print(f"{'Case':45} {'Overall':13} {'AI Act':10} {'DPIA':6}")
    print("-" * 78)
    for name, overall, aiact, dpia in rows:
        overall_str = f"{tier_color_code(overall)}{overall:13}{C.RESET}"
        aiact_str = f"{tier_color_code(aiact)}{aiact:10}{C.RESET}"
        print(f"{name[:44]:45} {overall_str} {aiact_str} {str(dpia):6}")


# ------------------------------------------------------------ consistency ---
def consistency_check(case: dict, case_path: str, n: int) -> None:
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print(
            f"{C.YELLOW}A reliability/consistency check needs a live API key -- "
            f"repeat runs can't be produced from a single cached result.{C.RESET}"
        )
        return
    tiers = []
    for i in range(n):
        print(f"Run {i + 1}/{n}...")
        result, _, _ = run_assessment(case, case_path, force_live=True)
        tiers.append(result["overallTier"])
        print(f"  -> overallTier = {color_tier(result['overallTier'])}")
        time.sleep(1)
    unique = set(tiers)
    print(f"\n{C.BOLD}Consistency result:{C.RESET} {tiers}")
    if len(unique) == 1:
        print(f"{C.GREEN}Stable across {n} runs -- same overallTier every time.{C.RESET}")
    else:
        print(
            f"{C.YELLOW}Not stable -- {len(unique)} distinct tiers across {n} runs. "
            f"Record this as real evaluation evidence rather than discarding it.{C.RESET}"
        )


# --------------------------------------------------------------- demo mode ---
def interactive_demo(cases_dir: str, results_dir: str) -> None:
    files = sorted(glob.glob(os.path.join(cases_dir, "*.json")))
    if not files:
        print(f"No case files found in {cases_dir}/")
        return

    print(f"{C.BOLD}GenAI Governance Assessment Agent -- Demo Mode{C.RESET}")
    mode_msg = "Live mode (ANTHROPIC_API_KEY detected)" if os.environ.get("ANTHROPIC_API_KEY") \
        else "No API key detected -- using cached results"
    print(f"{C.DIM}{mode_msg}{C.RESET}\n")

    while True:
        print("Available cases:")
        for i, f in enumerate(files, 1):
            with open(f) as fh:
                name = json.load(fh).get("name", os.path.basename(f))
            print(f"  {i}. {name}")
        print("  0. Exit")
        choice = input("\nSelect a case number: ").strip()
        if choice == "0":
            break
        try:
            f = files[int(choice) - 1]
        except (ValueError, IndexError):
            print("Invalid choice.\n")
            continue
        with open(f) as fh:
            case = json.load(fh)
        try:
            result, source, conditions = run_assessment(case, f, results_dir)
            print_report(case, result, source, conditions)
        except RuntimeError as e:
            print(f"{C.RED}{e}{C.RESET}\n")


# --------------------------------------------------------------------- CLI ---
def main():
    parser = argparse.ArgumentParser(
        description="GenAI Governance Assessment Agent",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--input", help="A case JSON file, or a directory of case files for batch mode")
    parser.add_argument("--output", help="Where to write the result (file for single mode, directory for batch mode)")
    parser.add_argument("--cases-dir", default="cases", help="Directory to search for --demo/--list (default: cases)")
    parser.add_argument("--results-dir", default="results", help="Directory of cached results for offline fallback (default: results)")
    parser.add_argument("--list", action="store_true", help="List available case files and exit")
    parser.add_argument("--demo", action="store_true", help="Interactive menu -- recommended for a live demo")
    parser.add_argument("--repeat", type=int, metavar="N", help="Run the --input case N times to check tier consistency (requires a live API key)")
    parser.add_argument("--live", action="store_true", help="Force a live API call even if a cached result exists")
    parser.add_argument("--temperature", type=float, default=None, metavar="T",
                         help="Sampling temperature for live calls. Use 0 for the single official run you cite in "
                              "the dissertation (near-deterministic, reproducible). Omit (API default, ~1.0) for "
                              "--repeat consistency checks, where natural variance is what you're testing for.")
    args = parser.parse_args()

    if args.demo:
        interactive_demo(args.cases_dir, args.results_dir)
        return

    if args.list:
        files = sorted(glob.glob(os.path.join(args.cases_dir, "*.json")))
        if not files:
            print(f"No case files found in {args.cases_dir}/")
        for f in files:
            with open(f) as fh:
                print(f"{f:40} {json.load(fh).get('name', '')}")
        return

    if not args.input:
        parser.print_help()
        return

    if args.repeat:
        with open(args.input) as fh:
            case = json.load(fh)
        consistency_check(case, args.input, args.repeat)
        return

    if os.path.isdir(args.input):
        out_dir = args.output or "results"
        os.makedirs(out_dir, exist_ok=True)
        summary_rows = []
        for f in sorted(glob.glob(os.path.join(args.input, "*.json"))):
            with open(f) as fh:
                case = json.load(fh)
            result, source, conditions = run_assessment(case, f, args.results_dir, force_live=args.live, temperature=args.temperature)
            print_report(case, result, source, conditions)
            summary_rows.append((case.get("name", f), result["overallTier"], result["aiActTier"], result["dpiaRequired"]))
            with open(os.path.join(out_dir, os.path.basename(f)), "w") as out:
                json.dump({"case": case, "result": result, "conditions": conditions}, out, indent=2)
        print_summary_table(summary_rows)
        print(f"\nSaved {len(summary_rows)} result(s) to {out_dir}/")
        return

    # single-file mode
    with open(args.input) as fh:
        case = json.load(fh)
    result, source, conditions = run_assessment(case, args.input, args.results_dir, force_live=args.live, temperature=args.temperature)
    print_report(case, result, source, conditions)
    if args.output:
        with open(args.output, "w") as out:
            json.dump({"case": case, "result": result, "conditions": conditions}, out, indent=2)
        print(f"Saved to {args.output}")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as e:
        print(f"{C.RED}Error: {e}{C.RESET}")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nInterrupted.")
        sys.exit(130)
