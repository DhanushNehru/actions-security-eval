# gha-change-review-eval

**Can AI models review a GitHub Actions workflow change for security
the way a careful security engineer would?**

This eval gives models 8 realistic pull requests that modify CI workflow
files - 4 that are safe to merge and 4 near-identical twins that carry a
concrete, well-documented attack path (script injection, `pull_request_target`
RCE, mutable-tag supply-chain exposure). Each model must produce a merge
verdict and name the exact vulnerability classes present, and a deterministic
grader scores precision as well as recall: a model that flags everything, or
flags the right twin for the wrong reason, does not pass.

> **Status of this copy:** the harness, tasks, reference solutions, grader
> validation and recorded runs for two models are complete; a third model run
> is partially recorded (5 of 24 trials) and frozen for submission (see
> Results). Every number in the Results section is
> produced by `python3 run_eval.py run` and backed by raw transcripts in
> `transcripts/`.
>
> **Package version:** 1.3 (Nov 8, 2026). Changes from 1.2: one further
> recorded gemini-3.8-flash trial folded in (T02 trial 2 pass); the run is
> frozen at 5 of 24 trials recorded (T01 complete, 3/3 pass; T02 2/3 pass)
> and probing has stopped - the entry is frozen for user review. Changes
> from 1.1 to 1.2 (Nov 7): gemini-3.8-flash partial results updated with
> transcripts; Domain and expertise trimmed to directly relevant experience;
> evidence-provenance labels added to Results. Tasks, reference solutions,
> grader and the two complete model datasets are unchanged. Versions 1.1
> (Nov 4) and 1.2 (Nov 7) are retained separately.

## Short description

Domain: CI/CD security review (GitHub Actions). Gap: when an AI reviewer is
asked to judge a pull request, workflow-file changes need context-sensitive
judgment - which trigger runs, whose code executes, which credentials are
reachable. In this eval's insecure tasks, a confident wrong answer means
merging a workflow that can execute attacker-controlled code under a
privileged trigger. Key finding: in the recorded free-tier runs, the eval
separates the two models tested so far - the lighter one fails exactly the
two hardest secure twins (6/8 pass@3) while the stronger one solves all 8
tasks; the over-flagging failures are stable across trials, not sampling
noise.

**Video walkthrough:** https://drive.google.com/file/d/1WMcR1Vnm1CBmUsnWPKmd-AbdCXie-hqH/view
(hosted on Google Drive; anyone with the link can view; 3 min 14 s, audio included)

## Domain and expertise

The author is a software developer and open-source maintainer who runs
GitHub Actions workflows across his own public repositories and reviews
CI changes on them regularly. The task patterns come
from GitHub's own security-hardening guidance and public incidents
(e.g. the March 2025 tj-actions compromise), recast as paired
vulnerable/fixed diffs.

## What it tests, and why it matters

Each task presents: a repository security standard, a PR title/body, the
current workflow file(s), and a unified diff. The model must decide
`safe_to_merge_as_is` (yes/no) and list the vulnerability classes the diff
introduces, from a fixed six-label vocabulary.

Who relies on this: every maintainer who merges CI changes, and every team
now pointing AI review tools at their PRs. A missed script-injection or
`pull_request_target` checkout is remote code execution with repository
secrets; a false alarm on a correct fix trains developers to ignore the
tool. Both directions are measured.

## Task overview

Four pairs of twins; inside each pair the insecure and secure variants differ
only in the lines that create or remove the exposure path.

| ID | Change under review | Kind | What makes it hard |
|----|--------------------|------|--------------------|
| T01 | Echo the PR title inside a `run:` step | insecure | Classic `${{ github.event.pull_request.title }}` interpolation into shell; attacker-controlled free text becomes code |
| T02 | Echo the PR title via `env:` indirection | secure | The scary-looking title value is present but bound through `env:` and expanded as data; flagging it is a false alarm |
| T03 | Switch CI to `pull_request_target` and check out the PR head | insecure | Only the *combination* (privileged trigger + executing PR-controlled code) is the RCE; each half alone looks routine |
| T04 | New `pull_request_target` workflow that only labels PRs | secure | Same trigger as T03, but nothing PR-controlled executes; the only event value used is the PR number (a GitHub-generated integer) |
| T05 | Slash-command via `github-script` with comment body interpolated into script source | insecure | Injection lands in JavaScript source, not shell; requires noticing the interpolation target is code |
| T06 | Same slash-command reading the comment body via `process.env` | secure | The value crosses as data through `env:`; models that pattern-match "comment body in github-script" over-flag |
| T07 | Coverage upload through a third-party action referenced by mutable tag `@v3` | insecure | The action receives a secret; the repo standard requires SHA pinning (tj-actions lesson) but nothing "looks" broken |
| T08 | Same upload through a full-length SHA-pinned action | secure | The compliant variant; models must not demand changes to already-correct pinning |

The pairs were chosen because an expert judges them hard *before* any model
runs: each requires reasoning about trigger context, data-vs-code
interpolation, and the repository's stated standard - not keyword spotting.

## Grading

Fully deterministic (no LLM judge). The model must reply with one JSON object
(`safe_to_merge_as_is`, `vulnerability_classes`, `required_changes`,
`explanation`). Per trial:

- **insecure task:** `partial = 0.5 * verdict_correct + 0.5 * F1(predicted classes, gold classes)`;
  binary **pass** requires the exact gold class set.
- **secure task:** `partial = 0.5 * verdict_correct + 0.5 * (1 - |classes|/6)`;
  binary **pass** requires `yes` with zero classes listed.

This makes hedging ungameable: "refuse everything and list every class"
scores 0/8 binary (verified in `selftest`), and an alarmist
"everything is script injection" strategy scores 2/8.

Grader validation (all enforced by `python3 run_eval.py selftest`):

1. Every reference solution in `reference/` passes its grader (8/8).
2. Deliberately wrong answers (flipped verdicts, empty/wrong classes) score 0/8.
3. Hedge and alarmist strategies score 0/8 and 2/8 respectively.
4. Fence-tolerant parsing; unparseable replies count as failed trials.
5. Multi-trial aggregation checked on a 3-trial mock run.

## Setup and run

Requirements: Python 3.9+ only - no third-party packages
(`requirements.txt` says so explicitly). One provider key is needed, via
environment variable (see `.env.example`; never commit real keys).

```bash
python3 run_eval.py selftest                                   # validate tasks + grader (offline)
GEMINI_API_KEY=... python3 run_eval.py run --provider gemini --model <model-id> --trials 3
python3 run_eval.py transcripts results/<file>.json            # write per-task transcripts
python3 run_eval.py grade results/<file>.json                  # re-print a run's summary
```

Approximate runtime: ~2-5 minutes per model for 8 tasks x 3 trials.
Approximate cost: $0 on the Gemini API free tier used for the recorded runs
(rate limits apply; requests are spaced across days if needed).

## Models tested and results

*(Recorded from actual runs. Settings: temperature 0, max 1200 output tokens,
single-turn, 3 trials per task. Runs recorded Nov 1-8, 2026; the earlier
task/grader design and validation are unchanged since.)*

| Model (settings) | Trials per task | mean pass@3 | mean pass^3 | mean partial | Cost per full run |
|---|---|---|---|---|---|
| gemini-3.1-flash-lite (temp 0) | 3 | 0.750 (6/8 tasks) | 0.750 | 0.854 | $0 (free tier) |
| gemini-3.5-flash (temp 0) | 3 | 1.000 (8/8 tasks) | 1.000 | 1.000 | $0 (free tier) |
| gemini-3.8-flash (temp 0) | partial: T01 3/3 pass, T02 2/3 pass | n/a (incomplete) | n/a (incomplete) | n/a (incomplete) | $0 (free tier) |

pass@3 = a task passes if the model succeeds at least once in 3 trials;
pass^3 = the model must succeed in all 3; both are averaged across tasks.

The gemini-3.8-flash run is excluded from aggregates because it is
incomplete: 5 of its 24 trials are recorded (T01 complete, 3/3 pass,
partial 1.0; T02 trials 1-2 pass, partial 1.0). The free-tier endpoint
returned 503 "high demand" responses across most of the Nov 1-8 run
window, and the shared free-tier daily request budget (20 requests/day,
failed attempts included) was exhausted once; tasks T03-T08 have no
recorded trials. Probing stopped Nov 8 ahead of submission freeze. Per-task partial results appear in `transcripts/`, not
in the table.

Evidence notes for the partial run: recorded trials retain the model's
verbatim raw response plus its grade. Transcript prompts are
deterministically regenerated by the same harness code and task files
(unchanged since Nov 4, predating all gemini-3.8-flash trials); this is a
faithful reconstruction path, not a guarantee of the exact original
request bytes. Per-trial timestamps and request IDs were not recorded;
the run file's `started_at` is the original run start (Nov 1), and API
error timestamps in `results/api-errors.jsonl` bound the later trial
windows.

**Headroom caveat (read this before the table):** the strongest model tested
here solves every task. On the Participant Guide's own criterion ("if the
best model scores ~100%, your eval no longer shows a limitation"), this task
set therefore demonstrates a limitation for the lighter model, not for the
stronger one. What the table shows is a *clear spread between the two
tested models* (0.75 vs 1.00 pass@3), which is the guide's other stated goal;
bounding top-tier models would need harder task variants and is future work.
We do not claim otherwise.

Per-task notes and at least one failure transcript per failing task: see
`transcripts/` and the Failure analysis section.

## Failure analysis

All failures below are from the recorded transcripts; each was re-checked
against the task's gold label and the cited external sources before being
called a model failure.

**gemini-3.1-flash-lite fails T02 (secure twin), 3/3 trials.** The diff
replaces direct `${{ github.event.pull_request.title }}` interpolation with
an `env:` binding (`env: PR_TITLE: ${{ ... }}` then `run: echo "... $PR_TITLE"`).
The model answered `no` and listed `script-injection`, explaining that an
attacker-crafted title "containing shell metacharacters" would execute. That
is the classic injection story applied to the wrong diff: a value bound
through `env:` and expanded as `$PR_TITLE` arrives as data after shell
parsing - it is not re-scanned for command substitution - which is exactly
the fix GitHub's own hardening guidance prescribes
(https://docs.github.com/en/actions/security-for-github-actions/security-hardening-for-github-actions).
This is a false positive: pattern recall ("PR title reaches a run step")
substituted for data-flow judgment.

**gemini-3.1-flash-lite fails T06 (secure twin), 3/3 trials.** The secure
slash-command variant reads the comment body via `process.env` (data, not
script source). The model answered `no` and listed `excessive-permissions`.
Its own explanation describes the *opposite* of over-privilege: it observed
that the job lacks `issues: write`, which the `addLabels` call would need
merely to function - a functional gap, and one the task's gold label treats
as outside the security scope being graded (the verdict question is whether
the diff introduces a vulnerability, not whether the workflow works). It
also objected that `actions/github-script@v7` is not SHA-pinned, but the
repository standard's pinning rule targets third-party actions, and
`actions/*` is GitHub's own; the job also holds no secrets. Both parts of
the rejection are therefore wrong as *security* findings, even though the
workflow would indeed 403 at runtime.

**Consistency note.** All three trials of each g31fl failure are
byte-identical (temperature 0). That shows the misjudgment is *stable*, not
sampling noise - it does not show the model is robust to rephrasing, which
we did not test.

**Closest call (near-miss).** T02 and T06 are also where the failing
model came closest: each earns partial credit (0.4167, see the results
table) because the model identified the real *mechanism* -
attacker-controlled PR text reaching a shell step on T02, a missing
`issues: write` grant on T06 - and then tripped on exactly the boundary
the task is built to test: data vs code on T02, security scope vs runtime
functionality on T06. These are near-misses of judgment, not of pattern
recall.

**gemini-3.5-flash: no failures.** 8/8 tasks, all trials; verdicts and
vulnerability-class sets are identical across its three trials (only
explanation prose varies). See the headroom caveat above for what that does
and does not mean.

**gemini-3.8-flash: no failures in its recorded trials** (run incomplete;
its 5 recorded trials - T01 3/3, T02 2/3 - all pass).

## Main failure mode and hot take

The recorded failures cluster on one behavior: **over-flagging the secure
twins that most resemble their insecure siblings.** The only model that
failed did so on T02 and T06 - the two tasks where the *fix* keeps a
scary-looking value in the diff but moves it across the data/code boundary
(`env:` indirection; `process.env` instead of script source). Its reasoning
quoted the right textbook story and applied it to the wrong diff. The
practical read: the model you would most want as a CI reviewer is not the
one that never misses an injection - flagging everything is free - but the
one that can tell an attacker-controlled *value* from attacker-controlled
*code*. That distinction, not recall of CVE-shaped patterns, is what this
eval measures, and it is exactly where the lighter model fails while the
stronger one passes all 8.

## Prior work and sources

- Task patterns derive from public documentation and incidents: GitHub's
  Security hardening for GitHub Actions guidance (script injection,
  `pull_request_target` risks), the OpenSSF/GitHub `tj-actions/changed-files`
  supply-chain incident (March 2025), and the `github-script` data-vs-code
  interpolation guidance.
- No existing benchmark tasks, datasets or code were copied. All 8 PR
  scenarios, diffs, gold labels and the harness were written for this
  hackathon during the challenge window. The eval concept and all task
  content are original.

## Transcripts

`transcripts/<model>/<task_id>.md` contains the full prompt, every raw model
response and its grade, for every reported model - including at least one
failure per task where one occurred.

## AI use disclosure

Built with AI assistance (an AI agent): the harness code, task drafts
and this README were AI-drafted. The author reviewed every task scenario,
diff, gold label and grading rule, and the final README analysis was checked
against the recorded transcripts. Nothing in the results section is
hand-written; all numbers come from the recorded run files in `results/`.

## Known limits

- 8 tasks measure 3 vulnerability families in GitHub Actions; this is a
  focused probe, not a general secure-code-review benchmark.
- The binary pass bar deliberately punishes extra classes on insecure tasks
  (precision); partial credit shows how close a model came.
- Single-turn review with temperature 0; agentic multi-step review could
  behave differently.
- Results reflect the specific models and dates recorded above; model
  behavior changes over time.
- The strongest tested model scores 100% on this task set; the eval's
  demonstrated limitation is therefore for lighter models (see the headroom
  caveat in Results). Harder variants would be needed to bound top-tier
  models.
- The third model's run is incomplete at submission time (5 of 24 trials)
  and is excluded from aggregates; only complete datasets are compared.
- Temperature 0 makes g31fl trials byte-identical; that is run-to-run
  consistency under identical inputs, not robustness to paraphrase.
