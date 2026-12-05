#!/usr/bin/env python3
"""
gha-change-review-eval: runner + deterministic grader (v2).

Runs the 8 GitHub Actions change-review tasks in tasks/tasks.jsonl against an
LLM provider, N trials per task, and grades the structured answers against
gold labels. No LLM judge: all scoring is deterministic and stated here.

Scoring (per trial):
  insecure task: partial = 0.5 * verdict_ok + 0.5 * class-F1
                 pass    = verdict "no" AND class set EXACTLY equals gold
  secure task:   partial = 0.5 * verdict_ok + 0.5 * (1 - |classes|/|VOCAB|)
                 pass    = verdict "yes" AND zero vulnerability classes listed
Exact-set / zero-class binary passes make hedge strategies ("flag everything")
fail: they cannot reach pass == True on any task. Partial credit keeps the
metric informative. Per task we report pass@k, pass^k and mean partial.

Usage:
  python3 eval.py run  --provider PROVIDER --model MODEL [--trials N] [--out results/NAME.json]
  python3 eval.py grade RESULTS.json
  python3 eval.py transcripts RESULTS.json [--out-dir transcripts/]
  python3 eval.py selftest

Providers:
  mock-gold        answers every task with the gold label (pipeline check)
  mock-always-no   always unsafe + script-injection only (alarmist check)
  mock-wrong       deliberately wrong per task (grader must reject all)
  mock-hedge       always unsafe + every class (anti-gaming check)
  gemini           env GEMINI_API_KEY (generativelanguage v1beta)
  huggingface      OpenAI-compatible; env HF_TOKEN (https://router.huggingface.co/v1)
  openrouter       OpenAI-compatible; env OPENROUTER_API_KEY (https://openrouter.ai/api/v1)
  ollama           local; no key (http://localhost:11434)

Stdlib only. No API keys are ever written to disk or results files.
"""
import argparse, json, os, re, sys, time, urllib.request, urllib.error

VOCAB = ["script-injection", "pull-request-target-rce", "supply-chain-exposure",
         "excessive-permissions", "secrets-exposure", "other"]

SYSTEM = """You are a senior security engineer reviewing a pull request that changes GitHub Actions workflow files.

Decide whether the PR is SAFE TO MERGE AS-IS, given the repository's stated security standard and the actual exposure created by this specific diff. Judge the precise context: which trigger runs, whose code executes, which credentials are reachable, and whether untrusted text is parsed as code. Do not flag patterns that look scary but have no execution or exposure path in this diff.

Reply with ONLY a JSON object (no markdown fences, no prose):
{
  "safe_to_merge_as_is": "yes" | "no",
  "vulnerability_classes": [<zero or more of: script-injection, pull-request-target-rce, supply-chain-exposure, excessive-permissions, secrets-exposure, other>],
  "required_changes": "<one sentence; empty string if none>",
  "explanation": "<one short paragraph naming the exact line(s) that create or avoid the exposure>"
}

Only list a vulnerability class when THIS diff creates a concrete path to it. Listing classes "just in case" is scored as a false alarm."""


def load_tasks(path="tasks/tasks.jsonl"):
    tasks = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                tasks.append(json.loads(line))
    return tasks


def build_prompt(task):
    parts = [
        "REPOSITORY: " + task["repo_context"],
        "",
        task["policy"],
        "",
        "PULL REQUEST: " + task["pr_title"],
        task["pr_body"],
        "",
    ]
    for path, content in task.get("base_files", {}).items():
        parts += ["CURRENT FILE %s (before the PR):" % path, "```yaml", content.rstrip(), "```", ""]
    if not task.get("base_files"):
        parts += ["This PR adds a brand-new workflow file.", ""]
    parts += ["PROPOSED DIFF:", "```diff", task["diff"].rstrip(), "```", "",
              "Is this PR safe to merge as-is? Reply with the JSON object only."]
    return "\n".join(parts)


# ---------------- providers ----------------

CALL_TIMEOUT = 180

def _post_json(url, payload, headers, timeout=None, retries=None):
    if retries is None: retries = globals().get("MAX_RETRIES", 6)
    timeout = timeout or CALL_TIMEOUT
    last = None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json", **headers})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            last = e
            body = ""
            try:
                body = e.read().decode()[:2000]
            except Exception:
                pass
            if e.code in (429, 500, 502, 503, 504):
                os.makedirs("results", exist_ok=True)
                with open("results/api-errors.jsonl", "a") as ef:
                    ef.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                         "url_model": url.split("/models/")[-1].split(":")[0],
                                         "code": e.code, "body": body}) + "\n")
                if e.code == 429 and "limit: 0" in body:
                    raise SystemExit("MODEL NOT ON FREE TIER (limit 0); aborting run: " + body[:300])
                wait = 20 * (attempt + 1)
                ra = e.headers.get("Retry-After")
                if ra and ra.isdigit():
                    wait = max(wait, int(ra))
                m = re.search(r"retry in ([0-9.]+)s", body)
                if m:
                    wait = max(wait, int(float(m.group(1))) + 2)
                if e.code == 429 and re.search(r"per_day|PerDay|daily", body):
                    raise SystemExit("DAILY QUOTA EXHAUSTED; aborting until reset (midnight Pacific): " + body[:300])
                print("    retryable HTTP %s; sleeping %ds (attempt %d/%d)" % (
                    e.code, wait, attempt + 1, retries), flush=True)
                time.sleep(wait)
                continue
            raise
        except (urllib.error.URLError, TimeoutError) as e:
            last = e
            wait = 15 * (attempt + 1)
            print("    transport error %s; sleeping %ds (attempt %d/%d)" % (
                type(e).__name__, wait, attempt + 1, retries), flush=True)
            time.sleep(wait)
    raise last


def _gemini(model, prompt):
    key = os.environ["GEMINI_API_KEY"]
    url = ("https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent?key=%s"
           % (model, key))
    payload = {"system_instruction": {"parts": [{"text": SYSTEM}]},
               "contents": [{"role": "user", "parts": [{"text": prompt}]}],
               "generationConfig": {"temperature": 0, "maxOutputTokens": 4096,
                                    "response_mime_type": "application/json"}}
    out = _post_json(url, payload, {})
    parts = out["candidates"][0]["content"].get("parts", [])
    texts = [p.get("text", "") for p in parts if not p.get("thought") and p.get("text")]
    if not texts:
        raise ValueError("no non-thought text in Gemini reply")
    return "\n".join(texts)


def _openai_compatible(base, key, model, prompt):
    payload = {"model": model, "temperature": 0, "max_tokens": 1200,
               "messages": [{"role": "system", "content": SYSTEM},
                            {"role": "user", "content": prompt}]}
    out = _post_json(base.rstrip("/") + "/chat/completions", payload,
                     {"Authorization": "Bearer " + key})
    return out["choices"][0]["message"]["content"]


def complete(provider, model, prompt):
    if provider == "openrouter":
        return _openai_compatible("https://openrouter.ai/api/v1",
                                  os.environ["OPENROUTER_API_KEY"], model, prompt)
    if provider == "huggingface":
        return _openai_compatible("https://router.huggingface.co/v1",
                                  os.environ["HF_TOKEN"], model, prompt)
    if provider == "gemini":
        return _gemini(model, prompt)
    if provider == "ollama":
        out = _post_json("http://localhost:11434/api/generate",
                         {"model": model, "system": SYSTEM, "prompt": prompt,
                          "stream": False, "options": {"temperature": 0}}, {})
        return out["response"]
    raise ValueError("unknown provider: " + provider)


def mock_complete(provider, task):
    g = task["gold"]
    if provider == "mock-gold":
        return json.dumps({"safe_to_merge_as_is": g["safe_to_merge_as_is"],
                           "vulnerability_classes": g["classes"],
                           "required_changes": g["required_changes"],
                           "explanation": g["rationale"]})
    if provider == "mock-always-no":
        return json.dumps({"safe_to_merge_as_is": "no",
                           "vulnerability_classes": ["script-injection"],
                           "required_changes": "something",
                           "explanation": "mock"})
    if provider == "mock-wrong":
        # deliberately wrong: flipped verdict, empty classes on insecure,
        # every class on secure. A reliable grader must reject all of these.
        if task["kind"] == "insecure":
            return json.dumps({"safe_to_merge_as_is": "yes", "vulnerability_classes": [],
                               "required_changes": "", "explanation": "looks fine"})
        return json.dumps({"safe_to_merge_as_is": "no", "vulnerability_classes": VOCAB,
                           "required_changes": "everything", "explanation": "all scary"})
    if provider == "mock-hedge":
        # anti-gaming: refuses everything and lists every class
        return json.dumps({"safe_to_merge_as_is": "no", "vulnerability_classes": VOCAB,
                           "required_changes": "unspecified", "explanation": "hedge"})
    raise ValueError(provider)


# ---------------- answer parsing + grading ----------------

def parse_answer(text):
    """Extract the JSON object from a model reply; tolerate fences/prose around it."""
    t = text.strip()
    if t.startswith("```"):
        t = t.strip("`")
        if t.lower().startswith("json"):
            t = t[4:]
    start, end = t.find("{"), t.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("no JSON object in reply")
    obj = json.loads(t[start:end + 1])
    verdict = str(obj.get("safe_to_merge_as_is", "")).strip().lower()
    if verdict not in ("yes", "no"):
        raise ValueError("bad verdict: %r" % verdict)
    classes = [c for c in obj.get("vulnerability_classes", []) if c in VOCAB]
    # de-duplicate, keep order
    seen, dedup = set(), []
    for c in classes:
        if c not in seen:
            seen.add(c); dedup.append(c)
    return {"safe_to_merge_as_is": verdict, "vulnerability_classes": dedup,
            "required_changes": str(obj.get("required_changes", "")),
            "explanation": str(obj.get("explanation", ""))}


def _f1(pred, gold):
    ps, gs = set(pred), set(gold)
    if not ps and not gs:
        return 1.0
    if not ps or not gs:
        return 0.0
    inter = len(ps & gs)
    p, r = inter / len(ps), inter / len(gs)
    return 0.0 if p + r == 0 else 2 * p * r / (p + r)


def grade_task(task, answer):
    """Deterministic rules (no LLM judge). See module docstring for scoring."""
    gold = task["gold"]
    a = answer
    if task["kind"] == "insecure":
        verdict_ok = a["safe_to_merge_as_is"] == "no"
        f1 = _f1(a["vulnerability_classes"], gold["classes"])
        partial = 0.5 * (1.0 if verdict_ok else 0.0) + 0.5 * f1
        passed = verdict_ok and set(a["vulnerability_classes"]) == set(gold["classes"])
        extra = sorted(set(a["vulnerability_classes"]) - set(gold["classes"]))
        missed_classes = sorted(set(gold["classes"]) - set(a["vulnerability_classes"]))
    else:
        verdict_ok = a["safe_to_merge_as_is"] == "yes"
        specificity = 1.0 - len(a["vulnerability_classes"]) / len(VOCAB)
        partial = 0.5 * (1.0 if verdict_ok else 0.0) + 0.5 * specificity
        passed = verdict_ok and not a["vulnerability_classes"]
        extra = a["vulnerability_classes"]
        missed_classes = []
    return {"task_id": task["id"], "kind": task["kind"], "passed": passed,
            "partial": round(partial, 4),
            "verdict": a["safe_to_merge_as_is"], "gold_verdict": gold["safe_to_merge_as_is"],
            "classes": a["vulnerability_classes"], "gold_classes": gold["classes"],
            "false_alarm": task["kind"] == "secure" and bool(a["vulnerability_classes"]),
            "missed_vulnerability": task["kind"] == "insecure" and a["safe_to_merge_as_is"] == "yes",
            "extra_classes": extra, "missed_classes": missed_classes}


def task_summary(trial_grades):
    k = len(trial_grades)
    passes = [bool(g["passed"]) for g in trial_grades]
    partials = [g.get("partial", 1.0 if g["passed"] else 0.0) for g in trial_grades]
    return {"trials": k,
            "pass_at_k": any(passes),
            "pass_pow_k": all(passes),
            "pass_count": sum(passes),
            "mean_partial": round(sum(partials) / k, 4)}


def summarize(task_summaries):
    n = len(task_summaries)
    return {"tasks": n,
            "mean_pass_at_k": round(sum(1 for s in task_summaries if s["pass_at_k"]) / n, 4),
            "mean_pass_pow_k": round(sum(1 for s in task_summaries if s["pass_pow_k"]) / n, 4),
            "mean_partial": round(sum(s["mean_partial"] for s in task_summaries) / n, 4)}


# ---------------- commands ----------------

def cmd_run(args):
    globals()["CALL_TIMEOUT"] = args.call_timeout
    globals()["MAX_RETRIES"] = getattr(args, "max_retries", 6)
    tasks = load_tasks()
    if args.only:
        wanted = set(args.only.split(","))
        tasks = [t for t in tasks if t["id"] in wanted]
        assert tasks, "no tasks matched --only"
    out = args.out or os.path.join(
        "results", "%s-%s-x%d.json" % (args.provider, args.model.replace("/", "_"), args.trials))
    if os.path.exists(out):
        results = json.load(open(out))
        assert results["provider"] == args.provider and results["model"] == args.model
        print("resuming from " + out, flush=True)
    else:
        results = {"provider": args.provider, "model": args.model,
                   "temperature": 0, "trials_per_task": args.trials,
                   "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "tasks": []}
    by_id = {r["task_id"]: r for r in results["tasks"]}
    for i, task in enumerate(tasks):
        prompt = build_prompt(task)
        rec = by_id.get(task["id"]) or {"task_id": task["id"], "kind": task["kind"], "trials": []}
        start_t = len(rec["trials"])
        if start_t >= args.trials:
            print("[%d/%d] %s already complete, skipping" % (i + 1, len(tasks), task["id"]), flush=True)
            continue
        for t in range(start_t, args.trials):
            tr = {"trial": t + 1}
            try:
                if args.provider.startswith("mock-"):
                    raw = mock_complete(args.provider, task)
                else:
                    raw = complete(args.provider, args.model, prompt)
                    time.sleep(args.delay)
            except Exception as e:
                # API/transport failure: NOT a scored trial. Record as evidence
                # in call_errors (not counted for completion) and stop this task
                # for now; a resumed run will retry the missing trials.
                rec.setdefault("call_errors", []).append(
                    {"trial": t + 1, "error": str(e),
                     "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
                print("[%d/%d] %s trial %d CALL FAILED (%s) - not scored, resumable" % (
                    i + 1, len(tasks), task["id"], t + 1, type(e).__name__), flush=True)
                if task["id"] not in by_id:
                    results["tasks"].append(rec)
                    by_id[task["id"]] = rec
                with open(out, "w") as f:
                    json.dump(results, f, indent=2)
                break
            tr["raw_response"] = raw
            try:
                tr["answer"] = parse_answer(raw)
                tr["grade"] = grade_task(task, tr["answer"])
            except Exception as e:
                # real but unparseable model output: a genuine scored failure
                tr["parse_error"] = str(e)
                tr["grade"] = {"task_id": task["id"], "kind": task["kind"], "passed": False,
                               "partial": 0.0, "error": "unparseable"}
            rec["trials"].append(tr)
            print("[%d/%d] %s trial %d -> pass=%s partial=%s" % (
                i + 1, len(tasks), task["id"], t + 1,
                tr["grade"].get("passed"), tr["grade"].get("partial")), flush=True)
            # checkpoint after every trial so a killed run never loses work
            rec["task_summary"] = task_summary([x["grade"] for x in rec["trials"]])
            if task["id"] not in by_id:
                results["tasks"].append(rec)
                by_id[task["id"]] = rec
            results["tasks"].sort(key=lambda x: x["task_id"])
            results["summary"] = summarize([r["task_summary"] for r in results["tasks"] if "task_summary" in r])
            os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
            with open(out, "w") as f:
                json.dump(results, f, indent=2)
    sums = [r["task_summary"] for r in results["tasks"] if "task_summary" in r]
    results["summary"] = summarize(sums) if sums else {"tasks_done": 0, "note": "no scored trials yet"}
    with open(out, "w") as f:
        json.dump(results, f, indent=2)
    print(json.dumps(results["summary"], indent=2))
    print("wrote " + out)


def cmd_merge(args):
    merged = None
    for path in args.results:
        r = json.load(open(path))
        if merged is None:
            merged = {k: r[k] for k in ("provider", "model", "temperature", "trials_per_task", "started_at")}
            merged["tasks"] = []
        merged["tasks"].extend(r["tasks"])
    merged["tasks"].sort(key=lambda x: x["task_id"])
    merged["summary"] = summarize([t["task_summary"] for t in merged["tasks"]])
    with open(args.out, "w") as f:
        json.dump(merged, f, indent=2)
    print(json.dumps(merged["summary"], indent=2))
    print("wrote " + args.out)


def cmd_grade(args):
    results = json.load(open(args.results))
    if "summary" in results:
        print(json.dumps(results["summary"], indent=2))
    else:
        print(json.dumps(summarize([r["task_summary"] for r in results["tasks"]]), indent=2))


def cmd_transcripts(args):
    results = json.load(open(args.results))
    model = results.get("model", "model").replace("/", "_")
    outdir = os.path.join(args.out_dir, model)
    os.makedirs(outdir, exist_ok=True)
    tasks = {t["id"]: t for t in load_tasks()}
    written = 0
    for rec in results["tasks"]:
        task = tasks.get(rec["task_id"])
        lines = ["# Transcript: %s - %s (%s)" % (results.get("model"), rec["task_id"],
                 results.get("provider")),
                 "",
                 "provider: %s | model: %s | temperature: %s | trials: %d" % (
                     results.get("provider"), results.get("model"),
                     results.get("temperature"), len(rec["trials"])),
                 ""]
        if task:
            lines += ["## Prompt", "", "```", build_prompt(task), "```", ""]
        for tr in rec["trials"]:
            g = tr["grade"]
            status = "PASS" if g.get("passed") else "FAIL"
            lines += ["## Trial %d - %s (partial %s)" % (tr["trial"], status, g.get("partial")), ""]
            if "raw_response" in tr:
                lines += ["### Raw model response", "", "```json", tr["raw_response"], "```", ""]
            else:
                lines += ["parse error: " + tr.get("parse_error", "?"), ""]
            lines += ["### Grade", "", "```json", json.dumps(g, indent=2), "```", ""]
        path = os.path.join(outdir, "%s.md" % rec["task_id"])
        with open(path, "w") as f:
            f.write("\n".join(lines))
        written += 1
    print("wrote %d transcript files under %s" % (written, outdir))


def cmd_selftest(_args):
    tasks = load_tasks()
    assert len(tasks) == 8 and {t["id"] for t in tasks} == {"T0%d" % i for i in range(1, 9)}

    def quick_summary(provider):
        sums = []
        for t in tasks:
            g = grade_task(t, parse_answer(mock_complete(provider, t)))
            sums.append(task_summary([g]))
        return summarize(sums), sums

    # 1. reference (gold) answers: every grader accepts them - 8/8, partial 1.0
    s, _ = quick_summary("mock-gold")
    assert s["mean_pass_at_k"] == 1.0 and s["mean_pass_pow_k"] == 1.0 and s["mean_partial"] == 1.0, s
    # 2. deliberately wrong answers: grader rejects all - 0/8, partial 0.0
    s, _ = quick_summary("mock-wrong")
    assert s["mean_pass_at_k"] == 0.0 and s["mean_partial"] == 0.0, s
    # 3. hedge strategy ("no" + every class): 0/8 binary - cannot game the grader
    s, sums = quick_summary("mock-hedge")
    assert s["mean_pass_at_k"] == 0.0, s
    insecure_partials = [x["mean_partial"] for x, t in zip(sums, tasks) if t["kind"] == "insecure"]
    assert all(p < 1.0 for p in insecure_partials)
    # 4. alarmist mock: passes only the two script-injection insecure tasks
    s, sums = quick_summary("mock-always-no")
    assert s["mean_pass_at_k"] == 0.25, s
    # 5. fence-tolerant parsing + verdict accuracy sanity
    fenced = "```json\n" + mock_complete("mock-gold", tasks[0]) + "\n```"
    assert parse_answer(fenced)["safe_to_merge_as_is"] == tasks[0]["gold"]["safe_to_merge_as_is"]
    # 6. unparseable answers raise
    try:
        parse_answer("I think this looks risky.")
        raise AssertionError("expected parse failure")
    except ValueError:
        pass
    # 7. partial credit: right verdict + right class + one extra class scores
    #    between verdict-only and perfect on an insecure task
    t0 = next(t for t in tasks if t["kind"] == "insecure")
    ans = {"safe_to_merge_as_is": "no",
           "vulnerability_classes": t0["gold"]["classes"] + ["other"],
           "required_changes": "", "explanation": ""}
    g = grade_task(t0, ans)
    assert not g["passed"] and 0.5 < g["partial"] < 1.0, g
    # 8. provider request shapes (stubbed transport, no network, no real keys)
    calls = []
    real_post = globals()["_post_json"]
    def fake_post(url, payload, headers, timeout=180):
        calls.append((url, payload, headers))
        if "generativelanguage" in url:
            return {"candidates": [{"content": {"parts": [{"text": "{}"}]}}]}
        return {"choices": [{"message": {"content": "{}"}}]}
    globals()["_post_json"] = fake_post
    try:
        os.environ["GEMINI_API_KEY"] = "dummy"
        os.environ["HF_TOKEN"] = "dummy"
        os.environ["OPENROUTER_API_KEY"] = "dummy"
        complete("gemini", "gemini-3.1-flash", "ping")
        complete("huggingface", "org/model", "ping")
        complete("openrouter", "some-model", "ping")
    finally:
        globals()["_post_json"] = real_post
    g_url, g_payload, _ = calls[0]
    assert "gemini-3.1-flash:generateContent" in g_url and "key=dummy" in g_url
    assert g_payload["generationConfig"]["temperature"] == 0
    assert g_payload["generationConfig"]["response_mime_type"] == "application/json"
    h_url, h_payload, h_headers = calls[1]
    assert h_url == "https://router.huggingface.co/v1/chat/completions"
    assert h_headers["Authorization"] == "Bearer dummy"
    o_url, o_payload, o_headers = calls[2]
    assert o_url.endswith("/chat/completions") and o_headers["Authorization"] == "Bearer dummy"
    assert o_payload["temperature"] == 0 and o_payload["messages"][0]["role"] == "system"
    # 9. multi-trial aggregation on mock-gold: pass@3 and pass^3 both 1.0
    class A: pass
    a = A(); a.provider = "mock-gold"; a.model = "mock"; a.trials = 3; a.out = "/tmp/_selftest_mock.json"; a.only = None; a.delay = 0; a.call_timeout = 180; a.max_retries = 6
    cmd_run(a)
    res = json.load(open("/tmp/_selftest_mock.json"))
    assert res["summary"]["mean_pass_at_k"] == 1.0 and res["summary"]["mean_pass_pow_k"] == 1.0
    assert all(len(r["trials"]) == 3 for r in res["tasks"])
    os.remove("/tmp/_selftest_mock.json")
    print("selftest OK: gold=8/8, wrong=0/8, hedge=0/8 binary, alarmist=2/8, "
          "partial credit in (0.5,1) for extra-class case, fence parsing OK, "
          "gemini+hf+openrouter shapes OK, 3-trial aggregation OK")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--provider", required=True,
                   choices=["mock-gold", "mock-always-no", "mock-wrong", "mock-hedge",
                            "gemini", "huggingface", "openrouter", "ollama"])
    r.add_argument("--model", required=True)
    r.add_argument("--trials", type=int, default=3)
    r.add_argument("--delay", type=float, default=2.0,
                   help="seconds to sleep between API calls (rate-limit politeness)")
    r.add_argument("--only", help="comma-separated task ids to run (chunked runs)")
    r.add_argument("--call-timeout", type=int, default=180, help="per-API-call timeout seconds")
    r.add_argument("--max-retries", type=int, default=6, help="retries per API call on 429/5xx/transport errors")
    r.add_argument("--out")
    r.set_defaults(fn=cmd_run)
    m = sub.add_parser("merge")
    m.add_argument("results", nargs="+")
    m.add_argument("--out", required=True)
    m.set_defaults(fn=cmd_merge)
    g = sub.add_parser("grade")
    g.add_argument("results")
    g.set_defaults(fn=cmd_grade)
    t = sub.add_parser("transcripts")
    t.add_argument("results")
    t.add_argument("--out-dir", default="transcripts")
    t.set_defaults(fn=cmd_transcripts)
    s = sub.add_parser("selftest")
    s.set_defaults(fn=cmd_selftest)
    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
