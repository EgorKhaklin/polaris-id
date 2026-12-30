#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""lab/interop/same-answer-vectors/run_vectors.py: asks one program every case and compares its answers.

    python3 run_vectors.py vectors.json --adapter my_adapter.py
    python3 run_vectors.py vectors.json --command "node my_adapter.js"

--adapter FILE   a Python file with a function adapter(case) that returns the answer
--command LINE   a command that reads one case as JSON on standard input and prints its answer as JSON
--layer NAME     judge this layer only (dcql or transcript; may be repeated)
--without NAME   a policy the program has chosen otherwise, or a need it has not (may be repeated)
--json FILE      write the results here

The adapter gets {"id", "layer", "input", "settings"} and never the expected result. For dcql it returns
{"answer": {query id: credential id}, "disclosed": {query id: [path, ...]}}. A program that returns nothing, or that
refuses the query, answers {"answer": {}}. disclosed may be left out: the case is then judged only on answer. A query id
without a path may stand in disclosed with an empty list or be left out of it. For
transcript it returns {"session_transcript_hex": "...", "info_hex": "..."}; info_hex may be left out, because the
transcript holds its hash.

In each layer the controls run first. The run fails (exit 1) when a control, a case or a twin has another answer,
when a case that is no control has no twin, when the adapter raises, calls sys.exit or prints something that is not an
answer (which never counts as a refusal), when a layer judged none of its controls, or when it judged nothing beyond
them. Exit 2: the run could not start. A run that passes ends "done".

Python standard library only. One file: copy it next to vectors.json.
"""
import argparse
import importlib.util
import json
import os
import shlex
import subprocess
import sys

TIMEOUT_SECONDS = 60
MEMBERS = {"dcql": {"answer", "disclosed"}, "transcript": {"session_transcript_hex", "info_hex"}}


class NotAnAnswer(Exception):
    pass


def python_adapter(path):
    spec = importlib.util.spec_from_file_location("the_adapter", path)
    if spec is None or spec.loader is None:
        raise OSError("%s is not a Python file" % path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # a dataclass in it looks its own module up there
    sys.path.insert(0, os.path.dirname(os.path.abspath(path)))  # an adapter may import what stands beside it
    spec.loader.exec_module(module)
    return module.adapter


def command_adapter(line):
    words = shlex.split(line)
    if not words:
        raise OSError("the command is empty")

    def ask(case):
        done = subprocess.run(words, input=json.dumps(case), capture_output=True, text=True, encoding="utf-8",
                              timeout=TIMEOUT_SECONDS)
        if done.returncode != 0:
            raise NotAnAnswer("the command ended with %d: %s" % (done.returncode, done.stderr.strip()[-200:]))
        return json.loads(done.stdout)
    return ask


def rows_of(case):
    """The case, and its twin as a row of its own."""
    rows = [dict(case, row=case["id"])]
    if "twin" in case:
        rows.append(dict(case["twin"], row=case["id"] + "+twin", layer=case["layer"]))
    return rows


def _paths(disclosed):
    if not isinstance(disclosed, dict) or not all(isinstance(paths, list) for paths in disclosed.values()):
        raise NotAnAnswer("disclosed is not {query id: [path, ...]}")
    # Order carries no meaning; a path named twice does not count twice; no path for a query id says the same as no entry.
    return {name: sorted({json.dumps(path) for path in paths}) for name, paths in disclosed.items() if paths}


def compare(row, got):
    """(verdict, how, why): verdict is True or False; how is "full" or "answer"."""
    want = row["result"]
    if not isinstance(got, dict):
        raise NotAnAnswer("the answer is not a JSON object")
    if set(got) - MEMBERS[row["layer"]]:
        raise NotAnAnswer("the answer has a member this run does not know: %s"
                          % ", ".join(sorted(set(got) - MEMBERS[row["layer"]])))
    if row["layer"] == "transcript":
        for name in ("info_hex", "session_transcript_hex"):
            if name == "info_hex" and name not in got:
                continue
            if not isinstance(got.get(name), str):
                raise NotAnAnswer("%s is not a text" % name)
            if got[name].lower() != want[name]:
                return False, "full", "%s is %s, expected %s" % (name, got[name], want[name])
        return True, "full", ""
    if not isinstance(got.get("answer"), dict):
        raise NotAnAnswer("answer is not {query id: credential id}")
    if got["answer"] != want["answer"]:
        return False, "full", "answer is %s, expected %s" % (json.dumps(got["answer"]), json.dumps(want["answer"]))
    if "disclosed" not in got:
        # Nothing returned discloses nothing, so there the answer says everything.
        return True, "answer" if want["answer"] else "full", ""
    if _paths(got["disclosed"]) != _paths(want["disclosed"]):
        return False, "full", "disclosed is %s, expected %s" % (json.dumps(got["disclosed"]), json.dumps(want["disclosed"]))
    return True, "full", ""


def left_out(row, without):
    """Why this row is not judged for this program, or None."""
    names = [row["policy"]] if "policy" in row else []
    missing = [name for name in names + row.get("needs", []) if name in without]
    return ", ".join(missing) or None


def judge(row, ask, settings, without):
    why = left_out(row, without)
    if why:
        return {"row": row["row"], "verdict": None, "how": None, "why": why}
    try:
        # A copy: an adapter that changes what it is given changes nothing here.
        got = ask(json.loads(json.dumps({"id": row["row"], "layer": row["layer"], "input": row["input"],
                                         "settings": settings})))
        verdict, how, why = compare(row, got)
    except (Exception, SystemExit) as e:  # noqa: BLE001 (whatever stopped the adapter, it gave no answer)
        verdict, how, why = False, "full", "no answer: %s: %s" % (type(e).__name__, " ".join(str(e).split())[:300])
    return {"row": row["row"], "verdict": verdict, "how": how, "why": why}


def run(doc, ask, layers=None, without=(), say=print):
    """Every case of the chosen layers. Returns {passed, problems, full, answer, not_judged, twins, results}."""
    order = []
    for case in doc["cases"]:
        if case["layer"] not in order:
            order.append(case["layer"])
    layers = [name for name in order if not layers or name in layers]
    twins = 0
    full, answer_only, not_judged, results, problems = [], [], [], [], []
    not_judged += ["%s (layer %s not chosen)" % (c["id"], c["layer"]) for c in doc["cases"] if c["layer"] not in layers]
    if not layers:
        problems.append("the run judged nothing")
    for layer in layers:
        cases = [c for c in doc["cases"] if c["layer"] == layer]
        controls = [c for c in cases if c.get("control")]
        others = [c for c in cases if not c.get("control")]
        beyond = controlled = 0
        problems += ["case %s has no twin" % c["id"] for c in others if "twin" not in c]
        for case in controls + others:
            rows = [judge(row, ask, doc["settings"], without) for row in rows_of(case)]
            for r in rows:
                say("%-5s %-38s %s" % ({True: "ok", False: "WRONG", None: "-"}[r["verdict"]], r["row"],
                                       "not judged: " + r["why"] if r["verdict"] is None else
                                       r["why"] or ("only on answer" if r["how"] == "answer" else "")))
                if r["verdict"] is False:
                    problems.append("%s %s has another answer" % ("control" if case.get("control") else
                                                                  "twin" if r["row"] != case["id"] else "case", r["row"]))
            results += rows
            twins += sum(r["verdict"] is not None for r in rows[1:])
            judged = [r for r in rows if r["verdict"] is not None]
            if rows[0]["verdict"] is None:
                not_judged.append("%s (%s%s)" % (case["id"], rows[0]["why"], "; its twin was judged" if judged else ""))
            elif any(r["how"] == "answer" for r in judged):
                answer_only.append(case["id"])
            else:
                full.append(case["id"])
            if case.get("control"):
                controlled += rows[0]["verdict"] is not None
            else:
                beyond += rows[0]["verdict"] is not None
        if not controls:
            problems.append("layer %s has no control" % layer)
        elif not controlled:
            problems.append("layer %s judged none of its controls" % layer)
        if not beyond:
            problems.append("layer %s judged nothing beyond its controls" % layer)
    return {"passed": not problems, "problems": problems, "full": full, "answer": answer_only, "not_judged": not_judged,
            "twins": twins, "results": results}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Ask one program every case of vectors.json and compare its answers.")
    ap.add_argument("vectors")
    how = ap.add_mutually_exclusive_group(required=True)
    how.add_argument("--adapter", metavar="FILE")
    how.add_argument("--command", metavar="LINE")
    ap.add_argument("--layer", action="append", default=[], metavar="NAME")
    ap.add_argument("--without", action="append", default=[], metavar="NAME")
    ap.add_argument("--json", metavar="FILE")
    args = ap.parse_args(argv)
    try:
        with open(args.vectors, encoding="utf-8") as fh:
            doc = json.load(fh)
        for given, known in ((args.layer, {c["layer"] for c in doc["cases"]}),
                             (args.without, set(doc["policies"]) | set(doc["needs"]))):
            for name in given:
                if name not in known:
                    raise ValueError("%s is not one of %s" % (name, ", ".join(sorted(known))))
        ask = python_adapter(args.adapter) if args.adapter else command_adapter(args.command)
    except (Exception, SystemExit) as e:  # noqa: BLE001 (a run that cannot start says so and judges nothing)
        print("could not start: %s: %s" % (type(e).__name__, e), file=sys.stderr)
        return 2
    print("%s %s" % (doc["name"], doc["version"]))
    out = run(doc, ask, args.layer, args.without)
    print("%d cases: %d judged in full, %d only on answer, %d not judged; %d twins judged"
          % (len(doc["cases"]), len(out["full"]), len(out["answer"]), len(out["not_judged"]), out["twins"]))
    for title, names in (("only on answer", out["answer"]), ("not judged", out["not_judged"])):
        if names:
            print("%s: %s" % (title, "; ".join(names)))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"vectors": doc["version"], "without": args.without, **out}, fh, indent=1)
    for problem in out["problems"]:
        print(problem, file=sys.stderr)
    if not out["passed"]:
        return 1
    print("done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
