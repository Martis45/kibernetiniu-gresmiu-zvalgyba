"""Konfigūracijų A (tik LLM), B (taisyklės + reputacija) ir C (hibridas) palyginimas (FR8).

Naudojimas (tikras eksperimentas):
    export VT_API_KEY=...            # nemokamas VirusTotal raktas
    python -m experiment.run_eval --dataset mano_rinkinys.csv --provider ollama --repeats 3 --out rezultatai.json
Greitas patikrinimas be tinklo (NĖRA tikri rezultatai, tik kodo veikimo patikra):
    python -m experiment.run_eval --dataset experiment/dataset_example.csv --offline --out smoke.json

Metrikos skaičiuojamos tik tiems atvejams, kur sistema nusprendė (ne „neaišku“); „neaišku“ dalis pateikiama atskirai.
Teigiama klasė = phishing; „vidutinė“ ir „aukšta“ laikomos phishing prognoze.
"""
import argparse
import json
import statistics
import sys
from collections import defaultdict

from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

from app.audit import AuditLog
from app.config import get_settings
from app.factory import build_analyzer
from app.llm import FunctionProvider
from app.models import Reputation
from app.pipeline import Analyzer
from experiment.dataset import Sample, load_dataset

MODES = {"A": "llm_only", "B": "rules_rep", "C": "hybrid"}


def metrics(rows: list[tuple[int, str]]) -> dict:
    """rows: (tikroji klasė 0/1, sistemos lygis). Grąžina 6 rodiklius ir imties dydžius."""
    total = len(rows)
    decided = [(y, 1 if lvl in ("vidutinė", "aukšta") else 0) for y, lvl in rows if lvl != "neaišku"]
    out = {"n": total, "n_decided": len(decided),
           "unclear_share": round((total - len(decided)) / total, 4) if total else None}
    if not decided:
        out.update(accuracy=None, precision=None, recall=None, f1=None, fpr=None)
        return out
    y_true, y_pred = [d[0] for d in decided], [d[1] for d in decided]
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    out.update(accuracy=round(accuracy_score(y_true, y_pred), 4),
               precision=round(precision_score(y_true, y_pred, zero_division=0), 4),
               recall=round(recall_score(y_true, y_pred, zero_division=0), 4),
               f1=round(f1_score(y_true, y_pred, zero_division=0), 4),
               fpr=round(fp / (fp + tn), 4) if (fp + tn) else None,
               tp=int(tp), fp=int(fp), tn=int(tn), fn=int(fn))
    return out


def run_once(analyzer: Analyzer, samples: list[Sample], mode: str) -> tuple[list[tuple[Sample, str]], list[float]]:
    results, times = [], []
    for i, s in enumerate(samples, 1):
        r = analyzer.analyze(s.type, s.content, mode)
        results.append((s, r.level))
        times.append(r.elapsed_s)
        print(f"\r[{mode}] {i}/{len(samples)}   ", end="", file=sys.stderr, flush=True)
    print(file=sys.stderr)
    return results, times


def evaluate(analyzer: Analyzer, samples: list[Sample], repeats: int) -> dict:
    """Grąžina {konfigūracija: {grupė: {rodiklis: {mean, std, runs}}}} ir medianinę trukmę."""
    report: dict = {}
    for cfg, mode in MODES.items():
        per_group_runs: dict = defaultdict(list)
        all_times: list[float] = []
        for _ in range(repeats):
            results, times = run_once(analyzer, samples, mode)
            all_times += times
            groups = {"visi": results}
            for lang in ("lt", "en"):
                groups[lang] = [(s, l) for s, l in results if s.language == lang]
            for origin in ("real", "synthetic"):
                groups[f"kilmė:{origin}"] = [(s, l) for s, l in results if s.origin == origin]
            for name, rows in groups.items():
                if rows:
                    per_group_runs[name].append(metrics([(s.y, l) for s, l in rows]))
        cfg_out = {}
        for name, runs in per_group_runs.items():
            agg = {"runs": len(runs), "n": runs[0]["n"]}
            for key in ("accuracy", "precision", "recall", "f1", "fpr", "unclear_share"):
                vals = [r[key] for r in runs if r[key] is not None]
                agg[key] = ({"mean": round(statistics.mean(vals), 4),
                             "std": round(statistics.pstdev(vals), 4)} if vals else None)
            cfg_out[name] = agg
        cfg_out["median_elapsed_s"] = round(statistics.median(all_times), 4) if all_times else None
        report[cfg] = cfg_out
    return report


class _StubVT:
    """Offline režimui: reputacija visada „nežinoma“ (neskaičiuojama kaip klaida)."""
    api_calls = 0

    def lookup(self, url):
        return Reputation(status="unknown", detail="offline režimas")


def _offline_llm(system: str, user: str) -> str:
    """Primityvus raktažodžių imitatorius: NĖRA realus modelis, naudojamas tik kodo patikrai."""
    low = user.lower()
    bad = any(w in low for w in ("slaptažodį", "password", "skubiai", "verify", "192.0.2.", "bit.ly"))
    return json.dumps({"risk": "aukšta" if bad else "maža", "reasons": ["Imitacija (offline)"],
                       "actions": ["Elkitės atsargiai"]}, ensure_ascii=False)


def print_table(report: dict) -> None:
    print("| Konfig. | Grupė | n | accuracy | precision | recall | F1 | FPR | „neaišku“ dalis |")
    print("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    fmt = lambda m: "–" if m is None else f"{m['mean']:.3f}±{m['std']:.3f}"
    for cfg, groups in report.items():
        for name, g in groups.items():
            if name == "median_elapsed_s":
                continue
            print(f"| {cfg} | {name} | {g['n']} | {fmt(g['accuracy'])} | {fmt(g['precision'])} | {fmt(g['recall'])} | "
                  f"{fmt(g['f1'])} | {fmt(g['fpr'])} | {fmt(g['unclear_share'])} |")
    for cfg, groups in report.items():
        print(f"Konfigūracija {cfg}: vienos analizės trukmės mediana {groups['median_elapsed_s']} s")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--provider", default="ollama", choices=["ollama", "anthropic", "none"])
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--out", default="rezultatai.json")
    ap.add_argument("--offline", action="store_true", help="imitacijos vietoj tikrų paslaugų (ne rezultatams)")
    args = ap.parse_args(argv)

    samples = load_dataset(args.dataset)
    if args.offline:
        analyzer = Analyzer(get_settings(), vt=_StubVT(), llm=FunctionProvider(_offline_llm),
                            audit=AuditLog("/dev/null"))
    else:
        analyzer = build_analyzer(args.provider)
    report = evaluate(analyzer, samples, args.repeats)
    meta = {"dataset": args.dataset, "n_samples": len(samples), "repeats": args.repeats,
            "offline_smoke": args.offline, "provider": args.provider,
            "vt_api_calls": getattr(analyzer.vt, "api_calls", None)}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "results": report}, f, ensure_ascii=False, indent=2)
    print_table(report)
    print(f"\nIšsaugota: {args.out}" + (" (OFFLINE SMOKE – ne tikri rezultatai)" if args.offline else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
