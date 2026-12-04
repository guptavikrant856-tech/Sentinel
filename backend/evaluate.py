"""Run the rule vs ML vs hybrid evaluation.

    python evaluate.py                       full run (3 seeds x 40 users x 28 days), writes results + report
    python evaluate.py --seeds 1 --users 25  quick run
"""
import argparse
import json
from pathlib import Path

from app.evaluation import runner
from app.evaluation.report import markdown

HERE = Path(__file__).resolve().parent
ap = argparse.ArgumentParser()
ap.add_argument("--seeds", type=int, default=3)
ap.add_argument("--users", type=int, default=40)
ap.add_argument("--days", type=int, default=28)
ap.add_argument("--max-unusual-fpr", type=float, default=runner.MAX_UNUSUAL_FPR)
ap.add_argument("--out", default=str(HERE / "app" / "evaluation" / "results.json"))
ap.add_argument("--report", default=str(HERE.parent / "EVALUATION_RESULTS.md"))
args = ap.parse_args()

result = runner.run(args.seeds, args.users, args.days, progress=print, max_unusual_fpr=args.max_unusual_fpr)
Path(args.out).write_text(json.dumps(result, indent=1))
Path(args.report).write_text(markdown(result))
print(f"Done in {result['runtime_s']} s. Wrote {args.out} and {args.report}")
