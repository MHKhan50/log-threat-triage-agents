import argparse, json
from pathlib import Path
from cyber_resilience.planner import build_exercise

def main():
    parser = argparse.ArgumentParser(description="Build a defensive resilience tabletop exercise")
    parser.add_argument("--input", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    scenario = json.loads(Path(args.input).read_text(encoding="utf-8"))
    report = build_exercise(scenario)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Exercise brief written to {out}")

if __name__ == "__main__":
    main()
