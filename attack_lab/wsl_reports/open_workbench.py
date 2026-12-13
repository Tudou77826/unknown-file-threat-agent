"""Open the existing workbench on a private copy of a completed sample."""
import argparse
import os
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path, nargs="?", help="defaults to latest completed sample")
    parser.add_argument("--port", type=int, default=18763, help="loopback port with a separate workbench copy")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be in 1–65535")
    sample = args.sample or max(
        (p.parent for p in (ROOT / "outputs/wsl-reports").glob("*/summary.json")),
        default=None,
    )
    if not sample or not (sample / "summary.json").is_file() or not (sample / "activities.sqlite").is_file():
        parser.error("Run attack_lab/wsl_reports/run.py first, or supply a completed sample directory.")
    target = sample.resolve() / ("workbench" if args.port == 18763 else f"workbench-{args.port}")
    if not target.exists():
        target.mkdir()
        shutil.copyfile(sample / "activities.sqlite", target / "activities.sqlite")
    if not (target / "activities.sqlite").is_file():
        parser.error("Missing activities.sqlite in the workbench directory")
    os.environ.update(
        THREAT_AGENT_API_HOST="127.0.0.1", THREAT_AGENT_API_PORT=str(args.port),
        THREAT_AGENT_INTAKE_ENABLED="false", OBSERVABILITY_BACKEND="none",
        DEMO_DATA_STORE_PATH=str(target / "reference.sqlite"),
        DEMO_RUNTIME_STORE_PATH=str(target / "runtime.sqlite"),
        THREAT_AGENT_CHECKPOINT_PATH=str(target / "checkpoint.sqlite"),
        WORKBENCH_ALERT_ACTIVITY_STORE_PATH=str(target / "activities.sqlite"),
    )
    sys.path.insert(0, str(ROOT / "src"))
    from threat_agent.bootstrap import demo
    from threat_agent.bootstrap.report_scenario import register_sample

    register_sample(target / "activities.sqlite", sample / "warehouse.sqlite")
    print(f"Sample: {sample.resolve()}\nhttp://127.0.0.1:{args.port}/workbench/events", flush=True)
    sys.argv = [sys.argv[0], "--serve"]
    demo.main()


if __name__ == "__main__":
    main()
