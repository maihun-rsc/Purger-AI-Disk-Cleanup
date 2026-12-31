"""
Headless CLI for Purger: powers Windows Logon weekly scan-and-notify checks
and optional CLI/keyword scan previews.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from src.ai.insights import predict_disk_exhaustion
from src.config import Settings
from src.core.guards import PathGuard
from src.core.scanner import run_scan_sync
from src.core.scheduler import notify_user, should_run_weekly_scan
from src.core.system_space import get_system_space_breakdown
from src.db.repository import PurgerRepository
from src.security.cybershield import inspect_archive_safety, run_cybershield_audit_sync


def _format_gb(num_bytes: int) -> str:
    return f"{num_bytes / (1024**3):.2f} GB"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="purger", description="Purger disk analyzer CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Run a non-destructive user-level bloat scan")
    scan_cmd.add_argument("--json", action="store_true", help="Emit JSON output")

    weekly_cmd = sub.add_parser(
        "weekly-check",
        help="Run weekly scan-only check if cooldown elapsed and notify user",
    )
    weekly_cmd.add_argument("--project-root", type=Path, default=None)
    weekly_cmd.add_argument("--force", action="store_true", help="Bypass 7-day cooldown")

    sys_space_cmd = sub.add_parser(
        "system-space",
        help="Show read-only APFS/volume breakdown, snapshots, swap, and top RAM processes",
    )
    sys_space_cmd.add_argument("--json", action="store_true", help="Emit JSON output")
    sys_space_cmd.add_argument("--top", type=int, default=10, help="Top RAM processes to show")

    cyber_cmd = sub.add_parser(
        "cybershield",
        help="Run offline Cybershield audit (firewall/defenses, Downloads risk, extensions)",
    )
    cyber_cmd.add_argument("--json", action="store_true", help="Emit JSON output")
    cyber_cmd.add_argument(
        "--check-archive",
        type=Path,
        default=None,
        help="Inspect a single archive for zip-slip/zip-bomb risks without extracting",
    )

    args = parser.parse_args(argv)
    if getattr(args, "project_root", None) is not None:
        resolved_root = args.project_root.resolve()
        if str(resolved_root) not in sys.path:
            sys.path.insert(0, str(resolved_root))
        os.chdir(resolved_root)
    settings = Settings()
    guard = PathGuard()
    repo = PurgerRepository(settings.resolved_db_path, guard)

    if args.command == "scan":
        snap = run_scan_sync(repo=repo, guard=guard, trigger_source="cli")
        if args.json:
            print(snap.model_dump_json(indent=2))
        else:
            print(f"Scan ID: {snap.scan_id} ({snap.duration_ms} ms)")
            for d in snap.drives:
                free_s = _format_gb(d.free_bytes)
                tot_s = _format_gb(d.total_bytes)
                print(f"  Drive {d.drive}: {free_s} free / {tot_s} ({d.used_pct}% used)")
            print(f"Reclaimable (enabled rules): {_format_gb(snap.total_reclaimable_bytes)}")
            for rule in sorted(snap.rules, key=lambda r: -r.size_bytes):
                if rule.size_bytes > 0:
                    mb = rule.size_bytes / (1024**2)
                    print(f"  [{rule.id}] {rule.name}: {mb:.1f} MB ({rule.target_path})")
        return 0

    if args.command == "weekly-check":
        app_settings = repo.get_settings()
        now = datetime.now(timezone.utc)
        due, reason = should_run_weekly_scan(app_settings, now_utc=now)
        if not due and not args.force:
            print(json.dumps({"ran": False, "reason": reason}))
            return 0

        snap = run_scan_sync(repo=repo, guard=guard, trigger_source="weekly_logon")
        repo.mark_weekly_scan(now)
        forecast = predict_disk_exhaustion(repo=repo, guard=guard)
        reclaimable_gb = snap.total_reclaimable_bytes / (1024**3)
        if reclaimable_gb >= app_settings.notify_threshold_gb:
            notify_user("Purger Weekly Briefing", forecast.weekly_digest)
        print(
            json.dumps(
                {
                    "ran": True,
                    "scan_id": snap.scan_id,
                    "reclaimable_bytes": snap.total_reclaimable_bytes,
                    "weekly_digest": forecast.weekly_digest,
                }
            )
        )
        return 0

    if args.command == "system-space":
        report = get_system_space_breakdown(guard=guard, top_processes=max(1, args.top))
        if args.json:
            print(report.model_dump_json(indent=2))
        else:
            print(report.summary)
            for vol in report.apfs_volumes:
                gb = vol.consumed_bytes / 1e9
                print(f"  [{vol.role}] {vol.name} ({vol.device}): {gb:.1f} GB ({vol.share_pct}%)")
            for rec in report.recommendations:
                print(f"  Tip: {rec}")
        return 0

    if args.command == "cybershield":
        if args.check_archive is not None:
            arch = inspect_archive_safety(archive_path=args.check_archive, guard=guard)
            if args.json:
                print(arch.model_dump_json(indent=2))
            else:
                print(arch.summary)
                for finding in arch.findings:
                    print(f"  [!] {finding}")
            return 0
        cs = run_cybershield_audit_sync(guard=guard)
        if args.json:
            print(cs.model_dump_json(indent=2))
        else:
            print(cs.summary)
            for defense in cs.defenses:
                print(f"  [{defense.status}] {defense.component}: {defense.detail}")
            for dl in cs.download_risks[:10]:
                print(f"  [{dl.risk_level}] {dl.filename}: {', '.join(dl.reasons)}")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
