"""TriageKit: a small, tested command-line toolkit for SOC log triage.

Three commands:
  run      read every supported file in a folder, enrich the IPs, write
           report.csv, triage.csv, recommendations.txt and audit_log.txt
  triage   per-IP failed-login table for one CSV sign-in export
  results  turn a saved enrichment results file into the same honest CSV report

Read-only and recommend-only: nothing here blocks, disables, isolates or
deletes anything, and the only network call is the documented enrichment.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import analysis
import config
import iocs
import readers
import recommendations
import report
from audit import AuditLog
from enrich import STATUS_NOT_ENRICHED, STATUS_OK, Enricher, mask_key

TOOL_VERSION = "1.0.0"

EXIT_OK = 0
EXIT_USAGE = 2      # bad arguments, or a live run without the API key
EXIT_RUN_ERROR = 3  # an input file or folder could not be used at all

TYPE_ORDER = {"ip": 0, "domain": 1, "md5": 2, "sha1": 3, "sha256": 4}

STATUS_ORDER = (
    STATUS_OK,
    "no_data",
    "skipped_internal",
    "not_enriched",
    "incomplete",
    "error_auth",
    "error_rate_limited",
    "error_timeout",
    "error_http",
)


# --- helpers ---------------------------------------------------------------
def frozen_clock(value):
    """Return a clock stuck at one UTC moment (reproducible sample output)."""
    if not value:
        return None
    try:
        moment = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise SystemExit(
            f"TriageKit: --frozen-time must look like 2026-03-12T12:00:00Z (got {value!r})"
        ) from exc
    return lambda: moment


def api_key_from_environment(env=None):
    env = env if env is not None else os.environ
    return (env.get(config.ENV_KEY_NAME) or "").strip()


def live_key_error():
    return (
        f"TriageKit: live enrichment needs {config.ENV_KEY_NAME}, which is not set.\n"
        "  Set it for this terminal only, never in a file:\n"
        f"    PowerShell:  $env:{config.ENV_KEY_NAME} = 'your-key'\n"
        f"    macOS/Linux: export {config.ENV_KEY_NAME}='your-key'\n"
        "  Or run the same command with --offline to use the local lab intel file.\n"
        "  Nothing was sent and no report was written."
    )


def count_by_status(rows):
    counts = {}
    for row in rows:
        status = row.get("status", config.NA)
        counts[status] = counts.get(status, 0) + 1
    return counts


# --- run -------------------------------------------------------------------
def cmd_run(args):
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    audit = AuditLog(outdir / config.AUDIT_FILE_NAME)
    mode = "live" if args.live else "offline"
    key = ""
    if args.live:
        key = api_key_from_environment()
        if not key:
            print(live_key_error(), file=sys.stderr)
            audit.write("run_stopped", reason="missing_api_key", env_var=config.ENV_KEY_NAME)
            audit.close()
            return EXIT_USAGE
        audit.write("api_key_loaded", env_var=config.ENV_KEY_NAME, key=mask_key(key))

    audit.write(
        "run_start",
        tool="TriageKit",
        version=TOOL_VERSION,
        mode=mode,
        input=str(args.input),
        outdir=str(outdir),
    )

    try:
        groups = readers.discover_inputs(args.input)
    except readers.ToolkitError as exc:
        print(f"TriageKit: {exc}", file=sys.stderr)
        audit.write("run_error", reason=str(exc))
        audit.close()
        return EXIT_RUN_ERROR

    for path in groups["skipped"]:
        audit.write("input_skipped", file=path.name,
                    reason="name does not match a supported pattern (see README)")

    # --- SSH logs ----------------------------------------------------------
    ssh_events = []
    for path in groups["ssh_logs"]:
        events = readers.read_ssh_log(path)
        for event in events:
            event["source"] = path.name
        ssh_events.extend(events)
        failed = sum(1 for event in events if event["event"] == "failed")
        audit.write("read_ssh_log", file=path.name, events=len(events), failed=failed)

    # --- CSV sign-ins ------------------------------------------------------
    signin_records, signin_bad = [], []
    for path in groups["signin_csvs"]:
        records, bad = readers.read_signins_csv(path)
        for record in records:
            record["source"] = path.name
        signin_records.extend(records)
        signin_bad.extend(bad)
        audit.write("read_signins_csv", file=path.name, records=len(records), bad_records=len(bad))
    for record in signin_bad:
        audit.write("signin_record_rejected", file=record.get("source", ""),
                    order=record.get("order"), reason=record.get("error", "unknown"))

    # --- alerts ------------------------------------------------------------
    alerts, alerts_bad = [], []
    for path in groups["alert_json"]:
        found, bad = readers.read_alerts_json(path)
        alerts.extend(found)
        alerts_bad.extend(bad)
        audit.write("read_alerts_json", file=path.name, alerts=len(found), bad_records=len(bad))
    for path in groups["alert_jsonl"]:
        found, bad = readers.read_alerts_jsonl(path)
        alerts.extend(found)
        alerts_bad.extend(bad)
        audit.write("read_alerts_jsonl", file=path.name, alerts=len(found), bad_records=len(bad))
    alerts_without_ip = sum(1 for alert in alerts if alert["ip"] == config.NA)
    if alerts_without_ip:
        audit.write("alerts_without_ip", count=alerts_without_ip, shown_as=config.NA)

    # --- IOC extraction ----------------------------------------------------
    entries, seen = [], set()

    def add_ioc(raw, ioc_type, source_file):
        key = (ioc_type, str(raw).lower())
        if key in seen:
            return
        seen.add(key)
        entries.append({"ioc_raw": str(raw), "ioc_type": ioc_type, "first_seen": source_file,
                        "order": len(entries)})

    for path in groups["texts"]:
        try:
            text = readers.read_text_file(path)
        except readers.ToolkitError as exc:
            audit.write("text_read_failed", file=path.name, reason=str(exc))
            continue
        extraction = iocs.extract_iocs(text)
        for ioc_type in ("ip", "domain", "md5", "sha1", "sha256"):
            for value in extraction[ioc_type]:
                add_ioc(value, ioc_type, path.name)
        for candidate, reason in extraction["rejected"]:
            audit.write("ioc_rejected", file=path.name, candidate=iocs.defang(candidate),
                        reason=reason)
        audit.write("extract_iocs", file=path.name,
                    ip=len(extraction["ip"]), domain=len(extraction["domain"]),
                    md5=len(extraction["md5"]), sha1=len(extraction["sha1"]),
                    sha256=len(extraction["sha256"]), rejected=len(extraction["rejected"]))

    for alert in alerts:
        if alert["ip"] != config.NA:
            add_ioc(alert["ip"], "ip", alert["source_file"] or "alerts")
    for record in signin_records:
        add_ioc(record["src_ip"], "ip", record["source"])

    # --- enrichment --------------------------------------------------------
    enricher = Enricher(
        mode=mode,
        lab_intel_path=args.lab_intel,
        api_key=key or None,
        clock=frozen_clock(args.frozen_time),
        cache_path=outdir / config.CACHE_FILE_NAME,
    )
    audit.write("enrichment_start", mode=mode,
                source=config.OFFLINE_SOURCE_NAME if mode == "offline" else config.PROVIDER_NAME,
                cache_file=config.CACHE_FILE_NAME)

    ssh_by_ip = {row["ip"]: row for row in analysis.analyse_attempts(
        analysis.ssh_attempts(ssh_events), config.FAILED_LOGIN_THRESHOLD)}
    signin_by_ip = {row["ip"]: row for row in analysis.analyse_attempts(
        analysis.signin_attempts(signin_records), config.FAILED_LOGIN_THRESHOLD)}

    rows = []
    for entry in entries:
        raw, ioc_type = entry["ioc_raw"], entry["ioc_type"]
        ssh_row = ssh_by_ip.get(raw, {})
        signin_row = signin_by_ip.get(raw, {})
        if ioc_type == "ip":
            result = enricher.lookup(raw)
            audit.write("enrichment_lookup", ioc=iocs.defang(raw), status=result["status"],
                        source=result["source"], score=result["score"],
                        cached="yes" if result.get("cached") else "no")
        else:
            result = {
                "status": STATUS_NOT_ENRICHED,
                "source": config.NA,
                "score": config.NA,
                "report_count": config.NA,
                "country": config.NA,
                "usage_type": config.NA,
                "checked_at_utc": config.NA,
                "note": "enrichment covers public IPv4 addresses only",
            }
        rows.append({
            "ioc": iocs.defang(raw) if ioc_type in ("ip", "domain") else raw,
            "ioc_raw": raw,
            "ioc_type": ioc_type,
            "status": result["status"],
            "source": result["source"],
            "score": result["score"],
            "report_count": result["report_count"],
            "country": result["country"],
            "usage_type": result["usage_type"],
            "checked_at_utc": result["checked_at_utc"],
            "ssh_failed_logins": ssh_row.get("failed", 0),
            "signin_failed_logins": signin_row.get("failed", 0),
            "distinct_users": ssh_row.get("distinct_users", 0),
            "pattern": ssh_row.get("pattern", analysis.PATTERN_NONE),
            "success_after": "yes" if ssh_row.get("success_after") else "no",
            "allowlisted": "yes" if raw in config.ALLOWLIST else "no",
            "first_seen": entry["first_seen"],
            "note": result["note"],
            "_order": entry["order"],
        })

    # Predictable row order: IPs, then domains, then MD5, SHA-1, SHA-256,
    # each group in first-appearance order.
    rows.sort(key=lambda row: (TYPE_ORDER.get(row["ioc_type"], 9), row["_order"]))

    report_path = outdir / config.REPORT_FILE_NAME
    row_count = report.write_report(report_path, rows)
    audit.write("report_written", file=report_path.name, rows=row_count,
                unique_iocs=len(entries))

    # --- per-IP triage table ----------------------------------------------
    triage_lines = ["source,ip,failed,distinct_users,pattern,success_after,lead"]
    for source_name, per_ip in (("ssh", ssh_by_ip), ("signin", signin_by_ip)):
        for row in per_ip.values():
            triage_lines.append(
                f"{source_name},{row['ip']},{row['failed']},{row['distinct_users']},"
                f"{row['pattern_short']},{'yes' if row['success_after'] else 'no'},"
                f"{'yes' if row['lead'] else 'no'}"
            )
    triage_path = outdir / config.TRIAGE_FILE_NAME
    triage_path.write_text("\n".join(triage_lines) + "\n", encoding="utf-8")
    audit.write("triage_written", file=triage_path.name, rows=len(triage_lines) - 1)

    # --- recommendations ---------------------------------------------------
    text = recommendations.build_recommendations(rows)
    recommendations_path = outdir / config.RECOMMENDATIONS_FILE_NAME
    recommend_count = recommendations.write_recommendations(recommendations_path, text)
    audit.write("recommendations_written", file=recommendations_path.name,
                lines=recommend_count)

    # --- summary -----------------------------------------------------------
    status_counts = count_by_status(rows)
    type_counts = {}
    for entry in entries:
        type_counts[entry["ioc_type"]] = type_counts.get(entry["ioc_type"], 0) + 1
    summary = {
        "input": str(args.input),
        "mode": mode,
        "ssh_events": len(ssh_events),
        "ssh_failed": sum(1 for event in ssh_events if event["event"] == "failed"),
        "signin_records": len(signin_records),
        "signin_bad": len(signin_bad),
        "alerts": len(alerts),
        "alerts_without_ip": alerts_without_ip,
        "unique_iocs": len(entries),
        "types": type_counts,
        "statuses": status_counts,
        "cache_hits": enricher.stats["cache_hits"],
        "report_rows": row_count,
        "recommendations": recommend_count,
    }
    print_summary(summary, outdir)
    audit.write("run_end", status="ok", rows=row_count, recommendations=recommend_count)
    audit.close()
    return EXIT_OK


def print_summary(summary, outdir):
    types = ", ".join(f"{name} {count}" for name, count in sorted(summary["types"].items()))
    statuses = ", ".join(
        f"{name} {summary['statuses'][name]}"
        for name in STATUS_ORDER
        if summary["statuses"].get(name)
    )
    print("TriageKit run summary")
    print("---------------------")
    print(f"  input folder     : {summary['input']}")
    print(f"  mode             : {summary['mode']}")
    print(f"  SSH events       : {summary['ssh_events']} ({summary['ssh_failed']} failed)")
    print(f"  sign-in records  : {summary['signin_records']} ({summary['signin_bad']} bad rows kept out)")
    print(f"  alerts           : {summary['alerts']} ({summary['alerts_without_ip']} without an IP, shown as N/A)")
    print(f"  unique IOCs      : {summary['unique_iocs']} ({types})")
    print(f"  enrichment       : {statuses or 'nothing to enrich'}")
    print(f"  cache hits       : {summary['cache_hits']}")
    print(f"  report rows      : {summary['report_rows']} -> {Path(outdir) / config.REPORT_FILE_NAME}")
    print(f"  recommendations  : {summary['recommendations']} -> {Path(outdir) / config.RECOMMENDATIONS_FILE_NAME}")
    print(f"  audit log        : {Path(outdir) / config.AUDIT_FILE_NAME}")
    print("  no action taken  : every recommendation needs analyst approval")


# --- triage ----------------------------------------------------------------
def cmd_triage(args):
    try:
        records, bad = readers.read_signins_csv(args.input)
    except readers.ToolkitError as exc:
        print(f"TriageKit: {exc}", file=sys.stderr)
        return EXIT_RUN_ERROR
    rows = analysis.analyse_attempts(analysis.signin_attempts(records),
                                     config.FAILED_LOGIN_THRESHOLD)
    table = analysis.format_triage_table(rows)
    if args.out:
        Path(args.out).write_text(table, encoding="utf-8")
        print(f"TriageKit: {len(rows)} IPs ({len(bad)} bad rows skipped) -> {args.out}")
    else:
        sys.stdout.write(table)
    return EXIT_OK


# --- results ---------------------------------------------------------------
def normalise_result_record(record):
    """Turn one saved enrichment result into a report row.

    The point is honesty: a record with no score keeps its row and gets a
    status that says why, instead of disappearing from the report.
    """
    if not isinstance(record, dict):
        return None
    raw = str(record.get("ioc") or "").strip()
    if not raw:
        return None
    ioc_type = str(record.get("type") or "unknown").lower()
    score = record.get("score")
    verdict = record.get("verdict")
    source = record.get("source") or config.NA
    notes = []
    status = "ok"
    if score is None or str(score).strip() == "":
        status = "incomplete"
        notes.append("score missing in the input record")
    else:
        try:
            score = int(str(score).strip())
        except ValueError:
            status = "incomplete"
            notes.append(f"score {score!r} is not a number")
            score = config.NA
    raw_block = record.get("raw")
    if isinstance(raw_block, dict) and raw_block.get("note"):
        notes.append(f"provider note: {raw_block['note']}")
    if verdict:
        notes.append(f"verdict in the input file: {verdict}")
    if not notes:
        notes.append("read from a saved results file, not re-checked")
    return {
        "ioc": iocs.defang(raw) if ioc_type in ("ip", "domain") else raw,
        "ioc_raw": raw,
        "ioc_type": ioc_type,
        "status": status,
        "source": source,
        "score": score,
        "report_count": config.NA,
        "country": config.NA,
        "usage_type": config.NA,
        "checked_at_utc": config.NA,
        "ssh_failed_logins": config.NA,
        "signin_failed_logins": config.NA,
        "distinct_users": config.NA,
        "pattern": config.NA,
        "success_after": config.NA,
        "allowlisted": "yes" if raw in config.ALLOWLIST else "no",
        "first_seen": "saved results file",
        "note": "; ".join(notes),
    }


def cmd_results(args):
    try:
        data = json.loads(Path(args.input).read_text(encoding="utf-8"))
    except FileNotFoundError:
        print(f"TriageKit: input file not found: {args.input}", file=sys.stderr)
        return EXIT_RUN_ERROR
    except json.JSONDecodeError as exc:
        print(f"TriageKit: invalid JSON in {args.input} at line {exc.lineno}: {exc.msg}",
              file=sys.stderr)
        return EXIT_RUN_ERROR
    if isinstance(data, dict):
        data = data.get("results", [data])
    if not isinstance(data, list):
        print(f"TriageKit: {args.input} must contain a JSON array of result records",
              file=sys.stderr)
        return EXIT_RUN_ERROR
    rows, dropped = [], 0
    for record in data:
        row = normalise_result_record(record)
        if row is None:
            dropped += 1
            continue
        rows.append(row)
    written = report.write_report(args.report, rows)
    print(f"TriageKit: {written} rows -> {args.report}")
    if dropped:
        print(f"  {dropped} record(s) had no ioc field and could not be written", file=sys.stderr)
    for row in rows:
        if row["status"] != "ok":
            print(f"  {row['ioc']}  status={row['status']}  {row['note']}")
    return EXIT_OK


# --- parser ----------------------------------------------------------------
def build_parser():
    parser = argparse.ArgumentParser(
        prog="triagekit.py",
        description="TriageKit: read SOC logs, extract and enrich IOCs, write an honest CSV report.",
    )
    parser.add_argument("--version", action="version", version=f"TriageKit {TOOL_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    run_parser = sub.add_parser("run", help="read a folder or file and write the full output set")
    run_parser.add_argument("--input", required=True, help="input file or folder")
    run_parser.add_argument("--outdir", default=".",
                            help="where report.csv, triage.csv, recommendations.txt and audit_log.txt go")
    run_parser.add_argument("--offline", action="store_true",
                            help="use the local lab intel file (default)")
    run_parser.add_argument("--live", action="store_true",
                            help="call the threat-intelligence API (needs the key in the environment)")
    run_parser.add_argument("--lab-intel", default="data/lab_intel.json",
                            help="offline intel file used by --offline")
    run_parser.add_argument("--frozen-time", default=None,
                            help="fix the enrichment check time (2026-03-12T12:00:00Z) so the sample report is reproducible")
    run_parser.set_defaults(func=cmd_run)

    triage_parser = sub.add_parser("triage", help="per-IP failed-login table for one CSV sign-in export")
    triage_parser.add_argument("--input", required=True, help="CSV sign-in export")
    triage_parser.add_argument("--out", default=None, help="write the table here instead of stdout")
    triage_parser.set_defaults(func=cmd_triage)

    results_parser = sub.add_parser("results", help="turn a saved enrichment results file into report.csv")
    results_parser.add_argument("--input", required=True, help="JSON results file")
    results_parser.add_argument("--report", default="report_from_results.csv",
                                help="where to write the report")
    results_parser.set_defaults(func=cmd_results)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "live", False) and getattr(args, "offline", False):
        print("TriageKit: choose --offline or --live, not both", file=sys.stderr)
        return EXIT_USAGE
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
