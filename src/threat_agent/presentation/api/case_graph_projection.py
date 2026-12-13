"""Project only actual report citations back to their queried activities."""
from __future__ import annotations

from ...shared.errors import AmbiguousEntityReference


def project_single_conditions(activities: list[dict], unknown_file_alerts: list[dict] | None = None) -> list[dict]:
    """Count simple matches in the selected dataset without assigning a verdict."""
    process_names = {item.get("process_ref"): item.get("executable") for item in activities
                     if item.get("activity_type") == "process" and item.get("process_ref")}
    service_matches = {}
    network_matches = {}
    unknown_matches = {}
    for alert in unknown_file_alerts or []:
        key = (alert.get("host_ref") or "未知主机", alert.get("file_path") or "未知文件")
        unknown_matches[key] = unknown_matches.get(key, 0) + 1
    for item in activities:
        source_data = item.get("extension", {}).get("source_data", {})
        if item.get("activity_type") == "service" and item.get("operation") == "enable":
            key = (item.get("host_ref") or "未知主机", (item.get("service_ref") or "未知服务").rsplit(":", 1)[-1])
            service_matches[key] = service_matches.get(key, 0) + 1
        if item.get("activity_type") == "network" and item.get("operation") == "connect" and source_data.get("remote_port") == 443:
            process = item.get("process_ref")
            key = (item.get("host_ref") or "未知主机", process_names.get(process) or process or "未知进程")
            network_matches[key] = network_matches.get(key, 0) + 1
    return [
        {"condition": "未知文件事件", "matches": [{"host": host, "object": obj, "count": count}
                      for (host, obj), count in sorted(unknown_matches.items())]},
        {"condition": "启用服务", "matches": [{"host": host, "object": obj, "count": count}
                      for (host, obj), count in sorted(service_matches.items())]},
        {"condition": "连接目标端口 443", "matches": [{"host": host, "object": obj, "count": count}
                      for (host, obj), count in sorted(network_matches.items())]},
    ]


def project_case_run(investigation, data) -> dict:
    report = investigation.investigation_report
    events = investigation.events
    queried = {}
    evidence_to_activity = {}
    queries = {}
    for event in events:
        result = event.details.get("result")
        if not isinstance(result, dict):
            continue
        if result.get("query_id"):
            boundary = result.get("execution_boundary") or {}
            queries[result["query_id"]] = {"query_id": result["query_id"],
                                           "tool": event.details.get("tool_name"),
                                           "applied_scope": boundary.get("applied_scope"),
                                           "returned_count": boundary.get("returned_count"),
                                           "next_cursor": boundary.get("next_cursor")}
        for activity in [*(result.get("activities") or []), *(result.get("timeline") or [])]:
            if isinstance(activity, dict) and activity.get("activity_id"):
                queried[activity["activity_id"]] = activity
        for reference in result.get("evidence_references") or []:
            if isinstance(reference, dict) and reference.get("evidence_id") and reference.get("activity_ref"):
                evidence_to_activity[reference["evidence_id"]] = reference["activity_ref"]

    result = {
        "run_id": investigation.run.run_id,
        "status": investigation.run.status,
        "stage": investigation.run.stage,
        "error_type": investigation.run.error_type,
        "queried_activity_count": len(queried),
        "queried_activity_refs": sorted(queried),
        "report": None,
        "evidence": [],
        "unmapped_refs": [],
        "counter_evidence_records": [],
        "unmapped_counter_refs": [],
        "counter_query_refs": [],
        "query_refs": [],
        "query_boundaries": {},
    }
    if report is None:
        return result
    cited = set(report.supporting_evidence_refs) | set(report.verdict.supporting_refs)
    for statement in report.key_evidence:
        cited.update(statement.supporting_refs)
    result["report"] = {
        "publication_status": report.publication_status,
        "verdict": report.verdict.model_dump(mode="json"),
        "executive_summary": report.executive_summary,
        "key_evidence": [statement.model_dump(mode="json") for statement in report.key_evidence],
        "counter_evidence": [statement.model_dump(mode="json") for statement in report.counter_evidence],
        "limitations": report.limitations,
        "unresolved_questions": report.unresolved_questions,
    }
    counter_cited = set(getattr(report.verdict, "contradicting_refs", []))
    for statement in report.counter_evidence:
        counter_cited.update(statement.supporting_refs)

    def map_records(refs, output_key, missing_key, query_key):
        by_activity = {}
        for ref in sorted(refs):
            if ref in queries:
                result[query_key].append(ref)
                result["query_boundaries"][ref] = queries[ref]
                continue
            activity_ref = evidence_to_activity.get(ref, ref if ref in queried else None)
            if activity_ref is None or activity_ref not in queried:
                result[missing_key].append(ref)
                continue
            by_activity.setdefault(activity_ref, []).append(ref)
        for activity_ref, references in by_activity.items():
            raw = data.get_raw_record("", activity_ref)
            if raw is None:
                result[missing_key].extend(references)
                continue
            activity = raw.activity
            entity_refs = set()
            unresolved_entity_refs = []
            for ref in {*activity.subject_refs, *activity.actor_refs, *activity.target_refs}:
                try:
                    identity = data.resolve_entity("", ref)
                except AmbiguousEntityReference:
                    unresolved_entity_refs.append(ref)
                    continue
                if identity is not None:
                    entity_refs.add(identity.entity_id)
                else:
                    unresolved_entity_refs.append(ref)
            result[output_key].append({
                "activity_ref": activity_ref,
                "references": references,
                "activity_type": activity.activity_type,
                "observed_at": activity.observed_at.isoformat(),
                "entity_refs": sorted(entity_refs),
                "unresolved_entity_refs": sorted(unresolved_entity_refs),
                "raw": raw.payload,
            })

    map_records(cited, "evidence", "unmapped_refs", "query_refs")
    map_records(counter_cited, "counter_evidence_records", "unmapped_counter_refs", "counter_query_refs")
    return result
