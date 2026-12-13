from __future__ import annotations

from ...contracts import JudgmentResult, ResponseContext, SearchEntitiesInput


class EntityResponseContextAdapter:
    """Use entity-layer asset records as candidate context for a judgment."""

    def __init__(self, data):
        self.data = data

    def load(self, judgment: JudgmentResult) -> ResponseContext:
        candidates: dict[tuple[str, str], dict] = {}
        hosts: dict[str, dict] = {}
        missing: list[str] = []
        query_failed = False
        read_snapshots = getattr(self.data, "list_entity_snapshots", None)
        if not callable(read_snapshots):
            missing.append("实体数据源未提供资产资料查询")
            query_failed = True
        else:
            for host_ref in dict.fromkeys(judgment.asserted_host_refs):
                try:
                    identity = self.data.resolve_entity(judgment.tenant_id, host_ref)
                except ValueError as error:
                    missing.append(f"主机身份解析未完成：{error}")
                    query_failed = True
                    identity = None
                if identity is not None and identity.entity_type == "host":
                    # Identity attributes describe this source's host; snapshots
                    # remain separate records and are not timestamped evidence.
                    item = {
                        "entity_ref": identity.entity_id,
                        "requested_ref": host_ref,
                        "aliases": [alias.model_dump(mode="json") for alias in identity.aliases],
                        "attributes": identity.attributes,
                        "snapshots": [],
                    }
                    try:
                        cursor = None
                        while True:
                            page = read_snapshots(identity.entity_id, limit=100, cursor=cursor)
                            item["snapshots"].extend(
                                {"source_system": snapshot.source_system,
                                 "source_record_id": snapshot.source_record_id,
                                 "attributes": snapshot.attributes}
                                for snapshot in page.snapshots
                            )
                            cursor = page.next_cursor
                            if not cursor:
                                break
                    except ValueError as error:
                        missing.append(f"主机资料查询未完成：{error}")
                        query_failed = True
                    hosts[identity.entity_id] = item
                terms = [alias.source_id for alias in identity.aliases] if identity and identity.aliases else [host_ref]
                try:
                    for term in terms:
                        cursor = None
                        while True:
                            page = self.data.search_entities(SearchEntitiesInput(
                                text=term, entity_type="business_asset", limit=200, cursor=cursor,
                            ))
                            for hit in page.entities:
                                if not hit.snapshot_count:
                                    continue
                                snapshot_cursor = None
                                while True:
                                    snapshots = read_snapshots(hit.entity_ref, limit=100, cursor=snapshot_cursor)
                                    for snapshot in snapshots.snapshots:
                                        key = (hit.entity_ref, snapshot.source_record_id)
                                        item = candidates.setdefault(key, {
                                            "entity_ref": hit.entity_ref,
                                            "source_system": snapshot.source_system,
                                            "source_record_id": snapshot.source_record_id,
                                            "attributes": snapshot.attributes,
                                            "matched_host_refs": [],
                                            "association": "按主机标识检索到的候选，跨来源身份待核实",
                                        })
                                        if host_ref not in item["matched_host_refs"]:
                                            item["matched_host_refs"].append(host_ref)
                                    snapshot_cursor = snapshots.next_cursor
                                    if not snapshot_cursor:
                                        break
                            cursor = page.next_cursor
                            if not cursor:
                                break
                except ValueError as error:
                    missing.append(f"资产资料查询未完成：{error}")
                    query_failed = True
        if candidates:
            missing.append("资产资料与调查主机的跨来源关联尚未确认")
        elif not query_failed:
            missing.append("未找到可关联的业务资产资料")
        return ResponseContext(
            tenant_id=judgment.tenant_id, case_id=judgment.case_id,
            source_identity="entity-data/asset-context",
            asset_context={"hosts": list(hosts.values()), "candidate_assets": list(candidates.values())},
            missing_context=list(dict.fromkeys(missing)),
        )
