"""Generate a reproducible synthetic core-network configuration graph.

This produces configuration declarations, not collected telemetry or events.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from threat_agent.contracts import DatasetManifest, ExtensionActivity  # noqa: E402
from threat_agent.data_foundation import BatchIngestionService, SQLiteActivityStore  # noqa: E402
from threat_agent.data_foundation.domain.entity_projection import entity_id_for  # noqa: E402

SOURCE = "generated-core-scenario"


def build_topology(spec: dict) -> dict:
    nodes, edges = {}, []
    zones = {x["id"]: x for x in spec["zones"]}
    hosts = {x["id"]: x for x in spec["hosts"]}
    functions = {x["id"]: x for x in spec["functions"]}
    if len(zones) != len(spec["zones"]) or len(hosts) != len(spec["hosts"]) or len(functions) != len(spec["functions"]):
        raise ValueError("duplicate zone, host or function identity")
    addresses, ports = set(), set()

    def node(kind, ref, name, **attrs):
        if ref in nodes:
            raise ValueError(f"duplicate entity {ref}")
        nodes[ref] = {"type": kind, "ref": ref, "attributes": {"name": name, "synthetic": True, **attrs}}
        return ref

    def edge(kind, source, target):
        if source not in nodes or target not in nodes:
            raise ValueError(f"unknown relation endpoint: {source} -> {target}")
        value = {"type": kind, "source": source, "target": target}
        if value in edges:
            raise ValueError(f"duplicate relation: {value}")
        edges.append(value)

    def interface(owner, ref, name, zone, address):
        if zone not in zones or ipaddress.ip_address(address) not in ipaddress.ip_network(zones[zone]["cidr"]):
            raise ValueError(f"address {address} is not in zone {zone}")
        if address in addresses:
            raise ValueError(f"duplicate address {address}")
        addresses.add(address)
        nic = node("network_interface", f"interface:{ref}", name, zone=zone)
        ip = node("ip_address", f"ip:{address}", address, address=address)
        edge("has_interface", owner, nic)
        edge("interface_address", nic, ip)
        edge("address_in_subnet", ip, f"subnet:{zone}")
        return ip

    pool = node("resource_pool", "pool:core", "核心网资源池", environment="演示")
    for z in zones.values():
        zone = node("network_zone", f"zone:{z['id']}", z["name"])
        subnet = node("subnet", f"subnet:{z['id']}", z["cidr"], cidr=z["cidr"])
        edge("contains_subnet", zone, subnet)
        control = node("security_control", f"control:{z['id']}", z["name"] + "访问控制", scope=z["name"], mode="演示配置")
        edge("protects", control, zone)

    for h in hosts.values():
        host = node("host", f"host:{h['id']}", h["name"], hostname=h["id"], os="Linux", cpu=h["cpu"], memory_gb=h["memory_gb"])
        edge("pool_contains", pool, host)
        for zone, address in h["interfaces"].items():
            interface(host, f"{h['id']}:{zone}", f"{h['id']} / {zones[zone]['name']}", zone, address)

    account = node("user", "account:core-service", "核心网服务账号", account_type="服务账号")
    config_store = node("storage", "storage:configs", "网络功能配置卷", storage_type="配置卷")
    for index, f in enumerate(functions.values(), 1):
        if f["host"] not in hosts:
            raise ValueError(f"unknown host for {f['id']}")
        fid = f["id"]
        nf = node("network_function", f"function:{fid}", f"{f['type']} · {f['name']}", function_type=f["type"], host_id=f["host"], component_id=fid)
        workload = node("workload", f"workload:{fid}", fid + " 工作负载", workload_type="容器（演示配置）", host_id=f["host"], component_id=fid)
        service = node("service", f"service:{fid}", f["name"] + "服务", service_type=f["type"])
        process = node("process", f"process:{fid}", fid + " 进程", process_name="open5gs-" + f["type"].lower() + "d",
                       executable="/usr/bin/open5gs-" + f["type"].lower() + "d", pid=2000 + index)
        config = node("file", f"file:{fid}:config", fid + " 配置", path="/etc/open5gs/" + f["type"].lower() + ".yaml")
        host = f"host:{f['host']}"
        edge("hosts_workload", host, workload)
        edge("function_on_workload", nf, workload)
        edge("provides_service", nf, service)
        edge("served_by", service, process)
        edge("workload_process", workload, process)
        edge("mounts", workload, config_store)
        edge("runs_as", account, process)
        edge("configured_by", process, config)
        edge("file_on_storage", config, config_store)
        control_ip = interface(workload, f"{fid}:control", fid + " 控制接口", "control", f["ip"])
        addrs = [(f["ip"], control_ip, f.get("ports", []))]
        if f.get("user_ip"):
            user_ip = interface(workload, f"{fid}:userplane", fid + " 用户面接口", "userplane", f["user_ip"])
            addrs.append((f["user_ip"], user_ip, f.get("user_ports", [])))
        for address, ip, entries in addrs:
            for port, proto, purpose in entries:
                if proto not in {"tcp", "udp", "sctp"} or not 1 <= port <= 65535 or (address, port, proto) in ports:
                    raise ValueError(f"invalid or duplicate endpoint {address}:{port}/{proto}")
                ports.add((address, port, proto))
                endpoint = node("network_endpoint", f"endpoint:{address}:{port}:{proto}", f"{address}:{port}/{proto}",
                                address=address, port=port, protocol=proto, purpose=purpose)
                edge("endpoint_uses_ip", endpoint, ip)
                edge("service_endpoint", service, endpoint)
                edge("process_endpoint", process, endpoint)

    for f in functions.values():
        for dep in f.get("depends_on", []):
            if dep not in functions or dep == f["id"]:
                raise ValueError(f"invalid dependency {f['id']} -> {dep}")
            edge("configured_dependency", f"function:{f['id']}", f"function:{dep}")
    return {"entities": list(nodes.values()), "relations": edges}


class ScenarioParser:
    name = "core-scenario"
    version = "1.0"

    def parse(self, record, payload):
        if payload.get("record_kind") == "simulated_event":
            return [ExtensionActivity(tenant_id=record.tenant_id, source_identity="parser:core-scenario",
                activity_id="activity-" + record.source_record_id, observed_at=record.observed_at,
                ingested_at=record.ingested_at, source_system=record.source_system,
                source_record_id=record.source_record_id,
                subject_refs=[entity_id_for(item["type"], item["ref"]) for item in payload["entity_refs"]],
                raw_record_ref=record.raw_record_id, normalizer_version=record.parser_version,
                extension_schema="core-scenario/simulated-event-v1",
                extension={"synthetic": True, "record_kind": "simulated_event", "scenario_id": payload["scenario_id"],
                           "scenario_label": payload["scenario_label"], "event": payload["event"]})]
        return [ExtensionActivity(tenant_id=record.tenant_id, source_identity="parser:core-scenario",
            activity_id="activity-" + record.source_record_id, observed_at=record.observed_at,
            ingested_at=record.ingested_at, source_system=record.source_system,
            source_record_id=record.source_record_id, subject_refs=["scenario:" + payload["scenario_id"]],
            raw_record_ref=record.raw_record_id, normalizer_version=record.parser_version,
            extension_schema="core-scenario/topology-v1",
            extension={"synthetic": True, "provenance": payload["provenance"], **payload["topology"]})]


def build_events(spec: dict, batch: str, topology: dict) -> list[dict]:
    functions = {f["id"]: f for f in spec["functions"]}
    nodes = {(item["type"], item["ref"]) for item in topology["entities"]}
    start = datetime.fromisoformat(spec["as_of"].replace("Z", "+00:00"))
    events = []

    def emit(label, kind, refs, detail):
        if any((item["type"], item["ref"]) not in nodes for item in refs):
            raise ValueError("simulated event references unknown entity")
        events.append({"event_id": f"{batch}-event-{len(events)+1:03d}", "source_system": SOURCE,
            "observed_at": (start + timedelta(minutes=1, seconds=len(events)*3)).isoformat(),
            "record_kind": "simulated_event", "scenario_id": spec["scenario_id"],
            "scenario_label": label, "entity_refs": refs,
            "event": {"kind": kind, "synthetic": True, **detail}})

    for function in functions.values():
        for dependency in function.get("depends_on", []):
            target = functions[dependency]
            port, protocol, _ = target["ports"][0]
            emit("正常服务依赖", "network_connection", [
                {"type": "process", "ref": f"process:{function['id']}"},
                {"type": "network_endpoint", "ref": f"endpoint:{target['ip']}:{port}:{protocol}"}],
                {"source_address": function["ip"], "destination_address": target["ip"],
                 "destination_port": port, "protocol": protocol})
    if "amf-01" in functions and "pcf-01" in functions:
        emit("跨组件配置访问", "file_access", [
            {"type": "process", "ref": "process:amf-01"},
            {"type": "file", "ref": "file:pcf-01:config"}],
            {"operation": "read", "path": "/etc/open5gs/pcf.yaml"})
    return events


def generate(spec_path: Path, output: Path, store_path: Path):
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    topo = build_topology(spec)
    digest = hashlib.sha256(json.dumps(spec, ensure_ascii=False, sort_keys=True).encode()).hexdigest()[:12]
    batch = f"{spec['scenario_id']}-{digest}"
    payload = {"event_id": batch, "source_system": SOURCE, "observed_at": spec["as_of"],
               "scenario_id": spec["scenario_id"], "provenance": spec["provenance"],
               "configuration": spec, "topology": topo}
    events = build_events(spec, batch, topo)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({**payload, "simulated_events": events}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    parser = ScenarioParser()
    manifest = DatasetManifest(tenant_id=f"scenario:{batch}", source_identity=SOURCE,
        dataset_id=spec["scenario_id"], dataset_version=spec["version"], batch_id=batch,
        source_system=SOURCE, connector_version="scenario-generator/1.0", parser_name=parser.name,
        parser_version=parser.version, expected_record_count=1 + len(events))
    store = SQLiteActivityStore(store_path)
    try:
        report = BatchIngestionService(store, parser).ingest_payloads(manifest, [payload, *events])
        if report.failed_records:
            raise RuntimeError(str(report.failures))
    finally:
        store.close()
    return {"batch": batch, "entities": len(topo["entities"]), "relations": len(topo["relations"]), "simulated_events": len(events),
            "imported": report.imported_records, "duplicates": report.duplicate_records, "output": str(output)}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--spec", type=Path, default=ROOT / "demo_data" / "core_network_scenario.json")
    cli.add_argument("--output", type=Path, default=ROOT / "outputs" / "core-scenario" / "topology.json")
    cli.add_argument("--store", type=Path, default=ROOT / "outputs" / "alert-activities.sqlite")
    args = cli.parse_args()
    print(json.dumps(generate(args.spec, args.output, args.store), ensure_ascii=False))
