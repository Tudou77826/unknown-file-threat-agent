from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone

from ...contracts import EntityAlias, EntityIdentity, NormalizedActivity, ObservedRelation


RESOLVER_VERSION = "entity-resolver/1.0"


def entity_id_for(kind: str, value: str) -> str:
    digest = hashlib.sha256(f"{kind}:{value}".encode()).hexdigest()[:24]
    return f"entity-{kind}-{digest}"


def _relation_id(kind: str, source: str, target: str, activity_id: str) -> str:
    digest = hashlib.sha256(f"{kind}:{source}:{target}:{activity_id}".encode()).hexdigest()[:24]
    return f"relation-{digest}"


def _process_lifecycle(source_ref: str) -> str | None:
    value = source_ref.rsplit(":", 1)[-1]
    if value.isdigit() and len(value) >= 10:
        return datetime.fromtimestamp(int(value) / 1000, tz=timezone.utc).isoformat()
    return None


@dataclass(frozen=True)
class EntityProjection:
    entities: list[EntityIdentity]
    relations: list[ObservedRelation]


class DeterministicEntityProjector:
    """Build a reconstructable identity/relationship projection from observed activities."""

    def project(self, activity: NormalizedActivity) -> EntityProjection:
        entities: dict[str, EntityIdentity] = {}
        relations: list[ObservedRelation] = []

        def entity(kind: str, source_ref: str, *, lifecycle: str | None = None, **attributes):
            if kind == "process" and lifecycle is None:
                lifecycle = _process_lifecycle(source_ref)
            identity_key = f"{source_ref}:{lifecycle}" if lifecycle else source_ref
            entity_id = entity_id_for(kind, identity_key)
            entities[entity_id] = EntityIdentity(
                tenant_id=activity.tenant_id,
                source_identity=RESOLVER_VERSION,
                entity_id=entity_id,
                entity_type=kind,
                aliases=[EntityAlias(source_system=activity.source_system, source_id=source_ref)],
                valid_from=activity.observed_at if lifecycle else None,
                resolution_confidence=1.0 if lifecycle or kind != "process" else 0.6,
                attributes={key: value for key, value in attributes.items() if value is not None},
            )
            return entity_id

        def relation(kind: str, source: str, target: str, *, resolved: bool = True, reason: str | None = None):
            relations.append(ObservedRelation(
                tenant_id=activity.tenant_id,
                source_identity=RESOLVER_VERSION,
                relation_id=_relation_id(kind, source, target, activity.activity_id),
                relation_type=kind,
                source_entity_ref=source,
                target_entity_ref=target,
                valid_from=activity.observed_at,
                supporting_activity_refs=[activity.activity_id],
                resolution_status="resolved" if resolved else "candidate",
                confidence=1.0 if resolved else 0.6,
                ambiguity_reason=reason,
                resolver_version=RESOLVER_VERSION,
            ))

        if activity.activity_type == "extension" and activity.source_system == "generated-core-scenario" and activity.extension_schema == "core-scenario/topology-v1":
            nodes = {}
            for item in activity.extension.get("entities", []):
                nodes[item["ref"]] = entity(item["type"], item["ref"], **item.get("attributes", {}))
            for item in activity.extension.get("relations", []):
                relation(item["type"], nodes[item["source"]], nodes[item["target"]], resolved=False,
                         reason="synthetic topology declared in demo configuration; not an observed event")
            return EntityProjection(list(entities.values()), relations)

        host_ref = getattr(activity, "host_ref", None)
        host_id = entity("host", host_ref) if host_ref else None
        for ref in _activity_refs(activity):
            if ref.startswith("user:"):
                entity("user", ref)

        if activity.activity_type == "process":
            lifecycle = activity.process_started_at.isoformat() if activity.process_started_at else None
            source_data = activity.extension.get("source_data") or {}
            process_id = entity(
                "process", activity.process_ref, lifecycle=lifecycle,
                host_ref=activity.host_ref, pid=activity.pid, started_at=lifecycle,
                executable=activity.executable, command_line=activity.command_line,
                process_name=source_data.get("process_name") if isinstance(source_data, dict) else None,
            )
            if isinstance(source_data, dict) and source_data.get("simulation") is True and source_data.get("demo_function_ref"):
                function_id = entity("network_function", source_data["demo_function_ref"],
                                     name=source_data.get("demo_role"), simulation=True)
                relation("simulated_by", function_id, process_id, resolved=False,
                         reason="component role is declared by the demo, not a discovered network function")
                if source_data.get("demo_service_ref"):
                    service_id = entity("service", source_data["demo_service_ref"],
                                        name=source_data.get("demo_role"), simulation=True)
                    relation("provides_service", function_id, service_id, resolved=False,
                             reason="service role is declared by the demo configuration")
                    relation("served_by", service_id, process_id, resolved=False,
                             reason="service process is declared by the demo launcher")
                if source_data.get("demo_config_ref"):
                    config_id = entity("file", source_data["demo_config_ref"], path=source_data.get("demo_config_path"),
                                       digest=source_data.get("demo_config_sha256"))
                    relation("configured_by", process_id, config_id, resolved=False,
                             reason="configuration file is supplied by the demo launcher")
                if source_data.get("demo_script_ref"):
                    script_id = entity("file", source_data["demo_script_ref"], path=source_data.get("demo_script_path"),
                                       digest=source_data.get("demo_script_sha256"))
                    relation("invoked_with_script", process_id, script_id, resolved=False,
                             reason="script path is from the collector's child-process invocation")
                context = source_data.get("host_context") or {}
                if host_id and isinstance(context, dict):
                    loop = context.get("loopback") or {}
                    values = loop.get("value") if loop.get("status") == "observed" else None
                    for item in values if isinstance(values, list) else [values] if isinstance(values, dict) else []:
                        if item.get("IPAddress") != "127.0.0.1" or item.get("InterfaceIndex") is None:
                            continue
                        interface_id = entity("network_interface", f"interface:{host_ref}:{item['InterfaceIndex']}",
                                              name=item.get("InterfaceAlias"), index=item["InterfaceIndex"])
                        ip_id = entity("ip_address", f"ip:{host_ref}:127.0.0.1", address="127.0.0.1")
                        relation("has_interface", host_id, interface_id, resolved=False,
                                 reason="interface is from a point-in-time OS configuration query")
                        relation("interface_address", interface_id, ip_id, resolved=False,
                                 reason="address binding is from a point-in-time OS configuration query")
                    firewall = context.get("firewall") or {}
                    values = firewall.get("value") if firewall.get("status") == "observed" else None
                    for item in values if isinstance(values, list) else [values] if isinstance(values, dict) else []:
                        if not item.get("Name"):
                            continue
                        control_id = entity("security_control", f"firewall-profile:{host_ref}:{item['Name']}",
                                            name=item["Name"], enabled=item.get("Enabled"),
                                            default_inbound=item.get("DefaultInboundAction"),
                                            default_outbound=item.get("DefaultOutboundAction"))
                        relation("host_firewall_profile", host_id, control_id, resolved=False,
                                 reason="configured profile does not establish active scope or traffic decision")
                    account = context.get("account") or {}
                    if account.get("status") == "observed" and account.get("value"):
                        user_id = entity("user", f"user:{host_ref}:{account['value']}", name=account["value"])
                        relation("collector_account", host_id, user_id, resolved=False,
                                 reason="whoami identifies the collector account, not each process owner")
            if host_id:
                relation("hosts", host_id, process_id, resolved=lifecycle is not None,
                         reason=None if lifecycle else "process start time is unavailable")
            # An explicit service/process association in the source record is
            # evidence of the relationship; temporal proximity alone is not.
            if isinstance(source_data, dict) and source_data.get("service_ref"):
                service_id = entity("service", str(source_data["service_ref"]))
                relation("served_by", service_id, process_id, resolved=lifecycle is not None,
                         reason=None if lifecycle else "process start time is unavailable")
            if activity.parent_process_ref:
                parent_id = entity("process", activity.parent_process_ref)
                relation("parent_of", parent_id, process_id, resolved=lifecycle is not None,
                         reason=None if lifecycle else "child process lifecycle is incomplete")
            for target in activity.target_refs:
                executable_path = (activity.executable if isinstance(source_data, dict) and activity.operation in {"execute", "observe"}
                                   and source_data.get("file_ref") == target else None)
                file_id = entity("file", target, path=executable_path)
                observed = activity.operation == "observe"
                relation("observed_executable" if observed else "executes", process_id, file_id,
                         resolved=not observed,
                         reason="process lifetime is not verified" if observed else None)
        elif activity.activity_type == "file":
            file_id = entity("file", activity.file_ref, digest=activity.content_digest, path=activity.path)
            if activity.acting_process_ref:
                process_id = entity("process", activity.acting_process_ref)
                relation("acts_on", process_id, file_id, resolved=False,
                         reason="acting process reference has no verified lifecycle in this activity")
        elif activity.activity_type == "network":
            if activity.process_ref:
                process_id = entity("process", activity.process_ref)
                if activity.source_system == "local-core-demo":
                    for ref in (activity.source_endpoint_ref, activity.destination_endpoint_ref):
                        if ref and ref.startswith("endpoint:127.0.0.1:"):
                            endpoint_id = entity("network_endpoint", ref)
                            ip_id = entity("ip_address", f"ip:{activity.host_ref}:127.0.0.1", address="127.0.0.1")
                            relation("endpoint_uses_ip", endpoint_id, ip_id, resolved=False,
                                     reason="address was observed in the local socket table")
                if activity.source_endpoint_ref and activity.destination_endpoint_ref and activity.operation == "observe":
                    local_id = entity("network_endpoint", activity.source_endpoint_ref)
                    remote_id = entity("network_endpoint", activity.destination_endpoint_ref)
                    relation("observed_communication", local_id, remote_id, resolved=False,
                             reason="socket endpoints were observed in a snapshot")
                endpoint_ref = (activity.source_endpoint_ref if activity.operation == "listen"
                                else activity.destination_endpoint_ref)
                if endpoint_ref:
                    endpoint_id = entity("network_endpoint", endpoint_ref)
                    kind = ("listens_on" if activity.operation == "listen" else
                            "observed_connection" if activity.operation == "observe" else "connects_to")
                    relation(kind,
                             process_id, endpoint_id, resolved=False,
                             reason="process reference has no verified lifecycle in this activity")
                if activity.peer_process_ref:
                    peer_id = entity("process", activity.peer_process_ref)
                    relation("observed_peer", process_id, peer_id, resolved=False,
                             reason="socket owners were observed in a snapshot; process lifetimes are unverified")
            elif activity.destination_endpoint_ref:
                entity("network_endpoint", activity.destination_endpoint_ref)
        elif activity.activity_type == "socket":
            if activity.process_ref:
                process_id = entity("process", activity.process_ref)
                socket_id = entity("network_endpoint", activity.socket_ref)
                relation("uses_socket", process_id, socket_id, resolved=False,
                         reason="process reference has no verified lifecycle in this activity")
        elif activity.activity_type == "service":
            service_id = entity("service", activity.service_ref)
            if activity.executable_ref:
                file_id = entity("file", activity.executable_ref)
                relation("configured_to_execute", service_id, file_id)
        elif activity.activity_type == "package":
            package_id = entity("package", activity.package_ref)
            if activity.file_ref:
                file_id = entity("file", activity.file_ref)
                relation("owns", package_id, file_id)
        elif activity.activity_type == "asset":
            if activity.extension.get("asset_entity_type") == "host":
                # A maintenance decision concerns the host; the task's
                # attributes describe an event, not enduring host properties.
                entity("host", activity.asset_ref)
            else:
                entity("business_asset", activity.asset_ref, **activity.attributes)
        elif activity.activity_type == "authentication":
            user_id = entity("user", activity.user_ref)
            if host_id:
                relation("authentication_observed_on", user_id, host_id)

        return EntityProjection(list(entities.values()), relations)


def _activity_refs(activity: NormalizedActivity) -> set[str]:
    refs = set(activity.subject_refs) | set(activity.actor_refs) | set(activity.target_refs)
    for name in (
        "process_ref", "peer_process_ref", "parent_process_ref", "source_endpoint_ref", "destination_endpoint_ref",
        "file_ref", "acting_process_ref", "service_ref", "executable_ref", "package_ref",
        "asset_ref", "user_ref",
    ):
        value = getattr(activity, name, None)
        if value:
            refs.add(str(value))
    return refs
