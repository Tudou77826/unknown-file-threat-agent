"""The same immutable catalog drives planning, execution and policy for a deployment."""
from __future__ import annotations

import json
from types import MappingProxyType
from typing import Iterable

from pydantic import TypeAdapter

from ...contracts.extension_tools import ToolSpec
from ...contracts.investigation_tools import InvestigationToolName
from ...contracts.tool_catalog import TOOL_DEFINITIONS, ToolDefinition, add_tool_label
from ...shared import StrictModel


_RESERVED = {
    "finish_investigation",  # Retired control name must not be reused as a data query.
    "lookup_attack_technique", "interpret_telemetry_field", "consult_judgment_experience",
    "load_skill", "recall", "archive_context", "open_archive", "get_raw",
}
_NAME = TypeAdapter(InvestigationToolName)


class ToolRegistry:
    def __init__(self, extensions: Iterable[ToolSpec] = ()):
        specs = {}
        definitions = list(TOOL_DEFINITIONS)
        examples = {item.name: item.example for item in TOOL_DEFINITIONS}
        for spec in extensions:
            if not isinstance(spec, ToolSpec):
                raise TypeError("Expected a ToolSpec")
            name = _NAME.validate_python(spec.name)
            if name in examples or name in _RESERVED:
                raise ValueError(f"Duplicate or reserved tool name: {name}")
            if not callable(spec.execute) or not spec.description.strip():
                raise ValueError(f"Incomplete tool registration: {name}")
            if not issubclass(spec.input_model, StrictModel) or spec.input_model.model_config.get("extra") != "forbid":
                raise TypeError(f"{name} requires a StrictModel input")
            fields = set(spec.input_model.model_fields)
            fields.update(spec.input_model.model_json_schema().get("properties", {}))
            if fields & {"tenant_id", "case_id", "run_id", "scope"}:
                raise ValueError(f"{name}: run identity is server-owned")
            spec.input_model.model_validate(spec.example)
            examples[name] = json.loads(json.dumps(spec.example, allow_nan=False))
            specs[name] = spec
            definitions.append(ToolDefinition(name, spec.label or name, spec.input_model, spec.description, examples[name]))
        self.extensions = MappingProxyType(specs)
        self.definitions = tuple(definitions)
        self.examples = MappingProxyType(examples)
        self.names = tuple(item.name for item in definitions)
        for name, spec in specs.items():
            if spec.label:
                add_tool_label(name, spec.label)

    def describe(self, name: str, description: str) -> str:
        example = json.dumps(self.examples[name], ensure_ascii=False)
        return description + " 参数示例：" + example + "。示例中的标识需替换为实际数据。"


BUILTINS = ToolRegistry()
