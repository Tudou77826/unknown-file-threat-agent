"""A business tool pack independent of workbench, planner and provider internals."""
from threat_agent.plugins.v1 import (
    DataAccessError, PluginContext, StrictModel, ToolObservation, ToolSpec,
)


class ExportRequest(StrictModel):
    host: str


def tools(context: PluginContext):
    def query(request, runtime):
        if runtime.tenant_id != context.tenant_id:
            raise DataAccessError("Unexpected tenant")
        totals = {"report-host": 2}
        return ToolObservation(
            summary="演练报表导出次数，仅作线索，需核对文件活动。",
            values={"host": request.host, "count": totals.get(request.host)},
        )

    return [ToolSpec(
        name="query_export_totals", description="按主机查询演练报表导出统计，仅用于发现线索。",
        input_model=ExportRequest, example={"host": "report-host"}, execute=query,
    )]
