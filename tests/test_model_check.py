from __future__ import annotations

from langchain_core.messages import AIMessage
from langchain_core.runnables import RunnableLambda

from threat_agent.bootstrap.model_check import check_models
from threat_agent.bootstrap.settings import AppSettings, format_effective_settings


class Chat:
    def __init__(self, args=None, error=None, formatted=True):
        self.args, self.error, self.formatted = args, error, formatted

    def bind_tools(self, tools, tool_choice=None):
        def answer(_):
            if self.error:
                raise self.error
            if tool_choice:
                args = {"level": "malicious", "reason": "外传", "refs": ["r-1"]} if self.formatted else {"level": "bad"}
                return AIMessage("", tool_calls=[{"name": "SampleAnswer", "args": args, "id": "1"}])
            calls = [{"name": tools[0].name, "args": self.args, "id": "1"}] if self.args else []
            return AIMessage("我会先查文件。", tool_calls=calls)
        return RunnableLambda(answer)


GOOD = {"host_refs": ["host-a"], "paths": ["/tmp/demo.sh"]}


def _settings(tmp_path, **more):
    return AppSettings.load(env_file=tmp_path / "missing", environ={
        "THREAT_AGENT_API_KEY": "sk-secret", "MODEL_NAME": "m-27b", **more})


def test_one_check_per_distinct_model(tmp_path):
    text, passed = check_models(_settings(tmp_path, REVIEW_MODEL_NAME="big"), build=lambda _: Chat(GOOD))
    assert passed and "m-27b（调查、写报告、处置建议）" in text and "big（调查梳理）" in text
    assert text.count(" 通过 ·") == 4


def test_problems_are_told_apart_and_keys_stay_hidden(tmp_path):
    settings = _settings(tmp_path)
    text, passed = check_models(settings, build=lambda _: Chat())
    assert not passed and "--tool-call-parser" in text
    text, passed = check_models(settings, build=lambda _: Chat(GOOD, formatted=False))
    assert not passed and "输出不符合要求的格式" in text
    text, passed = check_models(settings, build=lambda _: Chat(error=RuntimeError("bad key sk-secret")))
    assert not passed and "sk-secret" not in text and "RuntimeError" in text


def test_settings_nobody_reads_are_pointed_out(tmp_path):
    settings = _settings(tmp_path, REPORT_MODEL_NAME="x", PATH="/bin", SOMETHING_ELSE="1")
    assert settings.unused_keys == ("REPORT_MODEL_NAME",)
    assert "REPORT_MODEL_NAME" in format_effective_settings(settings)
    assert "REPORT_MODEL_NAME" in check_models(settings, build=lambda _: Chat(GOOD))[0]
