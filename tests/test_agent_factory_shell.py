"""Tests for the shell tool adapters in the agent factory."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any, cast

import pytest
from agents.tool import CustomTool, FunctionTool

from airaider.agents import factory
from airaider.authn.redaction import add_secret, clear_secrets
from airaider.config import load_settings


def _capturing_exec_tool(captured: dict[str, str]) -> FunctionTool:
    async def invoke(_ctx: Any, raw_input: str) -> str:
        captured["raw_input"] = raw_input
        return "ok"

    return FunctionTool(
        name="exec_command",
        description="test tool",
        params_json_schema={"type": "object", "properties": {}},
        on_invoke_tool=invoke,
    )


@pytest.mark.asyncio
async def test_wrap_exec_command_defaults_shell_to_bash() -> None:
    captured: dict[str, str] = {}
    wrapped = factory._wrap_exec_command(_capturing_exec_tool(captured))

    result = await wrapped.on_invoke_tool(cast("Any", None), json.dumps({"cmd": "source /tmp/env"}))

    assert result == "ok"
    parsed = json.loads(captured["raw_input"])
    assert parsed["cmd"] == "source /tmp/env"
    assert parsed["shell"] == "bash"
    # The SDK must not cut the output: it is masked first and cut by us.
    assert "max_output_tokens" not in parsed


@pytest.mark.asyncio
async def test_wrap_exec_command_rejects_a_runaway_workdir() -> None:
    captured: dict[str, str] = {}
    wrapped = factory._wrap_exec_command(_capturing_exec_tool(captured))

    result = await wrapped.on_invoke_tool(
        cast("Any", None),
        json.dumps({"cmd": "ls", "workdir": "/workspace/repo</workdir>" + "x" * 5000}),
    )

    assert "workdir" in result
    assert "not executed" in result
    assert captured == {}


def _printing_tool(output: str) -> FunctionTool:
    async def invoke(_ctx: Any, raw_input: str) -> str:
        assert "max_output_tokens" not in json.loads(raw_input)
        return f"Chunk ID: 1\nWall time: 0.1 seconds\nProcess exited with code 0\nOutput:\n{output}"

    return FunctionTool(
        name="exec_command", description="", params_json_schema={}, on_invoke_tool=invoke
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("wrap", [factory._wrap_exec_command, factory._wrap_write_stdin])
async def test_shell_output_is_capped_like_the_sdk_does(wrap: Any) -> None:
    ceiling = load_settings().context.tool_output_max_tokens
    for requested, cap in ((42, 42), (ceiling * 100, ceiling), (None, ceiling)):
        output = "x" * (cap * 4 + 400)
        arguments = {"cmd": "echo hi", "max_output_tokens": requested}
        result = await wrap(_printing_tool(output)).on_invoke_tool(
            cast("Any", None), json.dumps(arguments)
        )
        assert result == (
            "Chunk ID: 1\nWall time: 0.1 seconds\nProcess exited with code 0\n"
            f"Original token count: {cap + 100}\nOutput:\nTotal output lines: 1\n\n"
            f"{'x' * cap * 2}…100 tokens truncated…{'x' * cap * 2}"
        )
    short = await wrap(_printing_tool("ok")).on_invoke_tool(cast("Any", None), '{"cmd": "x"}')
    assert short.endswith("code 0\nOutput:\nok")


@pytest.mark.asyncio
async def test_a_secret_is_masked_before_the_output_is_cut() -> None:
    secret = "sess-" + "a1B2c3D4" * 40
    add_secret(secret, "user_a session")
    try:
        for before in range(0, 400, 37):
            tool = factory._wrap_exec_command(_printing_tool("x" * before + secret + "y" * 400))
            arguments = {"cmd": "cat f", "max_output_tokens": 60}
            result = await tool.on_invoke_tool(cast("Any", None), json.dumps(arguments))
            assert "a1B2" not in result
    finally:
        clear_secrets()


@pytest.mark.asyncio
@pytest.mark.parametrize("shell", ["/bin/zsh", ""])
async def test_wrap_exec_command_preserves_explicit_shell(shell: str) -> None:
    captured: dict[str, str] = {}
    wrapped = factory._wrap_exec_command(_capturing_exec_tool(captured))

    await wrapped.on_invoke_tool(
        cast("Any", None), json.dumps({"cmd": "echo test", "shell": shell})
    )

    assert json.loads(captured["raw_input"])["shell"] == shell


def _running_exec_tool(result: str) -> FunctionTool:
    async def invoke(_ctx: Any, _raw_input: str) -> str:
        return result

    return FunctionTool(
        name="exec_command",
        description="Runs a command.",
        params_json_schema={"type": "object", "properties": {}},
        on_invoke_tool=invoke,
    )


_RUNNING_RESULT = (
    "Chunk ID: abc123\nWall time: 30.0012 seconds\nProcess running with session ID 7\nOutput:\n"
)


def test_wrap_exec_command_describes_the_yield_cap() -> None:
    wrapped = factory._wrap_exec_command(_running_exec_tool("ok"))

    assert wrapped.description.startswith("Runs a command. The wait for output is capped at 30 s")
    assert "cannot be read later" in wrapped.description
    assert "tty=true" in wrapped.description


@pytest.mark.asyncio
async def test_wrap_exec_command_flags_a_running_non_tty_process() -> None:
    wrapped = factory._wrap_exec_command(_running_exec_tool(_RUNNING_RESULT))

    result = await wrapped.on_invoke_tool(
        cast("Any", None), json.dumps({"cmd": "sleep 60; curl x", "yield_time_ms": 90000})
    )

    assert result == (
        "Chunk ID: abc123\nWall time: 30.0012 seconds\n"
        "Process running with session ID 7\nOutput:\n"
        "Note: yield_time_ms=90000 was capped at 30000 (30 s). this non-TTY process cannot be "
        "polled and its later output is lost. Wait for it to finish or stop it before rerunning in "
        "the background (`cmd > /tmp/out.log 2>&1 & echo $!`, then read the log and stop the PID "
        "and any child processes when done) or with tty=true.\n"
    )


@pytest.mark.asyncio
async def test_wrap_exec_command_flags_a_running_non_tty_process_within_the_cap() -> None:
    wrapped = factory._wrap_exec_command(_running_exec_tool(_RUNNING_RESULT))

    result = await wrapped.on_invoke_tool(cast("Any", None), json.dumps({"cmd": "sleep 60"}))

    assert "Note: this non-TTY process cannot be polled" in result
    assert "was capped" not in result


@pytest.mark.asyncio
async def test_wrap_exec_command_leaves_a_running_tty_process_alone() -> None:
    wrapped = factory._wrap_exec_command(_running_exec_tool(_RUNNING_RESULT))

    result = await wrapped.on_invoke_tool(
        cast("Any", None), json.dumps({"cmd": "python3 -m http.server", "tty": True})
    )

    assert result == _RUNNING_RESULT


@pytest.mark.asyncio
async def test_wrap_exec_command_leaves_an_exited_process_alone() -> None:
    exited = "Chunk ID: abc123\nWall time: 0.1 seconds\nProcess exited with code 0\nOutput:\nhi"
    wrapped = factory._wrap_exec_command(_running_exec_tool(exited))

    result = await wrapped.on_invoke_tool(cast("Any", None), json.dumps({"cmd": "echo hi"}))

    assert result == exited


@pytest.mark.asyncio
async def test_wrap_exec_command_ignores_the_running_marker_inside_command_output() -> None:
    exited = (
        "Chunk ID: abc123\nWall time: 0.2 seconds\nProcess exited with code 0\nOutput:\n"
        "Process running with session ID 7\nOutput:\n"
    )
    wrapped = factory._wrap_exec_command(_running_exec_tool(exited))

    result = await wrapped.on_invoke_tool(
        cast("Any", None), json.dumps({"cmd": "cat transcript.txt"})
    )

    assert result == exited


@pytest.mark.asyncio
async def test_responses_filesystem_custom_tool_output_is_bounded() -> None:
    async def invoke(_ctx: Any, _inp: str) -> str:
        return "line\n" * 50_000

    toolset = SimpleNamespace(
        read_file=CustomTool(name="read_file", description="read", on_invoke_tool=invoke)
    )
    factory._configure_filesystem_tools(toolset, chat_completions=False)

    assert isinstance(toolset.read_file, CustomTool)
    result = await toolset.read_file.on_invoke_tool(cast("Any", None), "{}")

    assert "truncated" in result
    assert len(result) < len("line\n" * 50_000)


@pytest.mark.asyncio
async def test_chat_completions_filesystem_custom_tool_becomes_function_tool() -> None:
    async def invoke(_ctx: Any, _inp: str) -> str:
        return "ok"

    toolset = SimpleNamespace(
        read_file=CustomTool(name="read_file", description="read", on_invoke_tool=invoke)
    )
    factory._configure_filesystem_tools(toolset, chat_completions=True)

    assert isinstance(toolset.read_file, FunctionTool)


@pytest.mark.asyncio
async def test_responses_shell_and_filesystem_function_tools_return_errors_as_results() -> None:
    async def boom(_ctx: Any, _inp: str) -> str:
        raise ConnectionError("peer closed connection")

    shell_toolset = SimpleNamespace(
        exec_command=FunctionTool(
            name="exec_command",
            description="exec",
            params_json_schema={"type": "object", "properties": {"cmd": {"type": "string"}}},
            on_invoke_tool=boom,
        ),
        write_stdin=FunctionTool(
            name="write_stdin",
            description="stdin",
            params_json_schema={"type": "object", "properties": {"chars": {"type": "string"}}},
            on_invoke_tool=boom,
        ),
    )
    factory._configure_shell_tools(shell_toolset)

    assert "peer closed connection" in await shell_toolset.exec_command.on_invoke_tool(
        cast("Any", None), json.dumps({"cmd": "ls"})
    )
    assert "peer closed connection" in await shell_toolset.write_stdin.on_invoke_tool(
        cast("Any", None), json.dumps({"chars": ""})
    )

    fs_toolset = SimpleNamespace(
        read_file=FunctionTool(
            name="read_file",
            description="read",
            params_json_schema={"type": "object", "properties": {}},
            on_invoke_tool=boom,
        )
    )
    factory._configure_filesystem_tools(fs_toolset, chat_completions=False)
    assert "peer closed connection" in await fs_toolset.read_file.on_invoke_tool(
        cast("Any", None), "{}"
    )


def test_function_tools_are_result_bounded() -> None:
    agent = factory.build_airaider_agent(is_root=True)
    by_name = {t.name: t for t in agent.tools}

    assert getattr(by_name["think"], "_airaider_bounded", False) is True
