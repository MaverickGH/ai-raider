"""Put a wrapper around an agent tool without changing the original."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from agents.tool import CustomTool, FunctionTool


def with_invoke[T: FunctionTool | CustomTool](
    tool: T, invoke: Callable[[Any, str], Awaitable[Any]]
) -> T:
    """A copy of ``tool`` that runs ``invoke``.

    ``copy.copy`` and ``dataclasses.replace`` build a new object through the constructor,
    which the sandbox's own tool classes define with other arguments.
    """
    copied = object.__new__(type(tool))
    copied.__dict__.update(tool.__dict__)
    copied.on_invoke_tool = invoke
    return copied
