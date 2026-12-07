from __future__ import annotations

import json
from types import SimpleNamespace

from agent_core.llm.base import LLMCompletionResult, LLMToolCall

import C2Client.assistant_agent.domain.service as service_module


class ReconConversationProvider:
    def __init__(self) -> None:
        self.calls = 0
        self.saw_session_result = False

    def complete_with_tools(self, *, messages, tools, model, temperature, options=None):
        self.calls += 1
        if self.calls == 1:
            assert "listLiveSessions" in {tool.name for tool in tools}
            return LLMCompletionResult(
                content="",
                tool_calls=[LLMToolCall(id="list-sessions", name="listLiveSessions", arguments_json="{}")],
            )
        tool_messages = [message for message in messages if message.role == "tool"]
        self.saw_session_result = any(
            "beacon-12345678" in message.content and "operator" in message.content
            for message in tool_messages
        )
        assert self.saw_session_result
        return LLMCompletionResult(content="One live session runs as operator on lab-host.")


class MemoryProvider:
    def complete_text(self, *, messages, model, temperature, options=None):
        return LLMCompletionResult(content=json.dumps({
            "turn_summary": "The live session runs as operator on lab-host.",
            "next_handoff": "No command is pending.",
        }))


def test_recon_conversation_uses_teamserver_inventory_and_persists_namespaced_turn(tmp_path, monkeypatch):
    provider = ReconConversationProvider()
    monkeypatch.setattr(service_module, "build_provider", lambda settings: provider)
    monkeypatch.setattr(service_module, "build_memory_provider", lambda settings: MemoryProvider())
    grpc_client = SimpleNamespace(listSessions=lambda: iter([SimpleNamespace(
        beacon_hash="beacon-12345678", listener_hash="listener-12345678",
        hostname="lab-host", username="operator", arch="x64", os="linux", killed=False,
    )]))
    agent = service_module.C2AssistantAgent(grpc_client, storage_dir=tmp_path)

    result = agent.run_user_turn("Recon: list the live sessions and identify their users.", session_id="recon-chat")

    assert result.status == "completed"
    assert provider.calls == 2
    assert provider.saw_session_result
    assert "operator" in result.content
    with agent.session_manager.session_scope("recon-chat", namespace_id="c2client"):
        state = agent.session_manager.get_state()
        assert [item["tool_name"] for item in state["tool_history"]] == ["listLiveSessions"]
        assert [block.kind for block in agent.session_manager.get_context_blocks()] == [
            "tool_exchange", "conversation_turn",
        ]
    assert agent.session_manager.repo.list_session_ids(namespace_id="c2client") == ["recon-chat"]
