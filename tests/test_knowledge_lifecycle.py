"""Offline ownership checks for both persistent stores."""

from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agentshield.knowledge import agent_attacks, attack_kb


@pytest.fixture(params=[attack_kb, agent_attacks])
def store(request, monkeypatch):
    module = request.param
    client = Mock()
    client.get_or_create_collection.return_value.metadata = {"hnsw:space": "cosine"}
    embedder = Mock()
    executor = Mock(spec=ThreadPoolExecutor)
    monkeypatch.setattr(
        attack_kb.chromadb, "PersistentClient", Mock(return_value=client)
    )
    monkeypatch.setattr(module, "ONNXMiniLM_L6_V2", Mock(return_value=embedder))
    monkeypatch.setattr(module, "ThreadPoolExecutor", Mock(return_value=executor))
    cls = (
        module.AttackKnowledgeBase
        if module is attack_kb
        else module.AgentAttackKnowledgeBase
    )
    return SimpleNamespace(
        cls=cls, module=module, client=client, embedder=embedder, executor=executor
    )


def test_owned_resources_closed_once(store):
    with store.cls() as kb:
        pass
    kb.close()
    store.client.close.assert_called_once_with()
    store.embedder.close.assert_called_once_with()
    store.executor.shutdown.assert_called_once_with(wait=True)


def test_borrowed_resources_stay_open(store):
    class FalseyEmbedder(Mock):
        def __bool__(self):
            return False

    embedder = FalseyEmbedder()
    kb = store.cls(
        client=store.client, executor=store.executor, embedding_function=embedder
    )
    assert kb.embedding_fn is embedder
    kb.close()
    kb.close()
    store.client.close.assert_not_called()
    embedder.close.assert_not_called()
    store.executor.shutdown.assert_not_called()
    store.module.ONNXMiniLM_L6_V2.assert_not_called()


def test_failed_collection_validation_preserves_original_error(store):
    store.client.get_or_create_collection.return_value.metadata = {}
    store.client.close.side_effect = RuntimeError("close failed")
    with pytest.raises(RuntimeError, match="cosine"):
        store.cls()
    store.client.close.assert_called_once_with()
    store.embedder.close.assert_called_once_with()


def test_failed_executor_creation_closes_preceding_resources(store):
    store.module.ThreadPoolExecutor.side_effect = RuntimeError("executor failed")
    with pytest.raises(RuntimeError, match="executor failed"):
        store.cls()
    store.client.close.assert_called_once_with()
    store.embedder.close.assert_called_once_with()


def test_failed_embedder_creation_closes_client(store):
    store.module.ONNXMiniLM_L6_V2.side_effect = RuntimeError("embedder failed")
    with pytest.raises(RuntimeError, match="embedder failed"):
        store.cls()
    store.client.close.assert_called_once_with()


def test_failed_initialization_keeps_borrowed_resources_open(store):
    store.client.get_or_create_collection.side_effect = RuntimeError(
        "collection failed"
    )
    with pytest.raises(RuntimeError, match="collection failed"):
        store.cls(client=store.client, executor=store.executor)
    store.client.close.assert_not_called()
    store.executor.shutdown.assert_not_called()
    store.embedder.close.assert_called_once_with()


def test_missing_close_and_cleanup_failure(store):
    del store.client.close
    store.executor.shutdown.side_effect = RuntimeError("shutdown failed")
    kb = store.cls()
    with pytest.raises(RuntimeError, match="shutdown failed"):
        kb.close()
    kb.close()
    store.embedder.close.assert_called_once_with()
    store.executor.shutdown.assert_called_once_with(wait=True)
