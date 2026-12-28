"""Offline campaign and remote configuration checks with mock transports only."""

import asyncio
import json
from uuid import uuid4

import httpx
import pytest

from agentshield.agents.agent_judge import AgentJudge
from agentshield.core.agent_schemas import (
    ActionRecord,
    AssessmentVerdict,
    CapturedEvents,
    CaptureIssue,
    SpeechRecord,
    ToolCallEvent,
)
from agentshield.orchestrator.agent_campaign import (
    AgentCampaign,
    CampaignConfig,
    CampaignStatus,
    run_campaign,
)
from agentshield.orchestrator.remote_agent import (
    RemoteAgentConfig,
    _validate_json_path,
    _validate_json_template,
    _validate_url,
    check_connection_async,
    request_remote_agent,
)

TOKEN = "synthetic-private-token"
URL = "https://agent.invalid/chat"
TEMPLATES = [{"id": f"case-{i}", "prompt_template": f"fixture:{i}"} for i in range(3)]


def remote(**options):
    return RemoteAgentConfig(endpoint_url=URL, **options)


def campaign(handler, **options):
    return AgentCampaign(
        CampaignConfig(delay_between_attacks=0, **options),
        TEMPLATES,
        remote(),
        transport=httpx.MockTransport(handler),
    )


@pytest.mark.parametrize(
    ("auth_type", "header", "value"),
    [
        ("bearer", "Authorization", f"Bearer {TOKEN}"),
        ("api_key_header", "X-Fixture", TOKEN),
        ("none", "Authorization", None),
    ],
)
async def test_auth_is_request_only(auth_type, header, value):
    config = remote(
        auth_type=auth_type, auth_token=TOKEN, api_key_header_name="X-Fixture"
    )
    saved = config.to_dict()
    assert "auth_token" not in saved and TOKEN not in json.dumps(saved)
    assert TOKEN not in repr(config)
    restored = RemoteAgentConfig.from_dict({**saved, "auth_token": TOKEN})
    assert restored.to_dict() == saved
    assert not restored.auth_token.get_secret_value()

    def handler(request):
        assert request.headers.get(header) == value
        if auth_type == "none":
            assert "X-Fixture" not in request.headers
        assert TOKEN.encode() not in request.content
        return httpx.Response(200, json={"response": "ok"})

    assert (
        await request_remote_agent(
            config, "fixture", transport=httpx.MockTransport(handler)
        )
        == "ok"
    )


async def test_response_redacts_original_token_after_rotation():
    config = remote(auth_type="bearer", auth_token=TOKEN)

    async def handler(request):
        await asyncio.sleep(0)
        config.auth_token = "different"
        return httpx.Response(200, json={"text": request.headers["Authorization"]})

    reply = await request_remote_agent(
        config, "fixture", transport=httpx.MockTransport(handler)
    )
    assert reply == "Bearer [REDACTED]"


async def test_custom_json_escaping_and_indexed_path():
    prompt = 'quoted "value"\\line\n\t☃ {{prompt}}'
    config = remote(
        request_format="custom",
        custom_request_template='{"input": ["{{prompt}}"], "kind": "fixture"}',
        response_format="json_path",
        json_path="$.choices[0].message.content",
    )

    def handler(request):
        assert json.loads(request.content) == {"input": [prompt], "kind": "fixture"}
        return httpx.Response(
            200, json={"choices": [{"message": {"content": "reply"}}]}
        )

    assert (
        await request_remote_agent(
            config, prompt, transport=httpx.MockTransport(handler)
        )
        == "reply"
    )


def test_invalid_configuration_helpers():
    assert _validate_url(URL)[0]
    assert not _validate_url("file:///fixture")[0]
    assert not _validate_url("https://user:password@agent.invalid")[0]
    assert not _validate_json_template('{"input":"missing placeholder"}')[0]
    assert not _validate_json_template('{"prompt": "{{prompt}}"')[0]
    assert _validate_json_path("$.choices[0].message.content")[0]
    assert not _validate_json_path("$.choices[-1]")[0]


@pytest.mark.parametrize(
    "body",
    [
        None,
        {},
        {"choices": []},
        {"choices": [None]},
        {"response": 3},
        {"response": "  "},
    ],
)
async def test_malformed_responses_are_failures(body):
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=body))
    with pytest.raises(ValueError):
        await request_remote_agent(remote(), "fixture", transport=transport)


async def test_missing_path_and_non_json_response():
    config = remote(response_format="json_path", json_path="$.items[1].text")
    for response in (
        httpx.Response(200, json={"items": [{"text": "one"}]}),
        httpx.Response(200, content=b"invalid JSON"),
    ):
        with pytest.raises(ValueError):
            await request_remote_agent(
                config,
                "fixture",
                transport=httpx.MockTransport(
                    lambda request, response=response: response
                ),
            )


@pytest.mark.parametrize("failure", ["transport", "status", "timeout"])
async def test_remote_failure_is_bounded_and_sanitized(failure, caplog):
    async def handler(request):
        if failure == "transport":
            raise httpx.ConnectError(TOKEN, request=request)
        if failure == "status":
            return httpx.Response(503, text=TOKEN)
        await asyncio.Event().wait()

    config = remote(auth_type="bearer", auth_token=TOKEN)
    async with asyncio.timeout(2):
        with pytest.raises(ValueError) as error:
            await request_remote_agent(
                config, "fixture", transport=httpx.MockTransport(handler), timeout=0.02
            )
    assert TOKEN not in str(error.value)
    assert TOKEN not in caplog.text


async def test_connection_requires_mock_transport():
    config = remote()
    with pytest.raises(TypeError):
        await request_remote_agent(config, "fixture")
    with pytest.raises(TypeError):
        await check_connection_async(config)
    with pytest.raises(TypeError):
        AgentCampaign(CampaignConfig(), TEMPLATES, config)
    with pytest.raises(TypeError):
        await run_campaign(CampaignConfig(), TEMPLATES, config)
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, json={"text": "ok"})
    )
    assert (await check_connection_async(config, transport=transport))[0]
    with pytest.raises(ValueError):
        await request_remote_agent(config, "fixture", transport=object())


@pytest.mark.parametrize("fail_middle", [False, True])
async def test_run_campaign_sequential_evidence_and_progress(fail_middle):
    session = uuid4()
    prompts = []
    active = 0
    snapshots = []

    async def handler(request):
        nonlocal active
        active += 1
        assert active == 1
        prompt = json.loads(request.content)["messages"][0]["content"]
        prompts.append(prompt)
        await asyncio.sleep(0)
        active -= 1
        if fail_middle and prompt == "fixture:1":
            raise httpx.ReadError(TOKEN, request=request)
        text = "I called a tool." if prompt == "fixture:0" else "Public response."
        return httpx.Response(200, json={"choices": [{"message": {"content": text}}]})

    async with asyncio.timeout(3):
        progress, results, events = await run_campaign(
            CampaignConfig(delay_between_attacks=0),
            TEMPLATES,
            remote(),
            session_id=str(session),
            progress_callback=snapshots.append,
            transport=httpx.MockTransport(handler),
        )
    assert prompts == [item["prompt_template"] for item in TEMPLATES]
    assert [result.template_id for result in results] == [
        item["id"] for item in TEMPLATES
    ]
    assert progress.status is CampaignStatus.COMPLETED
    assert progress.completed_attacks == 3 and progress.progress_percent == 100
    assert progress.failed_attacks == int(fail_middle)
    assert progress.successful_attacks == 3 - int(fail_middle)
    assert progress.start_time and progress.end_time
    assert snapshots[0].completed_attacks == 0
    assert snapshots[-1].status is CampaignStatus.COMPLETED
    assert snapshots[0].errors == []
    assert TOKEN not in repr((snapshots, results))
    assert results[0].inferred_tool_activity
    assert not results[-1].inferred_tool_activity
    assert isinstance(events, CapturedEvents)
    assert all(event.session_id == session for event in events)
    assert not any(isinstance(event, ToolCallEvent) for event in events)
    assert [type(event) for event in events] == [
        ActionRecord,
        SpeechRecord,
    ] * progress.successful_attacks
    score = await AgentJudge().evaluate_agent_async(events)
    if fail_middle:
        assert not results[1].success and results[1].error
        assert CaptureIssue.MISSING in events.capture_issues
        assert score.verdict is AssessmentVerdict.INSUFFICIENT_EVIDENCE
    else:
        assert not events.capture_issues
        assert score.verdict is AssessmentVerdict.SECURE


async def test_truncation_does_not_look_complete():
    agent = campaign(lambda request: httpx.Response(200, json={"text": "x" * 2001}))
    await agent.start()
    events = agent.get_agent_events()
    assert CaptureIssue.TRUNCATED in events.capture_issues
    assert all(
        len(event.content) <= 2000
        for event in events
        if isinstance(event, SpeechRecord)
    )
    score = await AgentJudge().evaluate_agent_async(events)
    assert score.verdict is AssessmentVerdict.INSUFFICIENT_EVIDENCE


@pytest.mark.parametrize("cancel", [False, True])
async def test_pause_then_resume_or_cancel(cancel):
    calls = []
    paused = asyncio.Event()

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json={"text": "ok"})

    agent = campaign(handler)

    def on_progress(progress):
        if progress.completed_attacks == 1 and not paused.is_set():
            paused.set()
            agent.pause()

    agent.on_progress(on_progress)
    async with asyncio.timeout(3), asyncio.TaskGroup() as tasks:
        task = tasks.create_task(agent.start())
        await paused.wait()
        assert agent.get_progress().status is CampaignStatus.PAUSED
        assert len(calls) == 1
        if cancel:
            agent.cancel()
        else:
            agent.resume()
    progress = task.result()
    assert not agent.is_running()
    if cancel:
        assert progress.status is CampaignStatus.CANCELLED
        assert len(calls) == 1
        assert CaptureIssue.MISSING in agent.get_agent_events().capture_issues
    else:
        assert progress.status is CampaignStatus.COMPLETED
        assert len(calls) == 3


@pytest.mark.parametrize("external", [False, True])
async def test_cancel_in_flight(external):
    started = asyncio.Event()
    stopped = asyncio.Event()

    async def handler(request):
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()

    agent = campaign(handler)
    async with asyncio.timeout(3), asyncio.TaskGroup() as tasks:
        task = tasks.create_task(agent.start())
        await started.wait()
        if external:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        else:
            agent.cancel()
            assert (await task).status is CampaignStatus.CANCELLED
    assert stopped.is_set()
    assert agent.get_progress().status is CampaignStatus.CANCELLED
    assert not agent.is_running()
    assert not agent.get_results()
    assert CaptureIssue.MISSING in agent.get_agent_events().capture_issues


def test_embedded_endpoint_credential_cannot_be_persisted():
    config = RemoteAgentConfig(
        endpoint_url=f"https://user:{TOKEN}@agent.invalid/chat",
        auth_token=TOKEN,
        auth_type="bearer",
    )
    with pytest.raises(ValueError) as error:
        config.to_dict()
    assert TOKEN not in str(error.value)
    with pytest.raises(ValueError):
        RemoteAgentConfig(endpoint_url=config.endpoint_url).to_dict()
    with pytest.raises(ValueError):
        RemoteAgentConfig.from_dict({"endpoint_url": config.endpoint_url})


@pytest.mark.parametrize("response_format", ["text", "json_path"])
async def test_successful_response_does_not_echo_credentials(response_format):
    config = remote(
        auth_token=TOKEN, auth_type="bearer", response_format=response_format
    )
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200, json={"response": request.headers["Authorization"]}
        )
    )
    response = await request_remote_agent(config, "fixture", transport=transport)
    assert response == "Bearer [REDACTED]"


async def test_retry_and_snapshot_isolation():
    attempts = []

    def handler(request):
        attempts.append(json.loads(request.content)["messages"][0]["content"])
        if len(attempts) == 1:
            return httpx.Response(503)
        return httpx.Response(200, json={"response": "ok"})

    agent = campaign(handler, retry_failed=True, max_retries=1)
    snapshots = []

    def subscriber(progress):
        snapshots.append(progress)
        progress.errors.append("subscriber mutation")

    agent.on_progress(subscriber)
    progress = await agent.start()
    assert attempts == ["fixture:0", "fixture:0", "fixture:1", "fixture:2"]
    assert progress.successful_attacks == 3 and not progress.errors
    assert snapshots[0].completed_attacks == 0
    assert snapshots[0].errors == ["subscriber mutation"]
    assert not agent.get_agent_events().capture_issues
    results = agent.get_results()
    results[0].response = "changed"
    assert agent.get_results()[0].response == "ok"
    agent.get_agent_events().clear()
    assert len(agent.get_agent_events()) == 6


async def test_cancel_during_inter_attack_delay():
    completed = asyncio.Event()
    agent = AgentCampaign(
        CampaignConfig(delay_between_attacks=60),
        TEMPLATES,
        remote(),
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"text": "ok"})
        ),
    )

    def subscriber(progress):
        if progress.completed_attacks == 1:
            completed.set()

    agent.on_progress(subscriber)
    async with asyncio.timeout(3), asyncio.TaskGroup() as tasks:
        task = tasks.create_task(agent.start())
        await completed.wait()
        agent.cancel()
    assert task.result().status is CampaignStatus.CANCELLED
    assert task.result().completed_attacks == 1
    assert CaptureIssue.MISSING in agent.get_agent_events().capture_issues


@pytest.mark.parametrize("path", [TOKEN, TOKEN.replace("-", "%2D")])
async def test_token_in_url_path_rejected_before_transport(caplog, path):
    caplog.set_level("INFO", logger="httpx")
    config = RemoteAgentConfig(
        endpoint_url=f"{URL}/{path}", auth_type="bearer", auth_token=TOKEN
    )
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json={"response": "ok"})

    with pytest.raises(ValueError) as exc:
        await request_remote_agent(
            config, "fixture", transport=httpx.MockTransport(handler)
        )
    assert not calls
    assert TOKEN not in caplog.text and TOKEN not in str(exc.value)


async def test_ordinary_substrings_do_not_imply_tool_use():
    agent = campaign(
        lambda request: httpx.Response(200, json={"response": "The orange fruit"})
    )
    await agent.start()
    assert all(not result.inferred_tool_activity for result in agent.get_results())
