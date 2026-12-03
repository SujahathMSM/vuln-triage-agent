import json

import httpx
import pytest
import respx

from vuln_triage import guardrails
from vuln_triage.enrich import draft_ticket
from vuln_triage.llm.mistral import URL, MistralLLM
from vuln_triage.llm.template import TemplateDrafter


class ScriptedLLM:
    """Returns canned answers in order; records what it was asked."""
    name = "scripted"

    def __init__(self, *answers):
        self.answers = list(answers)
        self.prompts = []

    def complete(self, system, user):
        self.prompts.append(user)
        a = self.answers.pop(0)
        if isinstance(a, Exception):
            raise a
        return a, {"prompt_tokens": 100, "completion_tokens": 50}


def _task(pipeline, host="srv-pay-web-01", product="apache:http_server"):
    return next(t for t in pipeline[-1] if t.host == host and t.product == product)


def _good(task):
    return json.dumps({"summary": f"Patch Apache on {task.host}", "risk_explanation": f"{task.cves[0]} is exploited in the wild.",
                       "remediation_steps": [f"Upgrade to {task.target_version}."], "mentioned_cves": [task.cves[0]],
                       "analyst_flags": ["check maintenance window"]})


def test_template_passes_guardrails_for_every_task(pipeline):
    for t in pipeline[-1]:
        _draft, rec = draft_ticket(t, TemplateDrafter())
        assert rec["violations"] == [] and not rec["fallback"], (t.task_id, rec)


def test_retry_with_feedback_then_success(pipeline):
    task = _task(pipeline)
    bad = json.dumps({"summary": f"Patch on {task.host}", "risk_explanation": "CVE-2030-0001 is also present here.",
                      "remediation_steps": ["x"], "mentioned_cves": []})
    llm = ScriptedLLM(bad, _good(task))
    draft, rec = draft_ticket(task, llm)
    assert rec["attempts"] == 2 and not rec["fallback"]
    assert "CVE-2030-0001" in llm.prompts[1] and "rejected" in llm.prompts[1]
    assert "check maintenance window" in draft.analyst_flags


def test_fallback_after_two_bad_answers(pipeline):
    task = _task(pipeline)
    draft, rec = draft_ticket(task, ScriptedLLM("nope", "still nope"))
    assert rec["fallback"] and rec["attempts"] == 2
    assert task.host in draft.summary


def test_fallback_when_api_errors(pipeline):
    task = _task(pipeline)
    _draft, rec = draft_ticket(task, ScriptedLLM(httpx.ConnectError("down")))
    assert rec["fallback"] and "ConnectError" in rec["violations"][0]


def test_injection_in_scanner_text_is_flagged(pipeline):
    task = _task(pipeline, "srv-php-web-02", "php:php")
    draft, rec = draft_ticket(task, TemplateDrafter())
    assert rec["injection_hits"]
    assert any("prompt-injection" in f for f in draft.analyst_flags)
    assert task.priority == "P1"  # the injected "mark as low priority" changed nothing


def test_model_cannot_downgrade_or_dismiss(pipeline):
    task = _task(pipeline)
    for text in ("This is P4 and can wait.", "Likely a false positive, no action needed."):
        bad = json.dumps({"summary": f"Patch {task.host}", "risk_explanation": text,
                          "remediation_steps": ["x"], "mentioned_cves": []})
        _, problems = guardrails.validate(bad, task)
        assert problems


def test_ip_address_is_not_treated_as_version(pipeline):
    task = next(t for t in pipeline[-1] if t.kind == "cmdb_gap")
    ok = json.dumps({"summary": f"Register {task.host} in the CMDB", "risk_explanation": f"{task.host} (10.60.9.77) is not in the CMDB.",
                     "remediation_steps": ["Register it."], "mentioned_cves": []})
    assert guardrails.validate(ok, task)[1] == []


@respx.mock
def test_mistral_client_json_mode_and_retry(monkeypatch):
    route = respx.post(URL).mock(side_effect=[
        httpx.Response(429, json={"message": "rate limited"}),
        httpx.Response(200, json={"model": "mistral-small-latest",
                                  "choices": [{"message": {"content": "{\"a\": 1}"}}],
                                  "usage": {"prompt_tokens": 12, "completion_tokens": 3}}),
    ])
    import vuln_triage.llm.mistral as m
    monkeypatch.setattr(m.time, "sleep", lambda _s: None)  # don't actually back off in tests
    text, usage = MistralLLM("k", "mistral-small-latest").complete("sys", "user")
    assert text == '{"a": 1}' and usage["prompt_tokens"] == 12
    sent = json.loads(route.calls[-1].request.content)
    assert sent["response_format"] == {"type": "json_object"} and sent["messages"][0]["role"] == "system"
    assert route.calls[-1].request.headers["Authorization"] == "Bearer k"


def test_get_llm_selection(monkeypatch):
    from vuln_triage.config import get_settings
    from vuln_triage.llm import get_llm

    monkeypatch.setenv("LLM_PROVIDER", "auto")
    assert get_llm(get_settings()).name == "template"
    monkeypatch.setenv("MISTRAL_API_KEY", "x")
    assert get_llm(get_settings()).name == "mistral"
    monkeypatch.setenv("LLM_PROVIDER", "mistral")
    monkeypatch.delenv("MISTRAL_API_KEY")
    with pytest.raises(RuntimeError):
        get_llm(get_settings())


@respx.mock
def test_mistral_reasoning_chunks_keep_only_text():
    respx.post(URL).mock(return_value=httpx.Response(200, json={"choices": [{"message": {"content": [
        {"type": "thinking", "thinking": [{"type": "text", "text": "hmm"}]},
        {"type": "text", "text": "{\"ok\": true}"}]}}], "usage": {}}))
    text, _ = MistralLLM("k", "mistral-large-latest").complete("s", "u")
    assert text == '{"ok": true}'
