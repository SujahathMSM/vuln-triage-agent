"""REST clients for the systems the agent talks to."""

from __future__ import annotations

import httpx

from ..config import Settings


def make_client(settings: Settings, base_url: str, user: str, password: str, **headers: str) -> httpx.Client:
    """Return an httpx client for one system.

    In "embedded" mode the client is wired straight into the mock FastAPI app,
    so the demo needs no running server. The request/response path (auth
    headers, status codes, XML/JSON parsing) is the same as over the network.
    """
    auth = (user, password)  # basic auth; a tuple works with both httpx and TestClient
    if settings.integrations == "embedded":
        from fastapi.testclient import TestClient

        from mock_enterprise.app import app

        c = TestClient(app, base_url=base_url)
        c.auth = auth
        c.headers.update(headers)
        return c
    return httpx.Client(base_url=base_url, auth=auth, headers=headers, timeout=30)
