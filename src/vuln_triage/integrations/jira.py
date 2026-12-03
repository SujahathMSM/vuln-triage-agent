"""Jira REST v2 client: create issues, find open duplicates, add comments."""

from __future__ import annotations

import httpx

PRIORITY_NAMES = {"P1": "Highest", "P2": "High", "P3": "Medium", "P4": "Low"}


class JiraClient:
    def __init__(self, http: httpx.Client, project: str):
        self.http = http
        self.project = project

    def find_open(self, labels: list[str]) -> list[dict]:
        clauses = [f'labels = "{lbl}"' for lbl in labels]
        jql = f"project = {self.project} AND " + " AND ".join(clauses) + " AND statusCategory != Done"
        # Jira Cloud removed /rest/api/2/search (410 Gone); /search/jql is the replacement.
        r = self.http.get("/rest/api/2/search/jql",
                          params={"jql": jql, "maxResults": 10, "fields": "summary,labels,status"})
        r.raise_for_status()
        return r.json().get("issues", [])

    def create(self, *, summary: str, description: str, priority: str | None, labels: list[str],
               issue_type: str = "Task", due_date: str | None = None) -> dict:
        fields = {
            "project": {"key": self.project},
            "summary": summary,
            "description": description,
            "issuetype": {"name": issue_type},
            "labels": labels,
        }
        if priority:
            fields["priority"] = {"name": PRIORITY_NAMES[priority]}
        if due_date:
            fields["duedate"] = due_date
        dropped: list[str] = []
        for _ in range(3):
            r = self.http.post("/rest/api/2/issue", json={"fields": fields})
            if r.status_code == 400:
                # Jira projects differ: priority/due date may not be on the create screen.
                # Drop only those optional fields if Jira names them, and record that we did.
                errors = (r.json() if r.content else {}).get("errors", {})
                optional = [f for f in ("priority", "duedate") if f in errors and f in fields]
                if optional:
                    for f in optional:
                        fields.pop(f)
                    dropped += optional
                    continue
            if r.is_error:
                raise httpx.HTTPStatusError(f"Jira {r.status_code}: {r.text[:300]}", request=r.request, response=r)
            return {**r.json(), "dropped_fields": dropped}
        raise RuntimeError("Jira rejected the issue")

    def comment(self, key: str, body: str) -> dict:
        r = self.http.post(f"/rest/api/2/issue/{key}/comment", json={"body": body})
        r.raise_for_status()
        return r.json()

    def get(self, key: str) -> dict:
        r = self.http.get(f"/rest/api/2/issue/{key}")
        r.raise_for_status()
        return r.json()
