"""Structured implementation-plan tasks (Antigravity-style checklists)."""

from __future__ import annotations

from typing import Any


def task(step_id: str, text: str, phase: str) -> dict[str, Any]:
    return {"id": step_id, "text": text, "phase": phase, "done": False}


def normalize_tasks(raw: Any) -> list[dict[str, Any]]:
    if not raw:
        return []
    if isinstance(raw, str):
        import json

        try:
            raw = json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            return [task("s1", raw, "review")]
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for index, item in enumerate(raw, start=1):
        if isinstance(item, dict):
            text = str(item.get("text") or item.get("title") or "").strip()
            if not text:
                continue
            phase = str(item.get("phase") or "review").strip().lower()
            if phase not in {"review", "execute", "verify"}:
                phase = "review"
            out.append(
                {
                    "id": str(item.get("id") or f"s{index}"),
                    "text": text[:500],
                    "phase": phase,
                    "done": bool(item.get("done")),
                }
            )
        else:
            text = str(item).strip()
            if text:
                out.append(task(f"s{index}", text[:500], "review"))
    return out


def tasks_to_texts(tasks: list[dict[str, Any]]) -> list[str]:
    return [str(item.get("text") or "") for item in tasks if item.get("text")]


def review_complete(tasks: list[dict[str, Any]]) -> bool:
    review = [item for item in tasks if item.get("phase") == "review"]
    if not review:
        return True
    return all(bool(item.get("done")) for item in review)


def mark_task(tasks: list[dict[str, Any]], step_id: str, done: bool) -> list[dict[str, Any]]:
    updated = []
    for item in tasks:
        row = dict(item)
        if row.get("id") == step_id:
            row["done"] = bool(done)
        updated.append(row)
    return updated


def mark_phase(tasks: list[dict[str, Any]], phase: str, done: bool = True) -> list[dict[str, Any]]:
    updated = []
    for item in tasks:
        row = dict(item)
        if row.get("phase") == phase:
            row["done"] = done
        updated.append(row)
    return updated


def mark_ids(tasks: list[dict[str, Any]], step_ids: list[str], done: bool = True) -> list[dict[str, Any]]:
    wanted = set(step_ids)
    updated = []
    for item in tasks:
        row = dict(item)
        if row.get("id") in wanted:
            row["done"] = done
        updated.append(row)
    return updated
