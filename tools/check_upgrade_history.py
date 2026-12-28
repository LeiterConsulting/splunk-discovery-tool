"""Exercise private history in the upgrade runner's disposable, authenticated install."""

import json
from pathlib import Path


def check_history(app, client, name, workspace, directory, phase):
    """Return stable synthetic records for the runner to compare across fresh interpreters."""
    if not __debug__:
        raise RuntimeError("History checks require Python assertions.")
    scope = workspace["scope_key"]
    headers = {"X-Discovery-Workspace": scope}
    assert directory == app._discovery_scope_output_dir(scope, create=False)
    auth = client.get("/api/auth/status").raise_for_status().json()
    assert auth["authenticated"] and auth["auth_enabled"]
    owner = app.owner_key(auth["user"])
    assert owner != "local" and workspace["active_mcp_config_name"] == name

    # Deliberately reuse a chat ID across accounts. Both the saved conversation
    # and the separate scratchpad must retain the correct owner's text.
    chat = "shift-review"
    question = f"Which report should the {name} team review for index=edge_proxy?"
    answer = f"Open the {name} discovery from 1 December and check the reported window."
    messages = [{"role": "user", "content": question}, {"role": "assistant", "content": answer}]
    goals = "/api/chat/goals"
    store = app.chat_goal_store
    if phase == "seed":
        # Calling the goal planner could contact a model. Supply the plan locally.
        goal = store.create_goal(owner, f"Review {name} activity", items=[question, "Verify the window."],
                                 questions=[question], planned_by="starter")
        key = goal["id"]
        store.record_turn(owner, key, question, answer, chat)
        client.patch(f"{goals}/{key}/items/{goal['items'][0]['id']}", headers=headers,
                     json={"status": "answered", "note": answer}).raise_for_status()
        client.put(f"{goals}/{key}/chats/{chat}", headers=headers,
                   json={"title": f"{name} handoff", "messages": messages}).raise_for_status()
        app.update_chat_memory(chat, question, assistant_response=answer, owner=owner)

    summary, = client.get(goals, headers=headers).raise_for_status().json()["goals"]
    key = summary["id"]
    detail = client.get(f"{goals}/{key}", headers=headers).raise_for_status().json()["goal"]
    saved = client.get(f"{goals}/{key}/chats/{chat}", headers=headers).raise_for_status().json()["chat"]
    raw = store.get_raw_goal(owner, key)
    turn, = raw["turns"]
    assert detail["id"] == raw["id"] == key and detail["goal"] == f"Review {name} activity"
    assert detail["progress"] == {"answered": 1, "open": 1, "total": 2}
    assert detail["items"] == raw["items"] and detail["items"][0]["note"] == answer
    assert detail["suggested_questions"] == [question] and detail["pending_turns"] == 1
    assert (turn["chat_id"], turn["question"], turn["answer"]) == (chat, question, answer)
    assert saved["id"] == chat and saved["messages"] == messages == raw["chats"][0]["messages"]
    memory = app.load_chat_memory(chat, owner)
    assert memory["recent_turns"] == messages and memory["chat_session_id"] == chat
    assert json.loads(app._get_memory_store_path(chat, owner).read_text(encoding="utf-8")) == memory
    for user in app.security_manager.list_users():
        other = app.owner_key(user)
        if other != owner:
            for goal in store.list_goals(other):
                path = f"{goals}/{goal['id']}"
                assert client.get(path, headers=headers).status_code == 404
                assert client.get(f"{path}/chats/{chat}", headers=headers).status_code == 404

    result = {"private": {"owner": owner, "goal": raw, "chat": saved, "memory": memory}}
    if phase == "rollback":
        # The old app has no journal reader. The runner separately checks the stopped file's hash.
        assert Path("output/.decisions/reviews.sqlite3").is_file()
    if phase not in ("extend", "reopen", "recover"):
        return result

    target = {"earlier": "20261201_010101", "later": "20261202_010101", "index": "edge_proxy"}
    base = "/api/discovery/decisions"
    history = client.post(f"{base}/history", headers=headers, json=target).raise_for_status().json()
    assert history["workspace"] == scope and history["target"] == target
    assert client.post(f"{base}/history", headers={"X-Discovery-Workspace": "wrong"}, json=target).status_code == 409
    notes = [f"Check the {name} window.", f"Keep the original {name} evidence for review."]
    if phase == "extend":
        assert history["entries"] == []
        for revision, note in enumerate(notes):
            update = {**target, "revision": revision, "evidence": history["evidence"],
                      "ratings": ["Incomplete", "Incomplete"], "action": "Pause pending verification",
                      "note": note, "question": question}
            client.post(f"{base}/save", headers=headers, json=update).raise_for_status()
        assert client.post(f"{base}/save", headers=headers, json=update).status_code == 409
        history = client.post(f"{base}/history", headers=headers, json=target).raise_for_status().json()

    entries = history["entries"]
    assert [row["revision"] for row in entries] == [2, 1]
    assert [row["note"] for row in entries] == notes[::-1]
    for row in entries:
        assert row["evidence"] == history["evidence"] and row["question"] == question
        assert row["action"] == "Pause pending verification" and row["ratings"] == ["Incomplete", "Incomplete"]
        stamps = [target["earlier"], target["later"]]
        expected = [101, 102] if name == "north" else [201, 202]
        for record, stamp, version, count in zip(row["records"], stamps, history["evidence"], expected, strict=True):
            assert record["workspace"] == scope and record["revision"] == version
            assert record["timestamp"] == stamp and record["index"] == target["index"]
            assert record["file"] == f"v2_intelligence_blueprint_{stamp}.json"
            assert record["state"] == "present" and record["count"] == count
            assert record["untyped"] is True and record["window"] is None
    recent = client.get(f"{base}/recent", headers=headers).raise_for_status().json()
    latest, = recent["entries"]
    assert latest["revision"] == 2 and latest["target"] == target and recent["workspace"] == scope
    result["decisions"] = history
    return result
