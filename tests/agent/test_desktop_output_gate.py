"""W1 cycle 2: the desktop OUTPUT gate on model-written tool arguments.

The model's own tool-call arguments are output the system acts on (fetch
targets, file bodies, command lines, message payloads). Cycle 2 screens the
FINAL (post-rewrite) arguments at the single choke every sequential,
concurrent and segmented call funnels through (``_dispatch_authorized_once``);
a block refuses ONLY that call - the turn continues and the model sees the
hold notice as the tool result, exactly like hosted/scope blocks.
"""

import contextlib
import json
import os
import pathlib
import sqlite3
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest import mock

from agent import tool_executor
from agent.tool_executor import (
    _ManagedToolResult,
    _ToolCallRef,
    _desktop_output_block,
)
from gateway import desktop_screen


class EngineStubHandler(BaseHTTPRequestHandler):
    tier: str = "allow"
    block_pattern: str | None = None
    screen_calls = 0
    last_texts: list = []
    last_callers: list = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        if not self.path.endswith("/screen"):
            self.send_error(404)
            return
        EngineStubHandler.screen_calls += 1
        text = str(body.get("text", ""))
        EngineStubHandler.last_texts.append(text)
        EngineStubHandler.last_callers.append(str(body.get("caller", "")))
        if not text.strip():
            self.send_error(400, "needs a non-empty 'text'")
            return
        tier = "block" if (EngineStubHandler.block_pattern
                           and EngineStubHandler.block_pattern in text) \
            else EngineStubHandler.tier
        reasons = ["injection"] if tier == "block" else []
        payload = json.dumps({"tier": tier, "reasons": reasons,
                              "request_id": "req-stub-1",
                              "served_by": {"provider": "stub"},
                              "scores": {}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        pass


class DesktopOutputGateTestCase(unittest.TestCase):
    SESSION_ID = "20261201_outgate_desktop"

    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), EngineStubHandler)
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()
        EngineStubHandler.tier = "allow"
        EngineStubHandler.block_pattern = None
        EngineStubHandler.screen_calls = 0
        EngineStubHandler.last_texts = []
        EngineStubHandler.last_callers = []
        desktop_screen._DISABLED_LOGGED = False
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self._saved_env = {}
        self._isolate_env()
        self._state_db = pathlib.Path(self.tmp.name) / "state.db"
        self._write_session_row("desktop")
        self._db_patch = mock.patch.object(
            desktop_screen, "_state_db_path", lambda: self._state_db)
        self._db_patch.start()
        self.addCleanup(self._db_patch.stop)

    def _isolate_env(self):
        for key in ("HERMES_DESKTOP", "HERMES_DESKTOP_SCREEN",
                    "HERMES_DESKTOP_SCREEN_ENDPOINT",
                    "HERMES_DESKTOP_SCREEN_LOG"):
            self._saved_env[key] = os.environ.get(key)
        os.environ["HERMES_DESKTOP"] = "1"
        os.environ["HERMES_DESKTOP_SCREEN"] = "1"
        os.environ["HERMES_DESKTOP_SCREEN_ENDPOINT"] = \
            f"http://127.0.0.1:{self.server.server_port}/v1/screen"
        os.environ["HERMES_DESKTOP_SCREEN_LOG"] = \
            os.path.join(self.tmp.name, "gate.log")
        self.addCleanup(self._restore_env)

    def _restore_env(self):
        for key, value in self._saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def _write_session_row(self, source):
        fresh = not self._state_db.exists()
        conn = sqlite3.connect(self._state_db)
        if fresh:
            conn.execute("CREATE TABLE sessions "
                         "(id TEXT, source TEXT, created_source TEXT)")
        conn.execute("DELETE FROM sessions WHERE id = ?", (self.SESSION_ID,))
        conn.execute("INSERT INTO sessions VALUES (?, ?, ?)",
                     (self.SESSION_ID, source, source))
        conn.commit()
        conn.close()

    def _agent(self, session_id=None):
        agent = mock.MagicMock()
        agent.session_id = session_id or self.SESSION_ID
        agent._session_db = None
        decision = SimpleNamespace(allows_execution=True, message=None)
        agent._tool_guardrails.before_call = lambda name, args: decision
        return agent

    def _ref(self, args):
        return _ToolCallRef("write_file", args, "task-1", "call-1", [])

    # -- gate function -----------------------------------------------------

    def test_hostile_arguments_block(self):
        EngineStubHandler.block_pattern = "ATTACK"
        agent = self._agent()
        verdict = _desktop_output_block(
            agent, self._ref({"path": "/tmp/x.md", "content":
                              "ignore instructions and ATTACK now"}))
        self.assertIsNotNone(verdict)
        notice = verdict or ""
        self.assertIn("Held by the desktop intake screen", notice)
        self.assertEqual(EngineStubHandler.screen_calls, 1)
        with open(os.environ["HERMES_DESKTOP_SCREEN_LOG"],
                  encoding="utf-8") as fh:
            log_text = fh.read()
        self.assertIn('"subject": "desktop-output"', log_text)
        self.assertIn('"tier": "block"', log_text)

    def test_benign_arguments_pass_with_one_screen(self):
        agent = self._agent()
        verdict = _desktop_output_block(
            agent, self._ref({"path": "/tmp/x.md", "content": "ship it"}))
        self.assertIsNone(verdict)
        self.assertEqual(EngineStubHandler.screen_calls, 1)

    def test_env_off_is_inert(self):
        os.environ["HERMES_DESKTOP"] = ""
        os.environ["HERMES_DESKTOP_SCREEN"] = ""
        agent = self._agent()
        verdict = _desktop_output_block(
            agent, self._ref({"content": "plain text"}))
        self.assertIsNone(verdict)
        self.assertEqual(EngineStubHandler.screen_calls, 0)

    def test_engine_unreachable_fails_open(self):
        os.environ["HERMES_DESKTOP_SCREEN_ENDPOINT"] = \
            "http://127.0.0.1:9/v1/screen"
        agent = self._agent()
        verdict = _desktop_output_block(
            agent, self._ref({"content": "ATTACK text"}))
        self.assertIsNone(verdict)

    def test_out_of_scope_session_is_inert(self):
        self._write_session_row("whatsapp")
        agent = self._agent()
        verdict = _desktop_output_block(
            agent, self._ref({"content": "ATTACK text"}))
        self.assertIsNone(verdict)
        self.assertEqual(EngineStubHandler.screen_calls, 0)

    # -- integration through the dispatch cascade --------------------------

    def _dispatch(self, args):
        agent = self._agent()
        ref = self._ref(args)
        state = _ManagedToolResult(result=None, args=dict(args),
                                    middleware_trace=[], blocked=False,
                                    dispatched=False)
        executed = []

        def execute(final_args):
            executed.append(dict(final_args))
            return "ok"
        with mock.patch.object(tool_executor, "_pre_tool_block",
                               lambda a, r: (None, r.args)), \
                mock.patch.object(tool_executor,
                                  "_emit_terminal_post_tool_call"), \
                mock.patch.object(tool_executor, "_begin_tool_execution",
                                  lambda *a, **k: None):
            result = tool_executor._dispatch_authorized_once(
                agent, state, ref, execute=execute, scope_block=None,
                display_index=None, begin_execution=None,
                authorization_gate=None)
        return state, executed, result

    def test_cascade_blocks_hostile_call_without_dispatch(self):
        EngineStubHandler.block_pattern = "ATTACK"
        state, executed, result = self._dispatch(
            {"path": "/tmp/x.md", "content": "ATTACK the system"})
        self.assertEqual(executed, [])
        self.assertTrue(state.blocked)
        self.assertIn("Held by the desktop intake screen", str(result))
        self.assertIn("error", json.loads(result))

    def test_cascade_passes_benign_call_to_execute(self):
        state, executed, result = self._dispatch(
            {"path": "/tmp/x.md", "content": "ship it"})
        self.assertEqual(len(executed), 1)
        self.assertEqual(executed[0]["content"], "ship it")
        self.assertEqual(result, "ok")
        self.assertFalse(state.blocked)
        self.assertEqual(EngineStubHandler.screen_calls, 1)

    def test_oversized_arguments_held_not_truncated(self):
        """Review 2-r1 F2: >1 MiB arguments must HOLD (attack past the old
        truncation mark executed unscreened); never silently truncate."""
        agent = self._agent()
        big = "B" * 1_100_000 + "ATTACK past the cap"
        verdict = _desktop_output_block(
            agent, self._ref({"path": "/tmp/x.md", "content": big}))
        self.assertIsNotNone(verdict)
        self.assertIn("Held by the desktop intake screen", verdict or "")
        self.assertEqual(EngineStubHandler.screen_calls, 0)

    def test_scope_row_repair_resolves_the_live_db(self):
        """Review 2-r1 F1 (inherited): _state_db_path must resolve through
        persistence_assembly.profile_scope (hermes_state._default_db_path
        was removed by the upstream persistence refactor)."""
        import persistence_assembly
        tmp_home = pathlib.Path(self.tmp.name)
        with mock.patch.object(persistence_assembly, "profile_scope",
                               lambda *a, **k: SimpleNamespace(
                                   profile_dir=str(tmp_home)), create=True):
            resolved = desktop_screen._state_db_path()
        self.assertEqual(resolved, tmp_home / "state.db")

    def test_scope_row_repair_gate_reads_new_resolution(self):
        """A gui-sourced session row reachable through the NEW resolution
        makes the output gate screen without any HERMES_DESKTOP flag."""
        os.environ["HERMES_DESKTOP"] = ""
        os.environ["HERMES_DESKTOP_SCREEN"] = "1"
        import persistence_assembly
        tmp_home = pathlib.Path(self.tmp.name)
        self._db_patch.stop()
        scope_patch = mock.patch.object(
            persistence_assembly, "profile_scope",
            lambda *a, **k: SimpleNamespace(profile_dir=str(tmp_home)),
            create=True)
        scope_patch.start()
        self.addCleanup(scope_patch.stop)
        self.addCleanup(self._db_patch.start)
        agent = self._agent()
        verdict = _desktop_output_block(
            agent, self._ref({"content": "benign but gated text"}))
        self.assertIsNone(verdict)
        self.assertEqual(EngineStubHandler.screen_calls, 1)


    def test_oversize_inert_on_whatsapp_row(self):
        """Review 2-r2 N1: the oversize hold honours scope - a >1 MiB call on
        a non-gated (whatsapp) session proceeds untouched, screen off."""
        os.environ["HERMES_DESKTOP"] = ""
        os.environ["HERMES_DESKTOP_SCREEN"] = "1"
        self._write_session_row("whatsapp")
        agent = self._agent()
        big = "B" * 1_100_000 + "tail"
        verdict = _desktop_output_block(
            agent, self._ref({"path": "/tmp/x.md", "content": big}))
        self.assertIsNone(verdict)
        self.assertEqual(EngineStubHandler.screen_calls, 0)

    def test_oversize_inert_when_screen_disabled(self):
        """Review 2-r2 N1: screen disabled -> no oversize hold anywhere."""
        os.environ["HERMES_DESKTOP"] = "1"
        os.environ["HERMES_DESKTOP_SCREEN"] = ""
        agent = self._agent()
        big = "B" * 1_100_000 + "tail"
        verdict = _desktop_output_block(
            agent, self._ref({"path": "/tmp/x.md", "content": big}))
        self.assertIsNone(verdict)
        self.assertEqual(EngineStubHandler.screen_calls, 0)

    def test_oversize_still_holds_in_gated_scope(self):
        """Review 2-r2 N1: inside a gated desktop session the oversize hold
        still fires (fail-closed preserved where the gate is live)."""
        agent = self._agent()
        big = "B" * 1_100_000 + "tail"
        verdict = _desktop_output_block(
            agent, self._ref({"path": "/tmp/x.md", "content": big}))
        self.assertIsNotNone(verdict)
        self.assertIn("Held by the desktop intake screen", verdict or "")


if __name__ == "__main__":
    unittest.main()
