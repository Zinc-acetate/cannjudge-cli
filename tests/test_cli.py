import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError

import cann


PROBLEM = "1" * 24
CONTEST = "2" * 24
OTHER_CONTEST = "3" * 24
ACCOUNT = "4" * 24
SUBMISSION = "5" * 24
NOW = datetime(2026, 1, 2, 8, tzinfo=timezone.utc)


class Platform:
    def __init__(self):
        self.history = []
        self.sent = 0
        self.page_size = 100
        self.failure = None

    def clock(self):
        return NOW

    def whoami(self):
        return {"_id": ACCOUNT, "ID": 1}

    def submit(self, payload):
        self.sent += 1
        if self.failure:
            raise self.failure
        return SUBMISSION

    def submissions(self, *, limit, skip):
        return {"list": self.history[skip:skip + min(limit, self.page_size)], "total": len(self.history)}

    def resolve_problem(self, target):
        return {"_id": PROBLEM, "title": "Vector operation", "code_template": "npu_kernel_dev"}

    def template(self, problem):
        return [{"path": "kernel.asc", "content": "example source\n", "editable": True},
                {"path": "main.asc", "content": "trusted harness\n", "editable": False}]

    def contest(self, contest_id):
        return {"_id": contest_id, "submission_quota_ledger": "contest", "effective_daily_limit": 3}

    def contest_problem_ids(self, contest_id):
        return {PROBLEM}


def history_row(index, *, seconds=200, contest_id=None, problem_id=PROBLEM):
    return {"_id": f"{index:024x}", "create_time": (NOW - timedelta(seconds=seconds)).isoformat(),
            "contest_id": contest_id, "problem_id": problem_id}


class AuthTests(unittest.TestCase):
    def test_single_credential_slot_and_external_state(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "config"
            store = cann.Store(state)
            cookie = cann.extract_cookie("Cookie: other=ignored; cannjudge_auth=demo-session-value")
            self.assertEqual(cookie, "demo-session-value")
            self.assertEqual(cann.extract_cookie("cannjudge_auth=first==.second"), "first==.second")
            store.save_session(cookie, {"_id": ACCOUNT, "ID": 1, "nickname": "unneeded"})
            self.assertEqual(store.load_session()["cookie"], cookie)
            self.assertNotIn("nickname", store.load_session())
            if os.name == "nt":
                self.assertNotIn(cookie, (state / "session.json").read_text())
            else:
                self.assertEqual((state / "session.json").stat().st_mode & 0o777, 0o600)
            store.save_session("new-session-value", {"_id": "6" * 24, "ID": 2})
            self.assertEqual(store.load_session()["cookie"], "new-session-value")
            self.assertEqual(sorted(path.name for path in state.iterdir()), ["session.json"])

    def test_invalid_or_ambiguous_secret_is_rejected(self):
        for value in ("unrelated=value; other=value", "cannjudge_auth=one; cannjudge_auth=two", "bad\nheader"):
            with self.subTest(value=value), self.assertRaises(cann.CannError):
                cann.extract_cookie(value)

    def test_external_target_is_rejected_without_network(self):
        client = cann.Client()
        client.opener = Mock()
        for target in ("http://cannjudge.cn/problem/" + PROBLEM, "https://cannjudge.cn@example.invalid/problem/" + PROBLEM,
                       "https://cannjudge.cn/group/%2e%2e/operation"):
            with self.subTest(target=target), self.assertRaises(cann.CannError):
                client.resolve_problem(target)
        client.opener.open.assert_not_called()


class TransportTests(unittest.TestCase):
    def test_no_post_retry_and_no_secret_in_error(self):
        client = cann.Client("secret-session-value")
        client.opener = Mock()
        client.opener.open.side_effect = URLError(TimeoutError("network"))
        with self.assertRaises(cann.CannError) as error:
            client.request("/api/submissions/submit", data={"problemId": PROBLEM})
        self.assertEqual(error.exception.code, "submission_unknown")
        self.assertEqual(client.opener.open.call_count, 1)
        client.opener.open.side_effect = HTTPError("https://cannjudge.cn", 429, "limited", {"Retry-After": "5"},
                                                  io.BytesIO(b'{"msg":"secret-session-value"}'))
        with self.assertRaises(cann.CannError) as rate_limit:
            client.request("/api/submissions/submit", data={"problemId": PROBLEM})
        self.assertEqual(rate_limit.exception.code, "rate_limited")
        self.assertNotIn("secret-session-value", str(rate_limit.exception))
        self.assertEqual(rate_limit.exception.details["retry_after"], "5")

    def test_result_keeps_hidden_values_unavailable(self):
        client = cann.Client()
        value = {"_id": SUBMISSION, "status": "Pass", "result": [
            {"testcase_id": "one", "testcase_status": "Pass", "time": 7.2},
            {"testcase_id": "two", "testcase_status": "Hidden", "time": 99, "msg": "hidden"}]}
        with patch.object(client, "request", return_value=value):
            result = client.result(SUBMISSION, wait=0)
        self.assertTrue(result["finished"])
        self.assertEqual(result["points"][0]["time_us"], 7.2)
        self.assertIsNone(result["points"][1]["time_us"])
        self.assertIsNone(result["points"][1].get("msg"))

    def test_saved_account_must_match_authenticated_identity(self):
        client = cann.Client("synthetic-session", user_id=1, account_id=ACCOUNT)
        with patch.object(client, "request", return_value={"ID": 1, "_id": "6" * 24}) as request:
            with self.assertRaises(cann.CannError) as error:
                client.whoami()
        request.assert_called_once_with("/api/users/me/1")
        self.assertEqual(error.exception.code, "identity_mismatch")


class SubmissionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.store = cann.Store(self.root / "config")
        self.platform = Platform()
        self.project = self.root / "project"
        self.payload = {"problemId": PROBLEM, "userId": ACCOUNT,
                        "files": [{"path": "kernel.asc", "content": "original source"}]}

    def test_template_and_precheck_skip_build_artifacts(self):
        cann.download_template(self.platform, PROBLEM, self.project)
        (self.project / "helper.h").write_text("// local header", encoding="utf-8")
        (self.project / "build").mkdir()
        (self.project / "build" / "ignored.cpp").write_text("more generated code", encoding="utf-8")
        problem, payload = cann.prepare_project(self.platform, self.project, None)
        self.assertEqual(problem["_id"], PROBLEM)
        self.assertEqual([item["path"] for item in payload["files"]], ["kernel.asc", "helper.h"])
        self.assertEqual(self.platform.sent, 0)
        (self.project / "main.asc").write_text("modified harness", encoding="utf-8")
        with self.assertRaises(cann.CannError):
            cann.prepare_project(self.platform, self.project, PROBLEM)

    def test_template_rejects_path_traversal_and_windows_device_names(self):
        for name in ("../kernel.asc", "\\kernel.asc", "folder/.git/config", "folder/CON.cpp", "kernel.asc:other"):
            with self.subTest(name=name), self.assertRaises(cann.CannError):
                cann.safe_path(self.project, name)

    def test_legacy_payload_uses_traditional_fields(self):
        problem = {"_id": PROBLEM, "code_template": "custom_template"}
        files = [{"path": path, "content": content, "editable": True} for path, content in (
            ("op_host/vector.cpp", "host"), ("op_kernel/vector.cpp", "kernel"),
            ("op_kernel/vector_tiling.h", "tiling"), ("op_kernel/tiling_key_vector.h", "tiling key"))]
        with patch.object(self.platform, "resolve_problem", return_value=problem), \
                patch.object(self.platform, "template", return_value=files):
            cann.download_template(self.platform, PROBLEM, self.project)
            _, payload = cann.prepare_project(self.platform, self.project, PROBLEM)
        self.assertEqual([payload[k] for k in ("host_cpp", "kernel_cpp", "tiling_h", "tiling_key_h")],
                         ["host", "kernel", "tiling", "tiling key"])

    def test_daily_quota_paging_and_separate_contest_scope(self):
        self.platform.page_size = 2
        self.platform.history = [history_row(n + 10, contest_id=CONTEST if n < 3 else OTHER_CONTEST) for n in range(6)]
        general = cann.usage(self.platform, self.store)
        self.assertEqual((general["used_today"], general["daily_limit"]), (6, 50))
        specific = cann.usage(self.platform, self.store, {"_id": PROBLEM, "contest_id": CONTEST})
        self.assertEqual((specific["used_today"], specific["daily_limit"], specific["ready"]), (3, 3, False))

    def test_cooldown_and_daily_boundary(self):
        for seconds in (181, 182):
            self.platform.history = [history_row(10, seconds=seconds)]
            self.assertEqual(cann.usage(self.platform, self.store)["ready"], seconds == 182)
        self.platform.clock = lambda: datetime(2026, 1, 2, 16, tzinfo=timezone.utc)
        self.platform.history = [{**history_row(10), "create_time": "2026-01-02T15:59:59Z"}]
        usage = cann.usage(self.platform, self.store)
        self.assertEqual((usage["used_today"], usage["retry_after_seconds"]), (0, 181))

    def test_same_request_id_reuses_receipt_even_during_cooldown(self):
        problem = {"_id": PROBLEM}
        first = cann.submit_project(self.platform, self.store, problem, self.payload, request_id="trial")
        second = cann.submit_project(self.platform, self.store, problem, self.payload, request_id="trial")
        self.assertEqual(first["submission_id"], second["submission_id"])
        self.assertEqual(self.platform.sent, 1)
        conflicting = {**self.payload, "files": [{"path": "kernel.asc", "content": "changed source"}]}
        with self.assertRaises(cann.CannError) as error:
            cann.submit_project(self.platform, self.store, problem, conflicting, request_id="trial")
        self.assertEqual(error.exception.code, "request_id_conflict")

    def test_uncertain_attempt_is_reserved_and_not_duplicated(self):
        self.platform.failure = cann.CannError("unconfirmed", "submission_unknown")
        problem = {"_id": PROBLEM}
        for expected in ("submission_unknown", "submission_attempt_exists"):
            with self.assertRaises(cann.CannError) as error:
                cann.submit_project(self.platform, self.store, problem, self.payload, request_id="trial")
            self.assertEqual(error.exception.code, expected)
        self.assertEqual(self.platform.sent, 1)
        self.assertEqual(cann.usage(self.platform, self.store)["used_today"], 1)

    def test_definite_rejection_does_not_consume_local_quota(self):
        self.platform.failure = cann.CannError("rate limited", "rate_limited", rejected=True)
        problem = {"_id": PROBLEM}
        with self.assertRaises(cann.CannError):
            cann.submit_project(self.platform, self.store, problem, self.payload, request_id="trial")
        self.assertEqual(cann.usage(self.platform, self.store)["used_today"], 0)
        self.platform.failure = None
        self.assertEqual(cann.submit_project(self.platform, self.store, problem, self.payload,
                         request_id="trial")["submission_id"], SUBMISSION)

    def test_cli_dry_run_never_submits(self):
        cann.download_template(self.platform, PROBLEM, self.project)
        output = io.StringIO()
        with patch.object(cann, "Client", return_value=self.platform), patch.object(cann, "Store", return_value=self.store), \
                patch.object(self.store, "load_session", return_value={"cookie": "dummy", "ID": 1, "_id": ACCOUNT}), \
                redirect_stdout(output):
            self.assertEqual(cann.main(["submit", str(self.project), "--dry-run"]), 0)
        result = json.loads(output.getvalue())
        self.assertTrue(result["dry_run"])
        self.assertEqual(self.platform.sent, 0)
        self.assertNotIn("content", result["files"][0])


if __name__ == "__main__":
    unittest.main()
