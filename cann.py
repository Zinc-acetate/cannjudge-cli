#!/usr/bin/env python3
"""Single-account CANNJudge CLI. Runs with Python 3.10+ and the standard library."""

from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
import ctypes
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import getpass
import hashlib
from http.client import HTTPException
import json
import math
import os
from pathlib import Path, PureWindowsPath
import re
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener, getproxies_environment
import warnings


ORIGIN = "https://cannjudge.cn"
COOKIE_NAME = "cannjudge_auth"
PROJECT_FILE = ".cannjudge-project.json"
CST = timezone(timedelta(hours=8), "Asia/Shanghai")
MIN_INTERVAL = 182
DEFAULT_DAILY_LIMIT = 50
MAX_SOURCE_BYTES = 4 * 1024 * 1024
OBJECT_ID = re.compile(r"[0-9a-fA-F]{24}\Z")
REQUEST_ID = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
COOKIE_VALUE = re.compile(r"[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]{1,8192}\Z")
PASS = {"pass", "accepted", "ac"}
FINAL = PASS | {"fail", "failed", "wronganswer", "wa", "compileerror", "compilationerror", "ce", "runtimeerror", "re",
                "timelimitexceeded", "tle", "memorylimitexceeded", "mle", "outputlimitexceeded", "ole",
                "systemerror", "se", "error", "cancelled", "canceled", "interrupted", "incomplete", "presentationerror", "pe"}


class CannError(Exception):
    def __init__(self, message, code="error", details=None, *, rejected=False):
        super().__init__(message)
        self.code = code
        self.details = details
        self.rejected = rejected

    def as_dict(self):
        return {"ok": False, "error": self.code, "message": str(self), "details": self.details}


def object_id(value):
    if not isinstance(value, str) or not OBJECT_ID.fullmatch(value):
        raise CannError("需要 24 位十六进制 ID", "invalid_id")
    return value.lower()


def submission_id(value):
    if isinstance(value, (str, int)) and re.fullmatch(r"(?:[0-9]{1,20}|[0-9a-fA-F]{24})", str(value)):
        return str(value).lower()
    raise CannError("提交 ID 格式无效", "invalid_submission_id")


def extract_cookie(value):
    text = value.strip()
    header = text.lower().startswith("cookie:")
    if header:
        text = text[7:].strip()
    if header or text.startswith(COOKIE_NAME + "=") or not COOKIE_VALUE.fullmatch(text):
        tokens = [val.strip().strip('"') for item in text.split(";")
                  for name, sep, val in [item.strip().partition("=")] if sep and name.strip() == COOKIE_NAME]
        if len(tokens) != 1:
            raise CannError("请提供一条本站登录 Cookie", "invalid_cookie")
        text = tokens[0]
    if not COOKIE_VALUE.fullmatch(text):
        raise CannError("登录 Cookie 格式不正确", "invalid_cookie")
    return text


def state_dir():
    if os.name == "nt":
        default = Path.home() / "AppData" / "Local"
        base = Path(os.environ.get("LOCALAPPDATA") or default)
    else:
        default = Path.home() / ".config"
        base = Path(os.environ.get("XDG_CONFIG_HOME") or default)
    return (base if base.is_absolute() else default) / "cannjudge-cli"


def dpapi(data, *, decrypt=False):
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.c_void_p)]

    buffer = ctypes.create_string_buffer(data)
    source = Blob(len(data), ctypes.addressof(buffer))
    target = Blob()
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    operation = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    if not operation(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(target)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(target.data, target.size)
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(target.data))


def write_private(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".write-", dir=path.parent)
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


class Store:
    def __init__(self, root=None):
        self.root = Path(root) if root is not None else state_dir()
        self.session_file = self.root / "session.json"

    def load_session(self, *, required=True):
        if not self.session_file.exists():
            if not required:
                return None
            raise CannError("请先运行 python cann.py auth import", "login_required")
        if self.session_file.is_symlink() or (os.name != "nt" and self.session_file.stat().st_mode & 0o077):
            raise CannError("会话文件必须由当前系统用户独占访问", "session_permissions")
        try:
            envelope = json.loads(self.session_file.read_bytes())
            encoding = envelope["protection"]
            if os.name == "nt" and encoding == "dpapi":
                value = json.loads(dpapi(base64.b64decode(envelope["data"], validate=True), decrypt=True))
            elif os.name != "nt" and encoding == "file_permissions":
                value = envelope["session"]
            else:
                raise ValueError("Unrecognized session protection")
            return {"cookie": extract_cookie(value["cookie"]), "ID": int(value["ID"]), "_id": object_id(value["_id"])}
        except (KeyError, TypeError, ValueError, OSError) as error:
            raise CannError("无法读取本机会话，请重新导入", "session_invalid") from error

    def save_session(self, cookie, user):
        value = {"cookie": extract_cookie(cookie), "ID": int(user["ID"]), "_id": object_id(user["_id"])}
        if os.name == "nt":
            raw = json.dumps(value).encode("utf-8")
            envelope = {"protection": "dpapi", "data": base64.b64encode(dpapi(raw)).decode("ascii")}
        else:
            envelope = {"protection": "file_permissions", "session": value}
        write_private(self.session_file, envelope)

    def records_for(self, user_id):
        return self.root / "requests" / hashlib.sha256(object_id(user_id).encode("ascii")).hexdigest()

    @contextmanager
    def lock(self):
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (self.root / "submit.lock").open("a+b") as stream:
            stream.seek(0, os.SEEK_END)
            if stream.tell() == 0:
                stream.write(b"0")
                stream.flush()
            stream.seek(0)
            if os.name == "nt":
                import msvcrt

                def take():
                    msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                def take():
                    fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                take()
            except OSError:
                raise CannError("另一个进程正在使用本机提交会话", "submission_in_progress") from None
            yield


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    def __init__(self, cookie=None, *, user_id=None, account_id=None):
        self.cookie = extract_cookie(cookie) if cookie is not None else None
        self.user_id = user_id
        self.account_id = account_id
        self.opener = build_opener(ProxyHandler(getproxies_environment()), NoRedirect())
        self.user = None
        self._clock = None
        self._contests = {}
        self._problems = {}

    def clock(self):
        if self._clock is None:
            return datetime.now(timezone.utc)
        server_time, received = self._clock
        return server_time + timedelta(seconds=time.monotonic() - received)

    def request(self, path, *, data=None, query=None):
        if not path.startswith("/api/") or any(value in path for value in ("..", "?", "#", "\\", "\r", "\n")):
            raise CannError("请求路径无效", "invalid_api_path")
        url = ORIGIN + path
        if query:
            url += "?" + urlencode(query)
        headers = {"Accept": "application/json", "User-Agent": "cannjudge-cli/1.0", "Origin": ORIGIN, "Referer": ORIGIN + "/"}
        if self.cookie:
            headers["Cookie"] = COOKIE_NAME + "=" + self.cookie
        body = json.dumps(data, ensure_ascii=False).encode("utf-8") if data is not None else None
        if body is not None:
            headers["Content-Type"] = "application/json"
        try:
            with self.opener.open(Request(url, data=body, headers=headers), timeout=25) as response:
                date_header = response.headers.get("Date")
                if date_header:
                    try:
                        server_time = parsedate_to_datetime(date_header)
                        if server_time.tzinfo is not None:
                            self._clock = server_time, time.monotonic()
                    except (TypeError, ValueError, OverflowError):
                        pass
                content = response.read(32 * 1024 * 1024 + 1)
                if len(content) > 32 * 1024 * 1024:
                    raise ValueError("Response too large")
                value = json.loads(content)
        except HTTPError as error:
            details = {"http_status": error.code}
            if error.headers and error.headers.get("Retry-After"):
                retry_after = error.headers["Retry-After"]
                details["retry_after"] = retry_after.replace(self.cookie, "[redacted]") if self.cookie else retry_after
            rejected = error.code in {400, 401, 403, 404, 405, 413, 415, 422, 429}
            if body is not None and not rejected:
                raise CannError("提交结果未确认，请查官方记录和本地回执", "submission_unknown", details) from None
            try:
                error_body = json.loads(error.read(8192))
            except (OSError, ValueError, HTTPException):
                error_body = None
            message = self._error_message(error_body, f"平台返回 HTTP {error.code}")
            if error.code == 401:
                message = "登录已失效或未登录，请重新导入本人会话"
            code = {401: "auth_required", 403: "forbidden", 429: "rate_limited"}.get(error.code, "http_error")
            raise CannError(message, code, details, rejected=rejected) from None
        except (URLError, OSError, ValueError, HTTPException) as error:
            if body is not None:
                raise CannError("提交结果未确认，请查官方记录和本地回执", "submission_unknown") from None
            raise CannError(f"读取平台接口失败（{type(error).__name__}）", "request_failed") from None
        if isinstance(value, dict) and "code" in value:
            if str(value["code"]) not in {"0", "200"}:
                code = str(value["code"])
                rejected = code in {"400", "401", "403", "404", "413", "415", "422", "429"}
                failure = "submission_unknown" if body is not None and not rejected else "api_error"
                raise CannError(self._error_message(value, "平台拒绝请求或返回未知状态"), failure, rejected=rejected)
            return value.get("data", value)
        return value

    def _error_message(self, value, fallback):
        message = (value.get("message") or value.get("msg")) if isinstance(value, dict) else None
        if not isinstance(message, str):
            return fallback
        if self.cookie:
            message = message.replace(self.cookie, "[redacted]")
        return " ".join(message.split())[:320] or fallback

    def whoami(self):
        if self.user is not None:
            return self.user
        if not self.cookie:
            raise CannError("需要登录才能使用此命令", "login_required")
        numeric = self.user_id
        if numeric is None:
            uid = None
            for segment in self.cookie.split(".")[:2]:
                try:
                    decoded = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
                    uid = object_id(decoded.get("uid") or decoded.get("_id"))
                except (ValueError, AttributeError, CannError):
                    continue
                break
            if uid is None:
                raise CannError("无法定位账号，请导入时提供 --user-id 数字 ID", "user_id_required")
            profile = self.request("/api/users/object/" + uid)
            numeric = profile.get("ID") if isinstance(profile, dict) else None
        if not re.fullmatch(r"[1-9][0-9]{0,19}", str(numeric)):
            raise CannError("请提供自己的数字账号 ID", "user_id_required")
        # The cookie payload can provide a lookup hint. Only this authenticated response establishes identity.
        user = self.request("/api/users/me/" + str(numeric))
        if not isinstance(user, dict) or str(user.get("ID")) != str(numeric):
            raise CannError("平台未验证该账号", "identity_unverified")
        oid = object_id(user.get("_id"))
        if self.account_id is not None and oid != self.account_id:
            raise CannError("会话账号已变化，请重新导入", "identity_mismatch")
        self.user = {"_id": oid, "ID": int(numeric)}
        return self.user

    def contest(self, contest_id):
        cid = object_id(contest_id)
        if cid not in self._contests:
            value = self.request("/api/contests/" + cid)
            if not isinstance(value, dict) or object_id(value.get("_id")) != cid:
                raise CannError("赛事接口返回异常", "contest_response_invalid")
            self._contests[cid] = value
        return self._contests[cid]

    def _contest_problems(self, contest_id):
        cid = object_id(contest_id)
        if cid not in self._problems:
            rows = self.request("/api/problems/contest/" + cid)
            if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                raise CannError("无法读取赛事的题目列表", "problem_list_invalid")
            self._problems[cid] = rows
        return self._problems[cid]

    def contest_problem_ids(self, contest_id):
        return {object_id(row.get("_id")) for row in self._contest_problems(contest_id)}

    def resolve_problem(self, target):
        if OBJECT_ID.fullmatch(target):
            pid = object_id(target)
        else:
            url = urlsplit(target)
            if url.scheme != "https" or url.netloc != "cannjudge.cn":
                raise CannError("请使用 cannjudge.cn 的 HTTPS 题目链接或题目 ID", "invalid_target")
            parts = [unquote(part) for part in url.path.strip("/").split("/")]
            if any(not re.fullmatch(r"[\w-]{1,128}", part) for part in parts):
                raise CannError("题目链接路径无效", "invalid_target")
            if len(parts) > 2 and parts[-1] in {"editor", "ranking", "submit"}:
                parts.pop()
            if len(parts) == 2 and parts[0] == "problem":
                pid = object_id(parts[1])
            elif len(parts) == 3:
                group, contest, name = parts
                if group == "contest" and OBJECT_ID.fullmatch(contest):
                    cid = object_id(contest)
                else:
                    group_row = self.request("/api/groups/name/" + quote(group, safe=""))
                    if not isinstance(group_row, dict):
                        raise CannError("无法读取小组", "group_not_found")
                    gid = object_id(group_row.get("_id"))
                    rows = self.request("/api/contests/group/" + gid)
                    if not isinstance(rows, list):
                        raise CannError("无法读取小组赛事", "contest_list_invalid")
                    cid = object_id(select_row(rows, contest, ("name", "_id"), "赛事").get("_id"))
                pid = object_id(select_row(self._contest_problems(cid), name, ("name", "canonical_name", "_id", "ID"), "题目").get("_id"))
            else:
                raise CannError("请使用题目详情页链接", "invalid_target")
        info = self.request("/api/problems/" + pid)
        if not isinstance(info, dict) or object_id(info.get("_id")) != pid:
            raise CannError("无法读取题目信息", "problem_response_invalid")
        return info

    def template(self, problem):
        pid = object_id(problem["_id"])
        query = {"userId": self.whoami()["_id"]} if self.cookie else None
        data = self.request(f"/api/problems/{pid}/template", query=query)
        files = data.get("files") if isinstance(data, dict) else None
        if not isinstance(files, list) or not files:
            raise CannError("平台没有返回可用的工程模板", "template_unavailable")
        return files

    def submissions(self, *, limit=50, skip=0):
        uid = self.whoami()["_id"]
        return self.request(f"/api/submissions/user/{uid}", query={"withCount": 1, "skip": skip, "limit": limit,
                                                               "order": "desc", "strict": 1})

    def submit(self, payload):
        if payload.get("userId") != self.whoami()["_id"]:
            raise CannError("提交身份与本机登录不一致", "identity_mismatch", rejected=True)
        response = self.request("/api/submissions/submit", data=payload)
        try:
            return submission_id(response.get("submissionId") if isinstance(response, dict) else None)
        except CannError:
            raise CannError("接口未返回可识别的提交 ID，请查官方记录", "submission_unknown") from None

    def result(self, sid, *, wait=0, interval=5):
        sid = submission_id(sid)
        if not 0 <= wait <= 86400 or not 3 <= interval <= 120:
            raise CannError("等待时间须在 0 到 86400 秒内，查询间隔须在 3 到 120 秒内", "invalid_wait")
        deadline = time.monotonic() + wait
        while True:
            raw = self.request("/api/submissions/" + sid)
            if not isinstance(raw, dict):
                raise CannError("无法识别评测结果", "result_invalid")
            summary = summarize_result(raw, sid)
            if summary["finished"] or not wait:
                return summary
            if deadline - time.monotonic() < interval:
                return {**summary, "timed_out": True}
            time.sleep(interval)


def select_row(rows, name, keys, label):
    values = [row for row in rows if isinstance(row, dict) and
              any(str(row.get(key, "")).casefold() == name.casefold() for key in keys)]
    if len(values) != 1:
        raise CannError(f"找不到唯一的{label}", "ambiguous_target")
    return values[0]


def status_key(value):
    return "".join(char for char in str(value).lower() if char.isalnum())


def positive_time(value):
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) and number > 0 else None


def point_result(row, *, hidden=False, kind=None):
    status = row.get("testcase_status")
    hidden = hidden or row.get("hidden") is True or status_key(status) == "hidden"
    timed = not hidden and (kind or row.get("type")) != "functional" and status_key(status) in PASS
    point = {"testcase_id": row.get("testcase_id"), "status": "Hidden" if hidden else status,
             "time_us": positive_time(row.get("time")) if timed else None}
    if not hidden:
        point.update({field: row[field] for field in ("precision_ratio", "msg", "message") if field in row})
    return point


def summarize_result(raw, sid):
    sid = submission_id(raw.get("_id") or sid)
    rows = raw.get("result") or []
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise CannError("无法识别逐点评测结果", "result_invalid")
    return {"submission_id": sid, "display_id": raw.get("ID"), "url": f"{ORIGIN}/submission/{sid}",
            "status": raw.get("status"), "finished": status_key(raw.get("status")) in FINAL,
            "points": [point_result(row) for row in rows],
            **{field: raw[field] for field in ("score", "total_score", "create_time", "msg", "message") if field in raw}}


def ranking(client, problem, page, size):
    pid = object_id(problem["_id"])
    raw = client.request(f"/api/problems/{pid}/ranking", query={"page": page, "size": size})
    if not isinstance(raw, dict) or not isinstance(raw.get("rows"), list):
        raise CannError("无法读取平台榜单", "ranking_unavailable")
    rows = raw["rows"]
    cases = raw.get("testcases") or []
    hidden_ids = {str(result.get("testcase_id")) for row in rows for result in (row.get("result") or [])
                  if result.get("hidden") is True or status_key(result.get("testcase_status")) == "hidden"}
    metadata = []
    for index, case in enumerate(cases, 1):
        cid = str(case.get("_id") or case.get("id") or "")
        hidden = case.get("hidden") is True or cid in hidden_ids
        kind = case.get("type")
        metadata.append({"point": index, "testcase_id": cid, "hidden": hidden, "type": kind,
                         "tbest_us": positive_time(case.get("tbest")) if not hidden and kind != "functional" else None})
    users = []
    for row in rows:
        owner = row.get("submitter") or row.get("user") or {}
        team = row.get("team") or {}
        indexed = {str(value.get("testcase_id")): value for value in (row.get("result") or [])}
        times = [point_result(indexed.get(case["testcase_id"], {}), hidden=case["hidden"], kind=case["type"])["time_us"]
                 for case in metadata]
        users.append({"rank": row.get("rank"), "score": row.get("score"), "status": row.get("status"),
                      "name": team.get("name") or owner.get("nickname"), "submission_id": row.get("submission_id"),
                      "times_us": times})
    return {"problem_id": pid, "page": raw.get("current", page), "total": raw.get("total"),
            "testcases": metadata, "rows": users}


def safe_path(root, relative):
    if not isinstance(relative, str) or len(relative) > 512:
        raise CannError("模板包含无效文件路径", "unsafe_path")
    parts = relative.split("/")
    if any(part in {"", ".", ".."} or part.casefold() in {".git", ".svn", ".hg", PROJECT_FILE}
           or part.strip() != part or part.endswith(".") or PureWindowsPath(part).is_reserved()
           or any(ord(char) < 32 or char in '\\:<>"|?*' for char in part) for part in parts):
        raise CannError("模板或源码包含不安全的相对路径", "unsafe_path")
    root = root.resolve()
    path = root.joinpath(*parts)
    if path.resolve() != path or any(root.joinpath(*parts[:index]).is_symlink() for index in range(1, len(parts) + 1)):
        raise CannError("模板文件不能指向链接或工程目录以外", "unsafe_path")
    return path


def validated_template(client, problem, folder):
    files = []
    seen = set()
    for item in client.template(problem):
        if (not isinstance(item, dict) or not isinstance(item.get("content"), str)
                or type(item.get("editable")) is not bool):
            raise CannError("工程模板格式异常", "template_invalid")
        relative = item.get("path")
        dest = safe_path(folder, relative)
        if relative.casefold() in seen:
            raise CannError("工程模板中存在重复文件路径", "template_invalid")
        seen.add(relative.casefold())
        files.append((relative, dest, item["content"], item["editable"]))
    return files


def download_template(client, target, folder):
    folder = Path(folder).resolve()
    if folder.exists() and (not folder.is_dir() or any(folder.iterdir())):
        raise CannError("下载模板需要全新或空目录", "output_not_empty")
    problem = client.resolve_problem(target)
    planned = validated_template(client, problem, folder)
    folder.mkdir(parents=True, exist_ok=True)
    for _, dest, content, _ in planned:
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as stream:
            stream.write(content.encode("utf-8"))
    manifest = {"problem_id": object_id(problem["_id"])}
    with (folder / PROJECT_FILE).open("x", encoding="utf-8") as stream:
        json.dump(manifest, stream, indent=2)
    return {**manifest, "directory": str(folder), "editable": [relative for relative, _, _, editable in planned if editable]}


def read_source(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_SOURCE_BYTES + 1)
    if len(raw) > MAX_SOURCE_BYTES or b"\0" in raw:
        raise CannError("源码过大或包含 NUL 字节", "invalid_source")
    return raw.decode("utf-8-sig")


def normalized_text(value):
    return value.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")


def additional_sources(folder, known, kernel_mode):
    directories = [folder] if kernel_mode else [folder / name for name in ("op_host", "op_kernel", "op_api")]
    filename = re.compile(r"[\w][\w.-]*\.(?:asc|h)\Z" if kernel_mode else r"[\w][\w.-]*\.(?:cpp|h)\Z", re.ASCII)
    additions = []
    for directory in directories:
        if not directory.is_dir():
            continue
        if directory != folder:
            safe_path(folder, directory.relative_to(folder).as_posix())
        for path in sorted(directory.iterdir()):
            relative = path.relative_to(folder).as_posix()
            if not path.is_file() or not filename.fullmatch(path.name) or relative.casefold() in known:
                continue
            if len(path.name) > 128 or path.name.casefold() in {"judge.asc", "main.asc", "data_utils.h"}:
                raise CannError("存在平台不允许新增的源码文件", "invalid_extra_file")
            additions.append({"path": relative, "content": read_source(safe_path(folder, relative))})
    if len({item["path"].casefold() for item in additions}) != len(additions):
        raise CannError("新增源码文件名重复", "duplicate_extra_file")
    if len(additions) > 20:
        raise CannError("新增源码文件不能超过 20 个", "too_many_files")
    return additions


def prepare_project(client, folder, target):
    folder = Path(folder).resolve()
    if not folder.is_dir():
        raise CannError("工程目录不存在", "project_missing")
    binding = folder / PROJECT_FILE
    bound = object_id(json.loads(binding.read_bytes())["problem_id"]) if binding.is_file() else None
    if not target and not bound:
        raise CannError("请提供 --problem 题目链接或先下载模板", "target_required")
    problem = client.resolve_problem(target or bound)
    pid = object_id(problem["_id"])
    if bound and bound != pid:
        raise CannError("本地模板与目标题目不同", "problem_mismatch")
    planned = validated_template(client, problem, folder)
    files = []
    for relative, path, original, editable in planned:
        if editable:
            if not path.is_file():
                raise CannError(f"缺少可编辑文件 {relative}", "source_missing")
            files.append({"path": relative, "content": read_source(path)})
        elif path.exists() and normalized_text(read_source(path)) != normalized_text(original):
            raise CannError(f"只读模板文件已改动 {relative}", "readonly_changed")
    kernel_mode = problem.get("code_template") == "npu_kernel_dev"
    files += additional_sources(folder, {relative.casefold() for relative, _, _, _ in planned}, kernel_mode)
    if not files or not any(item["content"].strip() for item in files):
        raise CannError("工程没有可提交的源码", "empty_sources")
    if sum(len(item["content"].encode("utf-8")) for item in files) > MAX_SOURCE_BYTES:
        raise CannError("源码总大小超过本工具的 4 MiB 上限", "sources_too_large")
    payload = {"problemId": pid, "userId": client.whoami()["_id"], "files": files}
    if not kernel_mode:
        def find(predicate):
            return next((item["content"] for item in files if predicate(item["path"])), "")

        payload.update(
            tiling_h=find(lambda p: p == "tiling.h" or p.startswith("op_kernel/") and p.endswith("_tiling.h")),
            tiling_key_h=find(lambda p: p == "tiling_key.h" or p.startswith("op_kernel/") and
                              (Path(p).name.startswith("tiling_key_") or p.endswith("_tiling_key.h"))),
            host_cpp=find(lambda p: p == "host.cpp" or p.startswith("op_host/") and p.endswith(".cpp")),
            kernel_cpp=find(lambda p: p == "kernel.cpp" or p.startswith("op_kernel/") and p.endswith(".cpp")),
        )
    return problem, payload


def history_page(data):
    rows = data if isinstance(data, list) else data.get("list") if isinstance(data, dict) else None
    total = data.get("total") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise CannError("平台没有返回可核对的提交历史", "quota_unknown")
    if total is not None and (type(total) is not int or total < 0):
        raise CannError("提交历史的总条数无效", "quota_unknown")
    return rows, total


def parse_time(value):
    try:
        result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if result.tzinfo is None:
            raise ValueError("Submitted time requires a time zone")
    except (TypeError, ValueError):
        raise CannError("提交记录时间无效，无法核对额度", "quota_unknown") from None
    return result.astimezone(CST)


def row_context(row):
    problem = row.get("problem") if isinstance(row.get("problem"), dict) else {}
    contest = row.get("contest_id") or problem.get("contest_id")
    if isinstance(contest, dict):
        contest = contest.get("_id")
    return contest, row.get("problem_id") or problem.get("_id")


def quota_policy(client, problem):
    contest_id = (problem or {}).get("contest_id")
    if not contest_id:
        return "account", DEFAULT_DAILY_LIMIT, None, set()
    contest_id = object_id(contest_id)
    contest = client.contest(contest_id)
    limit = contest.get("effective_daily_limit")
    if type(limit) is not int or limit < 1:
        limit = contest.get("submission_daily_limit")
    if type(limit) is not int or limit < 1:
        limit = DEFAULT_DAILY_LIMIT
    scope = contest.get("submission_quota_ledger")
    if scope == "contest":
        return scope, limit, contest_id, client.contest_problem_ids(contest_id) | {problem["_id"]}
    return "open" if scope == "open" else "account", limit, contest_id, set()


def usage(client, store, problem=None):
    owner = client.whoami()["_id"]
    scope, limit, contest_id, relevant_ids = quota_policy(client, problem)
    offset = 0
    entries = {}
    current = None
    previous = None
    while offset <= 10000:
        page, total = history_page(client.submissions(limit=100, skip=offset))
        if current is None:
            current = client.clock().astimezone(CST)
        if not page:
            if total is not None and offset < total:
                raise CannError("提交历史分页缺失，无法核对额度", "quota_unknown")
            break
        for row in page:
            stamp = parse_time(row.get("create_time"))
            if previous is not None and stamp > previous:
                raise CannError("提交历史排序有变化，请重新核对额度", "quota_unknown")
            previous = stamp
            key = submission_id(row.get("_id") or row.get("ID"))
            entries[key] = (stamp, *row_context(row))
        offset += len(page)
        if previous.date() < current.date() or (total is not None and offset >= total):
            break
    else:
        raise CannError("历史记录超过可核对范围", "quota_unknown")

    unreconciled = 0
    for path in store.records_for(owner).glob("*.json"):
        entry = json.loads(path.read_bytes())
        if entry["state"] not in {"sending", "unknown", "submitted"}:
            continue
        known = entry.get("submission_id")
        if known in entries:
            continue
        stamp = parse_time(entry.get("updated_at") or entry["created_at"])
        entries[known or ("local:" + path.stem)] = (stamp, entry.get("contest_id"), entry["problem_id"])
        unreconciled += stamp.date() == current.date()

    open_cache = {}

    def counts(cid, pid):
        if scope == "contest":
            return cid == contest_id or (cid is None and (pid is None or pid in relevant_ids))
        if scope != "open" or cid is None or cid == contest_id:
            return True
        if cid not in open_cache:
            try:
                open_cache[cid] = client.contest(cid).get("submission_quota_ledger") != "contest"
            except CannError:
                open_cache[cid] = True
        return open_cache[cid]

    used = sum(stamp.date() == current.date() and counts(cid, pid) for stamp, cid, pid in entries.values())
    latest = max((stamp for stamp, _, _ in entries.values()), default=None)
    reset = datetime.combine(current.date() + timedelta(days=1), datetime.min.time(), CST)
    next_time = max(current, latest + timedelta(seconds=MIN_INTERVAL)) if latest else current
    if used >= limit:
        next_time = max(next_time, reset)
    retry = math.ceil((next_time - current).total_seconds())
    return {"scope": scope, "contest_id": contest_id, "timezone": "Asia/Shanghai", "daily_limit": limit,
            "used_today": used, "remaining_today": max(0, limit - used), "minimum_interval_seconds": MIN_INTERVAL,
            "latest_submission_at": latest.isoformat() if latest else None, "next_submit_at": next_time.isoformat(),
            "daily_reset_at": reset.isoformat(), "retry_after_seconds": retry, "ready": retry == 0,
            "local_unreconciled_today": unreconciled}


def payload_summary(payload):
    canonical = {**payload, "files": sorted(payload["files"], key=lambda item: item["path"])}
    content = json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {"problem_id": payload["problemId"], "sha256": hashlib.sha256(content).hexdigest(),
            "files": [{"path": item["path"], "bytes": len(item["content"].encode("utf-8"))} for item in payload["files"]]}


def record_path(store, owner, request_id):
    if (not isinstance(request_id, str) or not REQUEST_ID.fullmatch(request_id)
            or PureWindowsPath(request_id + ".json").is_reserved()):
        raise CannError("请求 ID 只能包含 1 到 128 个字母、数字、下划线或短横线", "invalid_request_id")
    return store.records_for(owner) / (request_id + ".json")


def submit_project(client, store, problem, payload, *, request_id=None):
    owner = client.whoami()["_id"]
    if payload["userId"] != owner or payload["problemId"] != problem["_id"]:
        raise CannError("提交身份或目标与已核对信息不一致", "submission_context_mismatch")
    summary = payload_summary(payload)
    key = request_id if request_id is not None else summary["sha256"]
    path = record_path(store, owner, key)
    with store.lock():
        if isinstance(client, Client) and client.account_id is not None:
            session = store.load_session()
            if (session["_id"], session["cookie"]) != (owner, client.cookie):
                raise CannError("会话在预检后已变化，请重新执行提交命令", "session_changed")
        if path.exists():
            old = json.loads(path.read_bytes())
            if old["sha256"] != summary["sha256"]:
                raise CannError("这个请求 ID 已用于另一份源码", "request_id_conflict")
            if old["state"] == "submitted":
                return {**old, "reused": True}
            if old["state"] != "rejected":
                raise CannError("此请求已有未确认的尝试，请先查官方提交历史", "submission_attempt_exists", {"request_id": key})
        quota = usage(client, store, problem)
        if not quota["ready"]:
            raise CannError("额度不足或仍在提交冷却期", "quota_blocked", quota)
        record = {**summary, "request_id": key, "state": "sending", "created_at": client.clock().isoformat(),
                  "contest_id": problem.get("contest_id")}
        write_private(path, record)
        try:
            sid = client.submit(payload)
        except CannError as error:
            record.update(state="rejected" if error.rejected else "unknown", updated_at=client.clock().isoformat(),
                          error=error.code)
            write_private(path, record)
            error.details = {**(error.details or {}), "request_id": key}
            raise
        record.update(state="submitted", submission_id=sid, url=f"{ORIGIN}/submission/{sid}",
                      updated_at=client.clock().isoformat())
        write_private(path, record)
        return record


def make_parser():
    parser = argparse.ArgumentParser(description="CANNJudge 单账号提交与评测查询。输出为 JSON。")
    commands = parser.add_subparsers(dest="command", required=True)
    auth = commands.add_parser("auth", help="管理本机唯一登录会话")
    auth_commands = auth.add_subparsers(dest="auth_command", required=True)
    login = auth_commands.add_parser("import", help="在本机终端隐藏输入本站登录 Cookie")
    login.add_argument("--user-id", type=int, help="自动识别失败时提供自己的数字账号 ID")
    auth_commands.add_parser("status", help="从平台验证本机登录状态")
    auth_commands.add_parser("logout", help="清除脚本的本机登录会话")

    commands.add_parser("info", help="查询题目信息").add_argument("problem")
    template = commands.add_parser("template", help="下载可编辑模板与只读工程文件")
    template.add_argument("problem")
    template.add_argument("--out", type=Path, required=True)
    quota = commands.add_parser("usage", help="查询本地提交额度预检和冷却")
    quota.add_argument("--problem", help="使用目标题目的赛事额度")
    send = commands.add_parser("submit", help="预检并提交本地源码")
    send.add_argument("directory", type=Path)
    send.add_argument("--problem", help="题目链接或 ID。已下载模板可自动识别")
    send.add_argument("--dry-run", action="store_true", help="校验、列出源码和额度，省略正式提交")
    send.add_argument("--request-id", help="重复执行时复用回执，默认使用本次源码摘要")
    send.add_argument("--wait", type=int, default=0, metavar="SECONDS")
    result = commands.add_parser("result", help="按提交 ID 查询逐点评测结果")
    result.add_argument("submission_id")
    result.add_argument("--wait", type=int, default=0, metavar="SECONDS")
    result.add_argument("--interval", type=int, default=5, metavar="SECONDS")
    record = commands.add_parser("receipt", help="离线查询一个本地提交请求的回执")
    record.add_argument("request_id")
    history = commands.add_parser("history", help="查询本账号的官方提交历史")
    history.add_argument("--limit", type=int, default=20)
    history.add_argument("--skip", type=int, default=0)
    board = commands.add_parser("ranking", help="读取题目榜单与平台公开的逐点时间")
    board.add_argument("problem")
    board.add_argument("--page", type=int, default=1)
    board.add_argument("--size", type=int, default=20)
    return parser


def run(args, store):
    if args.command == "auth" and args.auth_command == "logout":
        with store.lock():
            store.session_file.unlink(missing_ok=True)
        return {"authenticated": False}
    if args.command == "auth" and args.auth_command == "import":
        if not sys.stdin.isatty():
            raise CannError("请在自己的交互式终端导入登录状态", "terminal_required")
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                cookie = extract_cookie(getpass.getpass("粘贴自己的 CANNJudge Cookie（输入隐藏）："))
            except getpass.GetPassWarning:
                raise CannError("当前终端无法隐藏输入，请换成交互式终端", "terminal_required") from None
        user = Client(cookie, user_id=args.user_id).whoami()
        with store.lock():
            store.save_session(cookie, user)
        return {"authenticated": True, "saved": True}

    private = args.command in {"auth", "usage", "submit", "history", "receipt"}
    session = store.load_session(required=private)
    if args.command == "receipt":
        record = record_path(store, session["_id"], args.request_id)
        if not record.is_file():
            raise CannError("找不到该请求的本地回执", "receipt_missing")
        return json.loads(record.read_bytes())
    client = Client(session["cookie"], user_id=session["ID"], account_id=session["_id"]) if session else Client()
    if args.command == "auth":
        client.whoami()
        return {"authenticated": True}
    if args.command == "info":
        problem = client.resolve_problem(args.problem)
        fields = ("_id", "ID", "name", "title", "contest_id", "code_template", "cann_version", "soc_version", "desc")
        return {name: problem[name] for name in fields if name in problem}
    if args.command == "template":
        return download_template(client, args.problem, args.out)
    if args.command == "usage":
        return usage(client, store, client.resolve_problem(args.problem) if args.problem else None)
    if args.command == "submit":
        if not 0 <= args.wait <= 86400:
            raise CannError("等待时间须在 0 到 86400 秒内", "invalid_wait")
        problem, payload = prepare_project(client, args.directory, args.problem)
        if args.dry_run:
            return {"dry_run": True, **payload_summary(payload), "usage": usage(client, store, problem)}
        value = submit_project(client, store, problem, payload, request_id=args.request_id)
        if args.wait:
            try:
                value["evaluation"] = client.result(value["submission_id"], wait=args.wait)
            except CannError as error:
                value["evaluation_error"] = error.as_dict()
        return value
    if args.command == "result":
        return client.result(args.submission_id, wait=args.wait, interval=args.interval)
    if args.command == "ranking":
        if args.page < 1 or not 1 <= args.size <= 100:
            raise CannError("页码须从 1 起，页大小须在 1 到 100 内", "invalid_page")
        return ranking(client, client.resolve_problem(args.problem), args.page, args.size)
    if not 1 <= args.limit <= 100 or args.skip < 0:
        raise CannError("条数须在 1 到 100 内，偏移量不能为负", "invalid_page")
    rows, total = history_page(client.submissions(limit=args.limit, skip=args.skip))
    keys = ("_id", "ID", "problem_id", "contest_id", "status", "score", "create_time")
    return {"total": total, "list": [{key: row[key] for key in keys if key in row} for row in rows]}


def main(argv=None):
    args = make_parser().parse_args(argv)
    try:
        value = run(args, Store())
        error_code = 0
    except CannError as error:
        value = error.as_dict()
        error_code = 2
    except (OSError, KeyError, ValueError, TypeError, AttributeError, EOFError) as error:
        value = {"ok": False, "error": "invalid_data", "message": f"文件、输入或平台数据无法读取（{type(error).__name__}）"}
        error_code = 2
    except KeyboardInterrupt:
        value = {"ok": False, "error": "interrupted", "message": "操作已中止。如已发送提交，请查询回执与官方历史。"}
        error_code = 130
    print(json.dumps(value, ensure_ascii=False, indent=2))
    return error_code


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
