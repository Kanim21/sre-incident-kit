"""GitHub REST client for one job: open a Git revert as a **draft** pull request.

The client can read a repository, a branch head, a commit and file contents, and it
can write only: create a branch, put or delete a file on that branch, and open a
pull request with ``draft: true``. Every write is checked first. The branch must be
one the kit named (``sre-kit/...``), must not be the default branch, and must not be
protected. The client has no way to merge, approve, review, or push to the default
branch: those endpoints are absent and are refused if a path ever points at them.

The revert is built from file contents rather than by applying a patch. Each file
the commit touched goes back to its content in the commit's parent. The kit refuses
(and tells you to revert locally) when:

* the commit is a merge or has no parent;
* it renames a file;
* it touches more than ``MAX_FILES`` files;
* a file changed on the default branch after the commit, so restoring the parent
  version would drop newer work.

Demo mode and the tests use :func:`fixture_transport`: an in-process fake of these
endpoints, so nothing leaves the machine.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

import httpx

MAX_FILES = 20
BRANCH_PREFIX = "sre-kit/"
REPO = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
SHA = re.compile(r"^[0-9a-f]{7,40}$")
BRANCH = re.compile(r"^sre-kit/[A-Za-z0-9._/-]{1,100}$")
FORBIDDEN = re.compile(r"/(merge|merges|reviews|approve|protection)\b")


class GitHubError(Exception):
    """GitHub refused, was unreachable, or the revert can't be built safely."""


@dataclass
class FileChange:
    path: str
    action: str  # "restore" (put the parent's content) | "delete" (the commit added it)
    content_b64: str | None
    #: blob sha on the default branch now (needed to update or delete it), None if absent
    current_sha: str | None
    patch: str = ""


@dataclass
class RevertPlan:
    repo: str
    base: str
    base_sha: str
    branch: str
    sha: str
    parent: str
    message: str
    files: list[FileChange] = field(default_factory=list)

    @property
    def diff(self) -> str:
        return "\n".join(f"--- {f.path} ({'delete' if f.action == 'delete' else 'restore parent version'})\n"
                         + invert_patch(f.patch) for f in self.files)

    @property
    def diff_hash(self) -> str:
        raw = json.dumps([self.repo, self.base, self.base_sha, self.branch, self.sha,
                          [(f.path, f.action, f.content_b64, f.current_sha) for f in self.files]])
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return {"repo": self.repo, "base": self.base, "base_sha": self.base_sha, "branch": self.branch,
                "sha": self.sha, "parent": self.parent, "message": self.message, "diff": self.diff,
                "files": [f.__dict__ for f in self.files]}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> RevertPlan:
        return cls(repo=d["repo"], base=d["base"], base_sha=d["base_sha"], branch=d["branch"], sha=d["sha"],
                   parent=d["parent"], message=d["message"], files=[FileChange(**f) for f in d["files"]])


def invert_patch(patch: str) -> str:
    """Show a unified-diff hunk the other way round (for display: the revert is built from contents)."""
    out: list[str] = []
    minus: list[str] = []
    plus: list[str] = []

    def flush() -> None:
        out.extend(minus + plus)
        minus.clear()
        plus.clear()

    for line in patch.splitlines():
        if line.startswith("+"):
            minus.append("-" + line[1:])
        elif line.startswith("-"):
            plus.append("+" + line[1:])
        else:
            flush()
            m = re.match(r"^@@ -(\S+) \+(\S+) @@(.*)$", line)
            out.append(f"@@ -{m.group(2)} +{m.group(1)} @@{m.group(3)}" if m else line)
    flush()
    return "\n".join(out)


class GitHubClient:
    """The few GitHub calls a draft revert needs; nothing else is possible."""

    def __init__(self, base_url: str, *, token: str | None, timeout: float = 15.0,
                 transport: httpx.BaseTransport | None = None) -> None:
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                   "User-Agent": "sre-incident-kit"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.client = httpx.Client(base_url=base_url.rstrip("/"), headers=headers, timeout=timeout,
                                   transport=transport)

    # -- plumbing ---------------------------------------------------------------------------

    def _call(self, method: str, path: str, *, ok404: bool = False, **kw: Any) -> Any:
        if FORBIDDEN.search(path.split("?", 1)[0]):
            raise GitHubError(f"refusing {method} {path}: the kit never merges, approves or changes protection")
        try:
            resp = self.client.request(method, path, **kw)
        except httpx.HTTPError as exc:
            raise GitHubError(f"GitHub unreachable: {type(exc).__name__}") from exc
        if resp.status_code == 404 and ok404:
            return None
        if resp.status_code in (401, 403):
            raise GitHubError(f"GitHub refused the token (HTTP {resp.status_code})")
        if resp.status_code >= 400:
            msg = ""
            try:
                msg = str(resp.json().get("message", ""))[:200]
            except ValueError:
                pass
            raise GitHubError(f"GitHub returned HTTP {resp.status_code} for {method} {path.split('?', 1)[0]}"
                              + (f": {msg}" if msg else ""))
        try:
            return resp.json() if resp.content else {}
        except ValueError as exc:
            raise GitHubError("GitHub returned invalid JSON") from exc

    @staticmethod
    def _repo(repo: str) -> str:
        if not REPO.match(repo):
            raise GitHubError(f"not an owner/name repository: {repo!r}")
        return repo

    def _guard_branch(self, repo: str, branch: str, default: str) -> None:
        if not BRANCH.match(branch) or ".." in branch:
            raise GitHubError(f"refusing to write to {branch!r}: the kit writes only to sre-kit/ branches")
        if branch == default:
            raise GitHubError("refusing to write to the default branch")

    # -- reads ------------------------------------------------------------------------------

    def default_branch(self, repo: str) -> str:
        data = self._call("GET", f"/repos/{self._repo(repo)}")
        branch = data.get("default_branch") if isinstance(data, dict) else None
        if not branch:
            raise GitHubError(f"{repo} has no default branch")
        return str(branch)

    def branch_sha(self, repo: str, branch: str) -> str | None:
        data = self._call("GET", f"/repos/{self._repo(repo)}/git/ref/heads/{quote(branch, safe='/')}", ok404=True)
        return None if data is None else str(data["object"]["sha"])

    def commit(self, repo: str, sha: str) -> dict[str, Any]:
        if not SHA.match(sha):
            raise GitHubError(f"not a commit sha: {sha!r}")
        return self._call("GET", f"/repos/{self._repo(repo)}/commits/{sha}")

    def file_at(self, repo: str, path: str, ref: str) -> tuple[str, str] | None:
        """``(base64 content, blob sha)`` of ``path`` at ``ref``, or None when it doesn't exist there."""
        data = self._call("GET", f"/repos/{self._repo(repo)}/contents/{quote(path)}", params={"ref": ref}, ok404=True)
        if data is None:
            return None
        if not isinstance(data, dict) or data.get("type") != "file":
            raise GitHubError(f"{path} isn't a file")
        return "".join(str(data.get("content", "")).split()), str(data["sha"])

    # -- writes (only to a kit-named branch) ------------------------------------------------

    def create_branch(self, repo: str, branch: str, sha: str, *, default: str) -> None:
        self._guard_branch(repo, branch, default)
        self._call("POST", f"/repos/{self._repo(repo)}/git/refs", json={"ref": f"refs/heads/{branch}", "sha": sha})

    def put_file(self, repo: str, path: str, *, content_b64: str, message: str, branch: str, default: str,
                 current_sha: str | None) -> None:
        self._guard_branch(repo, branch, default)
        body: dict[str, Any] = {"message": message, "content": content_b64, "branch": branch}
        if current_sha:
            body["sha"] = current_sha
        self._call("PUT", f"/repos/{self._repo(repo)}/contents/{quote(path)}", json=body)

    def delete_file(self, repo: str, path: str, *, message: str, branch: str, default: str, current_sha: str) -> None:
        self._guard_branch(repo, branch, default)
        self._call("DELETE", f"/repos/{self._repo(repo)}/contents/{quote(path)}",
                   json={"message": message, "sha": current_sha, "branch": branch})

    def open_draft_pr(self, repo: str, *, title: str, body: str, head: str, base: str) -> str:
        self._guard_branch(repo, head, base)
        data = self._call("POST", f"/repos/{self._repo(repo)}/pulls",
                          json={"title": title, "body": body, "head": head, "base": base, "draft": True})
        if not data.get("draft", False):
            raise GitHubError("GitHub opened the pull request but not as a draft; mark it draft by hand")
        return str(data.get("html_url") or data.get("url"))

    # -- the revert -------------------------------------------------------------------------

    def prepare_revert(self, repo: str, sha: str, *, change_id: str) -> RevertPlan:
        """Work out the revert without writing anything."""
        base = self.default_branch(repo)
        base_sha = self.branch_sha(repo, base)
        if base_sha is None:
            raise GitHubError(f"default branch {base} not found")
        commit = self.commit(repo, sha)
        full = str(commit["sha"])
        parents = commit.get("parents") or []
        if len(parents) != 1:
            raise GitHubError("a merge commit or a root commit can't be reverted here; revert it locally")
        parent = str(parents[0]["sha"])
        files = commit.get("files") or []
        if not files:
            raise GitHubError("the commit changes no files")
        if len(files) > MAX_FILES:
            raise GitHubError(f"the commit touches {len(files)} files (more than {MAX_FILES}); revert it locally")
        plan_files: list[FileChange] = []
        for f in files:
            path, status = str(f["filename"]), str(f.get("status"))
            if status in ("renamed", "copied") or f.get("previous_filename"):
                raise GitHubError(f"the commit renames {path}; revert it locally")
            now = self.file_at(repo, path, base_sha)
            at_commit = None if status == "removed" else self.file_at(repo, path, full)
            if (now and now[1]) != (at_commit and at_commit[1]):
                raise GitHubError(f"{path} changed on {base} after {full[:7]}; restoring the old version would "
                                  "drop that work. Revert it locally.")
            if status == "added":
                plan_files.append(FileChange(path, "delete", None, now[1] if now else None, str(f.get("patch", ""))))
            else:
                old = self.file_at(repo, path, parent)
                if old is None:
                    raise GitHubError(f"{path} isn't in the parent commit")
                plan_files.append(FileChange(path, "restore", old[0], now[1] if now else None, str(f.get("patch", ""))))
        branch = None
        for n in range(1, 6):
            name = f"{BRANCH_PREFIX}revert-{full[:7]}" + (f"-{n}" if n > 1 else "")
            if name != base and self.branch_sha(repo, name) is None:
                branch = name
                break
        if branch is None:
            raise GitHubError("revert branches for this commit already exist; delete old ones first")
        subject = str((commit.get("commit") or {}).get("message", "")).splitlines()[0:1]
        message = f"Revert {full[:7]} ({change_id})" + (f"\n\nReverts: {subject[0][:100]}" if subject else "")
        return RevertPlan(repo=repo, base=base, base_sha=base_sha, branch=branch, sha=full, parent=parent,
                          message=message, files=plan_files)

    def open_revert(self, plan: RevertPlan, *, body: str) -> str:
        """Create the branch, commit the restored files to it, open a draft PR. Returns its URL."""
        head = self.branch_sha(plan.repo, plan.base)
        if head != plan.base_sha:
            raise GitHubError(f"{plan.base} moved since the preview; prepare the revert again")
        self.create_branch(plan.repo, plan.branch, plan.base_sha, default=plan.base)
        for f in plan.files:
            if f.action == "delete":
                if f.current_sha:
                    self.delete_file(plan.repo, f.path, message=plan.message, branch=plan.branch, default=plan.base,
                                     current_sha=f.current_sha)
            else:
                self.put_file(plan.repo, f.path, content_b64=f.content_b64 or "", message=plan.message,
                              branch=plan.branch, default=plan.base, current_sha=f.current_sha)
        return self.open_draft_pr(plan.repo, title=plan.message.splitlines()[0], body=body, head=plan.branch,
                                  base=plan.base)


# --- in-process fake (demo mode and tests) ----------------------------------------------------

def fixture_transport(data: dict[str, Any], *, log: list[tuple[str, str]] | None = None,
                      hook: Callable[[httpx.Request], httpx.Response | None] | None = None) -> httpx.MockTransport:
    """A fake of the endpoints above over ``data`` (``{"repos": {...}}``). Writes change only ``data``.

    ``log`` receives every ``(method, path)``. ``hook`` can answer a request first (to inject failures).
    """
    repos = data["repos"]

    def answer(request: httpx.Request) -> httpx.Response:
        if log is not None:
            log.append((request.method, request.url.path))
        if hook is not None:
            got = hook(request)
            if got is not None:
                return got
        parts = request.url.path.strip("/").split("/")
        if parts[0] != "repos" or len(parts) < 3:
            return httpx.Response(404, json={"message": "Not Found"})
        name = f"{parts[1]}/{parts[2]}"
        repo = repos.get(name)
        if repo is None:
            return httpx.Response(404, json={"message": "Not Found"})
        rest = parts[3:]
        body = json.loads(request.content) if request.content else {}
        m = request.method
        if not rest and m == "GET":
            return httpx.Response(200, json={"full_name": name, "default_branch": repo["default_branch"]})
        if rest[:3] == ["git", "ref", "heads"] and m == "GET":
            sha = repo["branches"].get("/".join(rest[3:]))
            return httpx.Response(200, json={"object": {"sha": sha}}) if sha else httpx.Response(404, json={})
        if rest == ["git", "refs"] and m == "POST":
            branch = body["ref"].removeprefix("refs/heads/")
            if branch in repo["branches"]:
                return httpx.Response(422, json={"message": "Reference already exists"})
            repo["branches"][branch] = body["sha"]
            repo["files"].setdefault(branch, dict(repo["files"].get(body["sha"], {})))
            return httpx.Response(201, json={"ref": body["ref"]})
        if rest[:1] == ["commits"] and m == "GET":
            commit = repo["commits"].get(rest[1]) or next(
                (c for k, c in repo["commits"].items() if k.startswith(rest[1])), None)
            return httpx.Response(200, json=commit) if commit else httpx.Response(404, json={})
        if rest[:1] == ["contents"]:
            path = "/".join(rest[1:])
            if m == "GET":
                ref = request.url.params.get("ref", repo["default_branch"])
                ref = repo["branches"].get(ref, ref)
                tree = repo["files"].get(ref) or next((t for k, t in repo["files"].items() if k.startswith(ref)), {})
                text = tree.get(path)
                if text is None:
                    return httpx.Response(404, json={})
                return httpx.Response(200, json={"type": "file", "content": base64.b64encode(text.encode()).decode(),
                                                 "sha": hashlib.sha1(text.encode()).hexdigest()})
            tree = repo["files"].setdefault(body["branch"], {})
            if m == "PUT":
                tree[path] = base64.b64decode(body["content"]).decode()
                return httpx.Response(200, json={"content": {"path": path}})
            if m == "DELETE":
                tree.pop(path, None)
                return httpx.Response(200, json={})
        if rest == ["pulls"] and m == "POST":
            repo.setdefault("pulls", []).append(body)
            number = len(repo["pulls"])
            return httpx.Response(201, json={"number": number, "draft": bool(body.get("draft")),
                                             "html_url": f"https://github.com/{name}/pull/{number}"})
        return httpx.Response(404, json={"message": "Not Found"})

    return httpx.MockTransport(answer)
