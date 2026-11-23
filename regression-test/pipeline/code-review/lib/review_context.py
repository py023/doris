# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

"""The review target, its private checkout, and every review input written for Codex."""

import json
import logging
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from process import RECOVERABLE, boolean, redact, require, require_full_sha, sh, step, write_json
from submit_review import OUTPUT_FILE

SKILL_PATH = ".claude/skills/code-review/SKILL.md"
# Release branches that may predate the review skill; it is then read from the trusted revision.
SKILL_FALLBACK_BRANCHES = {"branch-4.2", "branch-4.1", "branch-4.0", "branch-3.1", "branch-3.0", "branch-2.1"}
GUIDE_REFERENCE = re.compile(r"`([^`\n]+/AGENTS\.md)`")
BLOCKING_PREFIX = re.compile(r"^\s*(?:\*\*)?\[P[01]\]")
DIFF_CONFIG = ("-c", "core.quotePath=false", "-c", "diff.algorithm=myers",
               "-c", "diff.context=3", "-c", "diff.noprefix=false")
READ_SKILL = "Before reviewing code, read and follow `{path}`. Pass this exact path to every review subagent.\n"
FALLBACK_NOTE = (
    "The workflow supplied missing guidance from {revision}. Existing checkout guides and branch code take "
    "precedence. Use fallback guides as checklists; verify rules against this branch and do not assume newer "
    "layouts or features exist. Source-code paths are relative to the repository root.\n")


@dataclass(frozen=True)
class Target:
    number: int
    head: str
    base: str
    base_ref: str = ""
    focus: str = ""
    manage_status: bool = True

    @classmethod
    def resolve(cls, event, github):
        """A dispatch names its head/base; a /review comment reviews the live PR."""
        live = github.pull(event.pr_number)
        base_ref = live["base"]["ref"]
        require(bool(base_ref), "PR base ref is empty")
        if event.name == "workflow_dispatch":
            head, base = event.inputs["head_sha"], event.inputs["base_sha"]
            manage_status = boolean(event.inputs.get("manage_status", True))
        else:
            head, base, manage_status = live["head"]["sha"], live["base"]["sha"], True
        require_full_sha("head", head)
        require_full_sha("base", base)
        if manage_status:
            require(live["state"] == "open", "Refusing to update status for a closed PR")
            require(head == live["head"]["sha"], "Refusing to update status for a PR/head mismatch")
        return cls(event.pr_number, head, base, base_ref, event.focus, manage_status)


def candidate_agents(changed):
    """Candidate AGENTS.md paths from the repository root to every changed file, root first."""
    candidates = {"AGENTS.md": None}
    for name in changed:
        for parent in reversed(PurePosixPath(name).parents):
            if str(parent) != ".":
                candidates[f"{parent}/AGENTS.md"] = None
    return list(candidates)


def required_agents(root, changed):
    """AGENTS.md files on the path from the repository root to every changed file, root first."""
    return [name for name in candidate_agents(changed) if (root / name).is_file()]


class ReviewContext:
    """The private PR checkout and the context directory that Codex reads inside it."""

    def __init__(self, options, github, target, workspace):
        self.options, self.github, self.target = options, github, target
        self.root = workspace.path / "pr"
        self.dir = None

    def git(self, *args, capture=True):
        return sh("git", *args, cwd=self.root, timeout=self.options.command_timeout, capture=capture).stdout

    def write(self, name, text):
        (self.dir / name).write_text(text)

    def checkout(self):
        sh("git", "clone", "--filter=blob:none", "--no-checkout", "--no-tags", "--",
           self.options.repository_url, str(self.root), timeout=self.options.command_timeout)
        self.git("fetch", "--no-tags", "origin", self.target.head, self.target.base, capture=False)
        self.git("checkout", "--detach", self.target.head, capture=False)

    def prepare(self):
        self.dir = Path(tempfile.mkdtemp(prefix=".code-review.", dir=self.root))
        (self.dir / "subagents").mkdir(exist_ok=True)
        with step("Fetch existing PR review threads", self.options.threads_timeout):
            self.write_threads()
        with step("Prepare authoritative PR context and review prompt", self.options.context_timeout):
            self.write("review_focus.txt", self.target.focus + "\n" if self.target.focus.strip()
                       else "No additional user-provided review focus.\n")
            changed, agents = self.write_diff()
            skill, agents = self.review_skill(self.target.base_ref, changed, agents)
            self.write("required_agents.txt", "".join(path + "\n" for path in agents))
            guides = "".join(f"- {path}\n" for path in agents) or "- No AGENTS.md files found.\n"
            self.write_prompt(guides, skill)

    def write_threads(self):
        """Existing inline threads are auxiliary context: a failure to load them is reported, not fatal."""
        try:
            comments = self.github.api(f"pulls/{self.target.number}/comments?per_page=100", pages=True)
            comments.sort(key=lambda item: (item.get("in_reply_to_id") or item["id"], item["id"]))
            self.write("pr_review_comments.json", json.dumps(comments))
            threads = {}
            for comment in comments:
                threads.setdefault(comment.get("in_reply_to_id") or comment["id"], []).append(comment)

            def thread_sort_key(items):
                root = items[0]
                is_blocking = (root.get("in_reply_to_id") is None
                               and BLOCKING_PREFIX.match(root.get("body") or "") is not None)
                return (is_blocking, root.get("created_at", ""))

            limit, sections = self.options.context_body_chars, []
            for thread in sorted(threads.values(), key=thread_sort_key, reverse=True)[:self.options.context_threads]:
                root = thread[0]
                line = root.get("line") or root.get("original_line") or "n/a"
                root_id = (str(root["id"]) if root.get("in_reply_to_id") is None
                           else "n/a (root comment deleted; cannot be referenced in existing_blocking_comment_ids)")
                lines = [f"### {root.get('path', '(unknown path)')}:{line}",
                         f"Root comment ID: {root_id}",
                         f"URL: {root.get('html_url', '')}",
                         "Comments:"]
                for comment in thread:
                    body = comment.get("body") or ""
                    body = body[:limit] + "...(truncated)" if len(body) > limit else body
                    kind = "reply" if comment.get("in_reply_to_id") else "original comment"
                    lines.append(f"- {(comment.get('user') or {}).get('login', 'unknown')} "
                                 f"at {comment.get('created_at', '')} ({kind}):")
                    lines.extend("    " + line for line in body.splitlines())
                sections.append("\n".join(lines))
            text = "\n\n".join(sections) or "No existing inline review comments or replies were found for this PR."
        except RECOVERABLE as error:
            logging.warning("Could not load existing review threads (%s)", type(error).__name__)
            details = redact(getattr(error, "stderr", None) or str(error))
            self.write("pr_review_comments.json", "[]\n")
            self.write("pr_review_comments_error.log", details + "\n")
            text = ("Existing PR review threads could not be fetched or formatted for this run.\n\n"
                    "Proceed with the automated review without this auxiliary context.\n\n\n"
                    "Fetch/format error details:\n" + "\n".join("    " + line for line in details.splitlines()))
        self.write("pr_review_threads.md", text + "\n")

    def write_diff(self):
        """Write the authoritative diff and return changed paths plus checkout AGENTS.md paths."""
        head, base = self.target.head, self.target.base
        require(self.git("rev-parse", "HEAD").strip() == head, "Checkout does not match the requested review head")
        if self.target.manage_status:
            self.github.require_target(self.target.number, head, self.target.base_ref)
        require(self.git("rev-parse", "--is-shallow-repository").strip() == "false",
                "Full commit history is required for the authoritative PR diff")
        changed = self.git(*DIFF_CONFIG, "diff", "--name-only", "--no-ext-diff", f"{base}...{head}")
        self.write("pr_changed_files.txt", changed)
        self.write("pr.diff", self.git(*DIFF_CONFIG, "diff", "--no-ext-diff", "--no-color", f"{base}...{head}"))
        changed_lines = changed.splitlines()
        return changed_lines, required_agents(self.root, changed_lines)

    def _ensure_trusted_revision(self, revision):
        require_full_sha("trusted revision", revision)
        if sh("git", "cat-file", "-e", f"{revision}^{{commit}}", cwd=self.root, capture=True, check=False).returncode:
            self.git("fetch", "--no-tags", "origin", revision, capture=False)

    def _has_trusted_blob(self, revision, name):
        return sh("git", "cat-file", "-e", f"{revision}:{name}", cwd=self.root, capture=True,
                  check=False).returncode == 0

    def review_skill(self, branch, changed, agents):
        """The instruction naming the review skill; old release branches get missing guidance from trusted_revision."""
        if branch not in SKILL_FALLBACK_BRANCHES:
            return "Before reviewing code, read and strictly follow the code review skill in this repository.\n", agents
        if (self.root / SKILL_PATH).is_file():
            return READ_SKILL.format(path=SKILL_PATH), agents
        revision = self.options.trusted_revision
        self._ensure_trusted_revision(revision)
        bundle, sources = self.dir / "review-guidance", {}

        def trusted(name):
            target = bundle / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(self.git("show", f"{revision}:{name}"))
            return target

        def guide(match):
            name = match[1]
            if "..." in PurePosixPath(name).parts:  # A placeholder such as `.../AGENTS.md`.
                return match[0]
            require(not PurePosixPath(name).is_absolute() and ".." not in PurePosixPath(name).parts,
                    "Guide path escapes the repository")
            if name not in sources:
                local = self.root / name
                if local.is_file():
                    require(local.resolve().is_relative_to(self.root), "Guide path escapes the repository")
                else:
                    local = trusted(name)
                sources[name] = local.relative_to(self.root).as_posix()
            return f"`{sources[name]}`"

        skill = trusted(SKILL_PATH)
        skill.write_text(GUIDE_REFERENCE.sub(guide, skill.read_text()))
        resolved_agents = []
        for name in candidate_agents(changed):
            local = self.root / name
            if local.is_file():
                resolved_agents.append(name)
            elif self._has_trusted_blob(revision, name):
                fallback_path = trusted(name).relative_to(self.root).as_posix()
                sources.setdefault(name, fallback_path)
                resolved_agents.append(fallback_path)
        path = skill.relative_to(self.root).as_posix()
        write_json(self.dir / "review_guidance_sources.json",
                   dict(base_ref=branch, trusted_ref=revision, skill=path, guides=sources))
        return READ_SKILL.format(path=path) + FALLBACK_NOTE.format(revision=revision), resolved_agents

    def write_prompt(self, guides, skill):
        templates, relative = self.options.templates, self.dir.relative_to(self.root).as_posix()
        replacements = {
            "PLACEHOLDER_REPO": self.github.repository,
            "PLACEHOLDER_PR_NUMBER": str(self.target.number),
            "PLACEHOLDER_HEAD_SHA": self.target.head,
            "PLACEHOLDER_BASE_SHA": self.target.base,
            "PLACEHOLDER_CONTEXT_DIR": relative,
            "PLACEHOLDER_SUBAGENTS_DIR": f"{relative}/subagents",
            "PLACEHOLDER_OUTPUT_FILE": f"{relative}/{OUTPUT_FILE}",
            "PLACEHOLDER_REQUIRED_AGENTS_BLOCK": guides,
            "PLACEHOLDER_REVIEW_SKILL_BLOCK": skill,
        }
        pattern = re.compile("|".join(re.escape(key) for key in replacements))
        prompt = pattern.sub(lambda match: replacements[match[0]], (templates / "review.txt").read_text())
        self.write("review_prompt.txt", prompt)
        self.write("subagent_review_findings.md", (templates / "ledger.txt").read_text())
        self.write("codex_goal_prompt.txt",
                   "You are performing automated code review in a CI worker, already in Codex goal mode. "
                   f"Before inspecting any code, read {relative}/review_prompt.txt verbatim as the complete "
                   "instruction set. Follow its review cycles and exit criteria, and reconfirm them at the end of "
                   "each cycle.\n")
