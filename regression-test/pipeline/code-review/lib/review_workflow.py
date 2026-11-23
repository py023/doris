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

"""Review execution, recovery, verdict handling and finalization."""

import itertools
import json
import logging
import re
import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from process import RECOVERABLE, append_jsonl, log_failure, read_jsonl, redact, require, step, supervise, write_json
from review_context import ReviewContext, Target
from review_github_api import GitHub, ReviewSuperseded
from submit_review import OUTPUT_FILE, REJECTION_FILE, RESULT_FILE, RUN_FILE, SUBMISSION_FILE, Delivery

CAPACITY_MESSAGE = 'Selected model is at capacity. Please try a different model.'
CAPACITY_RETRIES = 6
CAPACITY_BACKOFF_SECONDS = 300
SUBMISSION_FIX_RETRIES = 2
HEAD_CHECK_SECONDS = 60
GITHUB_TIMEOUT = 30
# Exit statuses of a killed or timed-out child: timeout(1), SIGINT, SIGKILL and SIGTERM.
INTERRUPTED_STATUSES = {124, 130, 137, 143}
AUTH_FAILURES = {
    'refresh_token_reused': 'Your access token could not be refreshed because your refresh token was already used.',
    'refresh_token_invalidated': 'Your session has ended. Please log in again.',
}
# Codex renders the reset time in the worker's local time zone, adding the date when it is not today.
USAGE_LIMIT_RETRY = re.compile(
    r'[Tt]ry again at ((?:[A-Za-z]{3} \d{1,2}(?:st|nd|rd|th)?, \d{4} )?\d{1,2}:\d{2} (?:AM|PM))')
RESUME_INSTRUCTIONS = (
    "\n\nRecover from a capacity error in this SAME review session. Continue unfinished work using the existing "
    "conversation and subagent ledger; preserve completed findings and the three-round limit. "
    "The previous process exited, so recover child work by recorded IDs and subagent files; replace only "
    "unrecoverable work. Complete the goal only after writing the final verified JSON to the declared output file.")
FIX_SUBMISSION_INSTRUCTIONS = (
    "The CI controller could not submit your final review JSON at {output_file}. Nothing was posted to GitHub.\n\n"
    "Validation / GitHub API error:\n{error}\n\n"
    "Fix {output_file} so that it satisfies the exact JSON schema and anchors every inline comment to a valid line "
    "inside a hunk of pr.diff (with normalized repo-relative paths and valid existing_blocking_comment_ids). "
    "Do not edit repository source files. Mark the goal complete once {output_file} is fixed.")


@dataclass(frozen=True)
class Failure:
    message: str
    invalid_auth: str = ''
    retry_after: int | None = None


def is_capacity_failure(failure):
    return failure is not None and CAPACITY_MESSAGE.casefold() in failure.message.casefold()


def retry_after(reason, now, backoff):
    """The epoch after which a usage-limited account may be used again."""
    match = USAGE_LIMIT_RETRY.search(reason)
    if match:
        value = re.sub(r'(\d)(?:st|nd|rd|th),', r'\1,', match[1])
        try:
            if ',' in value:
                parsed = datetime.strptime(value, '%b %d, %Y %I:%M %p').astimezone()
            else:
                clock = datetime.strptime(value, '%I:%M %p')
                parsed = datetime.fromtimestamp(now).astimezone().replace(
                    hour=clock.hour, minute=clock.minute, second=0, microsecond=0)
            if parsed.timestamp() > now:
                return int(parsed.timestamp())
        except ValueError:
            pass
    return int(now + backoff)


def invalid_auth(reason, events, stderr):
    codes = {(event.get('error') or {}).get('code') or event.get('code')
             for event in events if event.get('type') in {'turn.failed', 'error'}}
    for code, message in AUTH_FAILURES.items():
        if (message.casefold() in reason.casefold() or reason == code or code in codes
                or re.search(r'"code"\s*:\s*"' + re.escape(code) + r'"', stderr)
                or re.search(r'ERROR codex_login::auth(?:::manager)?: Failed to refresh token '
                             r'.*error_code: Some\("' + re.escape(code) + r'"\)', stderr)):
            return code
    return ''


def _event_error_message(event):
    payload = event.get('error')
    if isinstance(payload, dict) and payload.get('message'):
        return payload['message']
    return event.get('message') or ''


def interpret(events, stderr, status, *, now, usage_limit_backoff):
    """None when the attempt completed its turn, else the Failure that ended it."""
    last_start = max((i for i, e in enumerate(events) if e.get('type') == 'turn.started'), default=0)
    tail = events[last_start:]
    completed_idx = max((i for i, e in enumerate(tail) if e.get('type') == 'turn.completed'), default=-1)
    failed_idx = max((i for i, e in enumerate(tail) if e.get('type') == 'turn.failed'), default=-1)

    if completed_idx >= 0 and failed_idx < completed_idx:
        if status == 0:
            return None
        reason = f'Codex exited with status {status} after turn.completed'
        error_messages = [reason]
    else:
        error_messages = [_event_error_message(e) for e in reversed(tail)
                          if e.get('type') in {'turn.failed', 'error'} and _event_error_message(e)]
        if error_messages:
            reason = error_messages[0]
        elif failed_idx >= 0:
            reason = f'Codex reported turn.failed (exit status {status})'
            error_messages = [reason]
        elif any(e.get('type') == 'error' for e in tail):
            reason = f'Codex reported error (exit status {status})'
            error_messages = [reason]
        elif status == 0:
            reason = 'Codex exited with status 0 without a terminal turn event; review is incomplete'
            error_messages = [reason]
        else:
            reason = next((line for line in reversed(stderr.splitlines()) if line.strip()),
                          f'Codex exited with status {status}')
            error_messages = [reason]

    combined = '\n'.join(error_messages)
    # Prefer the specific usage-limit or capacity message if a generic turn.failed followed it.
    if CAPACITY_MESSAGE.casefold() in combined.casefold():
        reason = next((msg for msg in error_messages if CAPACITY_MESSAGE.casefold() in msg.casefold()), reason)
    limited = "you've hit your usage limit" in combined.casefold()
    if limited:
        reason = next((msg for msg in error_messages if "you've hit your usage limit" in msg.casefold()), reason)
    return Failure(reason, invalid_auth(combined, events, stderr),
                   retry_after(combined, now, usage_limit_backoff) if limited else None)


def session_id(events, *, allow_missing=False):
    ids = [event['thread_id'] for event in events if event.get('type') == 'thread.started']
    if allow_missing and not ids:
        return None
    require(len(ids) == 1, 'Expected exactly one main thread.started event')
    require(str(uuid.UUID(ids[0])) == ids[0], 'Main session ID is not a canonical UUID')
    return ids[0]


def require_rollout(home, thread, cwd):
    for path in (home / 'sessions').rglob(f'*{thread}.jsonl'):
        with path.open() as handle:
            meta = json.loads(handle.readline())
        payload = meta['payload']
        if (meta['type'] == 'session_meta' and payload['id'] == thread
                and Path(payload['cwd']).resolve() == cwd.resolve()):
            return
    raise ValueError('Main session rollout is missing; refusing to start a new review')


class ReviewRun:
    """One Codex goal session: run it, recover from capacity/4xx errors, and deliver the verified review."""

    def __init__(self, options, target, context, codex_env, github_env, reaper, *,
                 baseline_review_ids=None, deadline=None):
        self.options, self.target, self.context = options, target, context
        self.codex_env, self.github_env, self.reaper = codex_env, github_env, reaper
        self.dir, self.events = context.dir, context.dir / 'codex-events.jsonl'
        self.deadline = (deadline if deadline is not None
                         else time.monotonic() + options.review_timeout - options.cleanup_reserve)
        self.github = GitHub(options.repository, env=github_env, timeout=GITHUB_TIMEOUT, deadline=self.deadline)
        self.run = dict(repository=options.repository, pr_number=str(target.number), head_sha=target.head,
                        base_sha=target.base, base_ref=target.base_ref, manage_status=target.manage_status,
                        started_at=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                        token=str(uuid.uuid4()), deadline=self.deadline, review_author=options.review_author,
                        baseline_review_ids=list(baseline_review_ids) if baseline_review_ids is not None else None)
        self.delivery = Delivery(self.dir, self.run, self.github)
        self.next_head_check = 0

    def remaining(self):
        seconds = self.deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError('Review shared time budget exhausted')
        return seconds

    def log_event(self, event):
        append_jsonl(self.events, {**event, '_received_ns': time.time_ns()})

    def receive(self, line):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            return  # A cancelled attempt can end mid-line; its raw attempt file keeps the text.
        if isinstance(event, dict):
            self.log_event(event)

    def fail(self, failure):
        logging.error('%s', failure.message)
        self.log_event({'type': 'turn.failed', 'source': 'review-resume-runner', 'error': {'message': failure.message}})
        return None, failure

    def check_head(self, *, force=False, github=None):
        """Stop early when the PR closed, moved head, or retargeted; an unavailable API is not evidence."""
        if not self.target.manage_status:
            return
        if not force and time.monotonic() < self.next_head_check:
            return
        self.next_head_check = time.monotonic() + HEAD_CHECK_SECONDS
        client = github or self.github
        try:
            client.require_target(self.target.number, self.target.head, self.target.base_ref)
        except RECOVERABLE as error:
            logging.warning('PR head check unavailable (%s); keeping current review', type(error).__name__)

    def wait(self, seconds):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self.check_head()
            now = time.monotonic()
            time.sleep(max(0, min(deadline - now, self.remaining(), self.next_head_check - now)))

    def require_resumable(self):
        """Before a new Codex invocation, refuse a moved PR or a head another run already reviewed."""
        self.delivery.require_target()
        if any(self.delivery.is_concurrent_review(review) for review in self.delivery.reviews()):
            raise ReviewSuperseded('Another review run submitted a review for this head; refusing to resume')

    def _record_verified(self, result):
        write_json(self.dir / RESULT_FILE, result)
        self.log_event({'type': 'review.completed', **result})
        logging.info('Verified final review: %s', result)
        return result, None

    def _verify_existing_delivery(self, *, recovered_after_capacity=False):
        """If a submission or rejection was already recorded, honor it instead of reporting a spurious failure."""
        if (self.dir / SUBMISSION_FILE).exists():
            result = {**self.delivery.verify(submit=False), 'recovered_after_capacity': recovered_after_capacity}
            return self._record_verified(result)
        if (self.dir / REJECTION_FILE).exists():
            raise ReviewSuperseded(json.loads((self.dir / REJECTION_FILE).read_text())['reason'])
        return None

    def _submit_output(self, *, recovered_after_capacity=False):
        output_path = self.dir / OUTPUT_FILE
        if not output_path.is_file():
            raise FileNotFoundError(f'Codex did not write the final review output file {output_path.name}')
        submission = json.loads(output_path.read_text())
        result = {**self.delivery.verify(submission, submit=True),
                  'recovered_after_capacity': recovered_after_capacity}
        return self._record_verified(result)

    def attempt(self, number, model, thread, *, extra_prompt=None):
        """Run one Codex invocation; return its exit status, its events and its Failure (None on success)."""
        attempts = self.dir / 'codex-attempts'
        attempts.mkdir(exist_ok=True)
        events, stderr, output = (attempts / f'{number}{suffix}' for suffix in ('.jsonl', '.stderr.log', '.final.txt'))
        final = self.dir / 'codex-final-message.txt'
        final.write_text('')
        prompt = (self.dir / 'codex_goal_prompt.txt').read_text()
        # FIXME(e2e): remove --codex-bin / --no-goal local overrides after local E2E verification.
        codex_bin = str(getattr(self.options, 'codex_bin', None) or 'codex')
        no_goal = getattr(self.options, 'no_goal', False)
        command = [codex_bin, 'exec'] + ([] if no_goal else ['--goal']) + [
            '--cd', str(self.context.root), '--model', model, '--config',
            f'model_reasoning_effort={self.options.effort}', '--sandbox', 'workspace-write',
            '--color', 'never', '--json', '--output-last-message', str(output)]
        if thread:
            resume_prompt = extra_prompt if extra_prompt is not None else prompt + RESUME_INSTRUCTIONS
            command += ['resume', thread, resume_prompt]
        else:
            command += [prompt]
        logging.info('Review attempt %s: model=%s, session=%s, remaining=%.0fs',
                     number, model, thread, self.remaining())
        try:
            status = supervise(command, events, stderr, self.remaining(), reaper=self.reaper, env=self.codex_env,
                               poll=self.check_head, on_line=self.receive)
        finally:
            with (self.dir / 'codex-stderr.log').open('a') as handle:
                handle.write(stderr.read_text(errors='replace') + '\n')
            if output.exists():
                shutil.copyfile(output, final)
        records = read_jsonl(events)
        failure = interpret(records, stderr.read_text(errors='replace'), status, now=time.time(),
                            usage_limit_backoff=self.options.usage_limit_backoff)
        logging.info('Review attempt %s exited %s: %s', number, status, failure.message if failure else 'completed')
        return status, records, failure

    def falls_back(self, model, thread, events, failure):
        """Switch to the fallback model only when the first invocation rejected the model outright."""
        fallback = self.options.fallback_model
        unsupported = f"The '{model}' model is not supported when using Codex with a ChatGPT account."
        began = any(e.get('type') == 'turn.completed' or (e.get('type') or '').startswith('item.') for e in events)
        return bool(fallback) and fallback != model and thread is None and not began and unsupported in failure.message

    def attempts(self):
        model, thread, capacity_retries, fix_retries = self.options.model, None, 0, 0
        extra_prompt = None
        output_relative = (self.dir / OUTPUT_FILE).relative_to(self.context.root).as_posix()
        for number in itertools.count(1):
            (self.dir / 'codex-review-model.txt').write_text(model + '\n')
            self.check_head(force=True)
            status, events, failure = self.attempt(number, model, thread, extra_prompt=extra_prompt)
            extra_prompt = None
            self.check_head(force=True)
            verified = self._verify_existing_delivery(recovered_after_capacity=capacity_retries > 0)
            if verified is not None:
                return verified
            if status < 0 or status in INTERRUPTED_STATUSES:
                return self.fail(Failure(f'Codex was interrupted or timed out (status {status}); not resuming'))
            if failure and self.falls_back(model, thread, events, failure):
                self.require_resumable()
                model = self.options.fallback_model
                continue
            if failure and not is_capacity_failure(failure):
                return self.fail(failure)
            current = session_id(events, allow_missing=failure is not None)
            if current is not None:
                require(thread in (None, current), 'Codex resumed a different session')
                thread = current
            if failure is None:
                try:
                    return self._submit_output(recovered_after_capacity=capacity_retries > 0)
                except (FileNotFoundError, ValueError, subprocess.CalledProcessError) as error:
                    if (isinstance(error, subprocess.CalledProcessError)
                            and not (400 <= (getattr(error, 'http_status', None) or 0) < 500)):
                        raise
                    detail = redact(getattr(error, 'stderr', None) or str(error))
                    logging.warning('Review submission rejected (%s): %s', type(error).__name__, detail)
                    if fix_retries < SUBMISSION_FIX_RETRIES and thread is not None:
                        require_rollout(Path(self.codex_env['CODEX_HOME']), thread, self.context.root)
                        self.require_resumable()
                        self.log_event(dict(type='review.submission_retry', thread_id=thread,
                                            next_attempt=number + 1, error=detail))
                        extra_prompt = FIX_SUBMISSION_INSTRUCTIONS.format(output_file=output_relative, error=detail)
                        fix_retries += 1
                        continue
                    return self.fail(Failure(f'Review output could not be submitted: {detail}'))
            if capacity_retries == CAPACITY_RETRIES:
                return self.fail(failure)
            if thread is not None:
                require_rollout(Path(self.codex_env['CODEX_HOME']), thread, self.context.root)
            require(self.remaining() > CAPACITY_BACKOFF_SECONDS,
                    'Insufficient shared review budget for capacity backoff')
            logging.info('Capacity unavailable; waiting %ss before resuming %s', CAPACITY_BACKOFF_SECONDS, thread)
            self.log_event(dict(type='review.capacity_retry', thread_id=thread, next_attempt=number + 1,
                                delay_seconds=CAPACITY_BACKOFF_SECONDS))
            self.wait(CAPACITY_BACKOFF_SECONDS)
            self.require_resumable()
            capacity_retries += 1

    def execute(self):
        """Return (verified result, None) or (None, Failure); raise ReviewSuperseded or KeyboardInterrupt."""
        write_json(self.dir / RUN_FILE, self.run)
        (self.dir / 'codex-stderr.log').touch()
        self.events.touch()
        try:
            try:
                return self.attempts()
            except RECOVERABLE as error:
                # Honor an already-posted review if a timeout/error happened during post-submission wrap-up.
                try:
                    verified = self._verify_existing_delivery()
                    if verified is not None:
                        return verified
                except RECOVERABLE:
                    pass
                # Use a fresh GitHub client without the expired deadline so a moved PR is still classified superseded.
                fresh_github = GitHub(self.options.repository, env=self.github_env, timeout=GITHUB_TIMEOUT)
                self.check_head(force=True, github=fresh_github)
                return self.fail(Failure(f'Review recovery stopped: {redact(str(error))}'))
        except ReviewSuperseded as error:
            result = dict(state='superseded', repository=self.options.repository, pr_number=str(self.target.number),
                          head_sha=self.target.head, message=str(error))
            write_json(self.dir / RESULT_FILE, result)
            self.log_event({'type': 'review.superseded', **result})
            (self.dir / 'codex-final-message.txt').write_text(str(error) + '\n')
            raise
        except KeyboardInterrupt:
            self.fail(Failure('Review cancelled; not resuming'))
            raise


class ReviewWorkflow:
    """One review build: prepare, run Codex (failing over auth accounts if needed), then run every finalizer."""

    def __init__(self, options, github, statuses, runtime):
        self.options, self.github, self.statuses, self.runtime = options, github, statuses, runtime

    def run(self, event, workspace):
        with step('Resolve review inputs', self.options.resolve_timeout):
            self.target = Target.resolve(event, self.github)
        self.workspace, self.context, self.auth = workspace, None, None
        self.result, self.failure, self.superseded, self.finalization_failed = {}, None, False, False
        self.invalid_recorded = self.cooldown_recorded = self.auth_synced = False
        try:
            exit_code = self.execute()
        except ReviewSuperseded as error:
            logging.info('%s', error)
            self.superseded, exit_code = True, 0
        except KeyboardInterrupt as error:
            self.failure = Failure(f'Review was cancelled during "{getattr(error, "step_label", "setup")}".')
            exit_code = 130
        except Exception as error:
            if self.target.manage_status:
                try:
                    self.github.require_target(self.target.number, self.target.head, self.target.base_ref)
                except ReviewSuperseded as superseded_error:
                    logging.info('%s', superseded_error)
                    self.superseded, exit_code = True, 0
                    self.finish(exit_code)
                    return exit_code or int(self.finalization_failed)
                except RECOVERABLE:
                    pass
            label = getattr(error, 'step_label', 'setup')
            log_failure(label, error)
            # Name only the step and type: exception text can carry command lines.
            self.failure = self.failure or Failure(f'Review failed during "{label}" ({type(error).__name__}).')
            exit_code = 1
        self.finish(exit_code)
        return exit_code or int(self.finalization_failed)

    def _reset_attempt_state(self, context):
        """Reset mutable review outputs before retrying on a different auth account."""
        (context.dir / OUTPUT_FILE).unlink(missing_ok=True)
        subagents = context.dir / 'subagents'
        if subagents.exists():
            shutil.rmtree(subagents)
        subagents.mkdir(exist_ok=True)
        context.write('subagent_review_findings.md', (self.options.templates / 'ledger.txt').read_text())

    def execute(self):
        options, target, workspace = self.options, self.target, self.workspace
        with step('Capture baseline PR reviews', options.threads_timeout):
            baseline_review_ids = [
                review['id'] for review in self.github.api(f'pulls/{target.number}/reviews?per_page=100', pages=True)
            ]
        if target.manage_status:
            with step('Mark Code Review status as pending', options.status_timeout):
                self.statuses.begin_review(target.number, target.head, target.base_ref)
        context = ReviewContext(options, self.github, target, workspace)
        with step('Checkout repository', options.checkout_timeout):
            context.checkout()
        codex_env = self.runtime.install(workspace)
        with step('Configure Codex auth', options.auth_timeout):
            try:
                self.auth = self.runtime.auth.acquire(workspace)
            except RuntimeError as error:
                self.failure = Failure(redact(str(error)))  # The pool explains which credentials to fix.
                raise
            self.runtime.configure(workspace)
        with step('Sync Codex memories from OSS', options.memories_timeout):
            self.runtime.memories(workspace)
        context.prepare()
        self.context = context.dir

        tried_sources = [self.auth.source]
        shared_deadline = time.monotonic() + options.review_timeout - options.cleanup_reserve
        while True:
            remaining_step = max(1, int(shared_deadline - time.monotonic()) + options.cleanup_reserve)
            with step('Run automated code review', remaining_step):
                self.result, self.failure = ReviewRun(
                    options, target, context, codex_env, self.runtime.env, workspace.reaper,
                    baseline_review_ids=baseline_review_ids, deadline=shared_deadline,
                ).execute()
            if self.failure is None:
                return 0
            if not (self.failure.invalid_auth or self.failure.retry_after is not None):
                return 1
            # Record account issue immediately, then try failing over to another eligible account.
            if self.failure.invalid_auth:
                self.invalid_recorded = self.finalize(
                    'Record invalid Codex auth',
                    lambda: self.auth.record_invalid(self.failure.invalid_auth),
                    options.record_timeout)
            if self.failure.retry_after is not None:
                self.cooldown_recorded = self.finalize(
                    'Record Codex usage limit',
                    lambda: self.auth.record_cooldown(self.failure.retry_after),
                    options.record_timeout)
                if not self.failure.invalid_auth:
                    self.auth_synced = self.finalize('Persist refreshed credentials', self.auth.sync,
                                                     options.auth_sync_timeout)
            if shared_deadline - time.monotonic() <= 60:
                return 1
            try:
                with step('Fail over to another Codex auth account', options.auth_timeout):
                    self.auth = self.runtime.auth.acquire(workspace, exclude=tried_sources)
            except RuntimeError as error:
                logging.warning('No alternate Codex account available for failover: %s', redact(str(error)))
                return 1
            tried_sources.append(self.auth.source)
            self._reset_attempt_state(context)
            self.failure = None
            self.invalid_recorded = self.cooldown_recorded = self.auth_synced = False

    def finalize(self, label, operation, seconds, *, critical=True):
        try:
            with step(label, seconds):
                operation()
            return True
        except (Exception, KeyboardInterrupt) as error:
            log_failure(label, error)
            self.finalization_failed |= critical
            return False

    def finish(self, exit_code):
        options, target, failure, home = self.options, self.target, self.failure, self.workspace.path / 'codex-home'
        if failure and self.context:
            self.finalize('Preserve review diagnostics', lambda: self.runtime.diagnostics(self.context),
                          options.diagnostics_timeout, critical=False)
        if failure and self.auth and failure.invalid_auth and not self.invalid_recorded:
            self.invalid_recorded = self.finalize('Record invalid Codex auth', lambda: self.auth.record_invalid(
                failure.invalid_auth), options.record_timeout)
        if failure and self.auth and failure.retry_after is not None and not self.cooldown_recorded:
            self.cooldown_recorded = self.finalize('Record Codex usage limit', lambda: self.auth.record_cooldown(
                failure.retry_after), options.record_timeout)
        if failure:
            self.finalize('Publish execution failure',
                          lambda: self.report_failure(self.invalid_recorded, self.cooldown_recorded),
                          options.status_timeout)
        # A superseded run leaves its source status to the run or head that replaced it.
        if target.manage_status and not self.superseded:
            self.finalize('Publish automated source', lambda: self.statuses.finish_review(
                target.number, target.head, target.base_ref, result=self.result,
                execution_succeeded=exit_code == 0 and bool(self.result)), options.status_timeout)
        if self.context:
            self.finalize('Record review telemetry', lambda: self.runtime.telemetry(self.context, home, target),
                          options.telemetry_timeout, critical=False)
        self.finalize('Archive Codex sessions', lambda: self.runtime.sessions(home), options.sessions_timeout,
                      critical=False)
        if self.auth and not self.auth_synced and not (failure and failure.invalid_auth):
            self.finalize('Persist refreshed credentials', self.auth.sync, options.auth_sync_timeout)
        if target.manage_status:
            self.finalize('Aggregate Code Review status', lambda: self.statuses.aggregate(target.head),
                          options.status_timeout)

    def report_failure(self, invalid_recorded, cooldown_recorded):
        failure, error = self.failure, self.failure.message
        recovery = 'Inspect the workflow logs, fix the underlying issue, then trigger /review again.'
        if failure.invalid_auth:
            recovery = ('This credential version is excluded. Replace its refresh token; another configured '
                        'account may be selected by /review.' if invalid_recorded else
                        'Could not record the invalid credential. Inspect the recording step before retrying.')
        elif failure.retry_after is not None:
            if cooldown_recorded:
                retry_at = datetime.fromtimestamp(failure.retry_after, timezone.utc).isoformat()
                recovery = f'Account excluded until {retry_at}. Trigger /review to try another eligible account.'
            else:
                error = 'Codex reached its usage limit, but recording the account cooldown failed.'
        self.github.comment(self.target.number, 'Codex automated review failed and did not complete.\n\n'
                            f'Error: {error}\nWorkflow run: {self.options.run_url}\n\n{recovery}')
