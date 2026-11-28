from __future__ import annotations

import json
import secrets
import threading
import time
from dataclasses import asdict, replace
from collections.abc import Callable
import logging
from typing import Any

from . import _run_progress
from ._clock import trusted_now
from .metrics import RuntimeMetrics
from .models import AgentEnvelope, AgentManifest, AgentState, ApprovalToken, AttestationEvidence, Permit, ProviderDecision, ResourceBudget, RunResult, ToolGrant
from .projection import project_state_for_migration, provider_view
from .providers import ModelProvider
from .spend import charge_for, needs_amount_approval, no_looser, period_key
from .security import _MIGRATION_RECEIPT_FIELDS, _OPTIONAL_MIGRATION_RECEIPT_FIELDS, AttestationPolicy, AuditLog, EnvelopeSigningIdentity, HostPolicy, MigrationAttesterProtocol, MigrationPreflightProtocol, PermitExpiredError, SecurityError, TaskCancelledError, arguments_hash, audit_head_payload, canonical_json, check_constraints, detached_json, effect_id, intersect_grants, migration_envelope_digest, migration_receipt_payload, require_unexpired, verified_approval_token
from .storage import InMemoryRuntimeStore, RuntimeStore
from .tools import ToolExecutionError, ToolKilledError, ToolRegistry, tool_error_code

logger = logging.getLogger(__name__)


class _TaskCancelled(Exception):
    """Internal: a durable cancellation was observed inside the approval transaction, so the
    consume_nonce must roll back with it (section 5 #3). Never escapes _approval_gate."""

# Prefixes that mark a manifest's component_digest as a content-addressed pin of
# exact bytes, as opposed to the symbolic default (e.g. "python:reference-agent-v1").
_CONTENT_DIGEST_ALGOS = frozenset({"sha256", "sha384", "sha512", "blake3"})


def _is_content_digest(digest: str) -> bool:
    algo, _, rest = digest.partition(":")
    return bool(rest) and algo in _CONTENT_DIGEST_ALGOS


# Section 4 #7: task ids are caller-chosen and only unique within their originating host.
# A destination that admits migrations from several sources would otherwise key
# checkpoints/audit/receipts on a bare task id, so one source could squat another's id
# (observed: the second migration is rejected as a receipt collision, a denial of the
# peer's delivery). The destination namespaces a MIGRATED task's stored identity by the
# source host it has cryptographically authenticated at admission
# (previous_audit_host_id == permit.issuer == signing identity.issuer). The source is not
# yet trusted to name another source's space, so the namespace comes from the verified
# source, not the id the source chose.
_MIGRATION_TASK_NAMESPACE = "mig::"
# Fix 1 (1A): the refusal for a fresh admission whose task id already has an audit chain.
_FRESH_WITH_HISTORY = "task already has audit history; refusing a fresh admission"

# Sentinel distinguishing "no confirmed effect to replay" from a genuine tool result of None
# (a side-effecting tool may legitimately return None). Section 7 PR 2.
_NO_REPLAY = object()
# Section 7 PR 2 (round 3): a reconcile claim (unknown -> reconciling) is leased. A `reconciling` row
# older than this window is reclaimable, so a reconciler whose process died never strands the effect
# (it was retryable as `unknown` before the claim existed; this preserves that liveness).
_RECONCILE_LEASE_SECONDS = 300


def _namespaced_migration_task_id(source_host_id: str, task_id: str) -> str:
    # Injective by the embedded length: given the result, the source is exactly the
    # `len(source_host_id)` chars after the count, so two distinct (source, task_id) pairs
    # can never collide even if either contains "::". We never parse this back -- the
    # source settles delivery by the ORIGINAL task_id carried in the receipt payload, so a
    # constructor is all that is needed (a parser would be a second place to get it wrong).
    return f"{_MIGRATION_TASK_NAMESPACE}{len(source_host_id)}::{source_host_id}::{task_id}"


_FAILED_AFTER_ADMISSION = "portmark_failed_after_admission"


def mark_failed_after_admission(error: BaseException) -> None:
    """Tag an error raised AFTER the request was admitted -- by the provider, its decision, or acting on
    it. The request was accepted, so such a failure is the server's side (A2A answers 500), whatever the
    error's type: a provider's malformed answer is a SecurityError too, but not the client's doing. The
    error keeps its type, so callers that catch it are unchanged."""
    setattr(error, _FAILED_AFTER_ADMISSION, True)


def failed_after_admission(error: BaseException) -> bool:
    return getattr(error, _FAILED_AFTER_ADMISSION, False) is True


_DECISION_REFUSED = "portmark_decision_refused"


def mark_decision_refused(error: BaseException) -> None:
    """Tag an error raised while the host checked or acted on a WELL-FORMED provider decision (roadmap #14).

    It says only WHERE the error came from. Whether it is a policy refusal or a server fault (a store error,
    a tool crash, the host's own floors or clock) is still decided by its type, at the caller: see
    `a2a._is_policy_refusal`. A malformed decision is never tagged: that is the provider's fault."""
    setattr(error, _DECISION_REFUSED, True)


def decision_refused(error: BaseException) -> bool:
    return getattr(error, _DECISION_REFUSED, False) is True


def _authority_ceiling_json(effective: Permit, manifest: AgentManifest) -> str:
    """U7: the authority a migrated task arrived with, recorded once when the destination admits it.

    The effective permit at the migration admission (already the delegated permit narrowed by this host's
    policy), plus the agent component it was admitted to run. Stored on the checkpoint CREATE and never
    rewritten, it caps every later resume of the task: see `_cap_to_ceiling`.
    """
    return canonical_json({
        "version": 1,
        "grants": [
            {"name": grant.name, "constraints": grant.constraints,
             "output_projection": list(grant.output_projection) if grant.output_projection is not None else None}
            for grant in effective.grants
        ],
        "budget": asdict(effective.budget),
        "expires_at": effective.expires_at,
        "provider": manifest.provider,
        "component_digest": manifest.component_digest,
    }).decode("utf-8")


def _cap_to_ceiling(effective: Permit, ceiling_json: str, manifest: AgentManifest) -> Permit:
    """U7: cap a resume of a migrated task to the authority it was admitted with.

    A resume recomputes authority from the permit it carries, and the checkpoint owner check binds only
    (issuer, subject). Without this cap the source issuer could re-sign a resume permit with wider grants,
    a larger budget or a later expiry, and the migrated task would run with more than the handoff allowed.
    Every authority field a resume takes from its envelope is capped here: grants and budget intersect
    (so they can only narrow), the expiry takes the earlier, and the agent component must be the one that
    was admitted. Delegation is switched off by the caller, so a migrated task can never migrate again.
    """
    ceiling = json.loads(ceiling_json)
    if manifest.provider != ceiling["provider"] or manifest.component_digest != ceiling["component_digest"]:
        raise SecurityError("a migrated task must resume with the agent component it was admitted with")
    ceiling_grants = tuple(
        ToolGrant(
            grant["name"], grant["constraints"],
            tuple(grant["output_projection"]) if grant["output_projection"] is not None else None,
        )
        for grant in ceiling["grants"]
    )
    return replace(
        effective,
        grants=intersect_grants(effective.grants, ceiling_grants),
        budget=effective.budget.intersect(ResourceBudget(**ceiling["budget"])),
        expires_at=min(effective.expires_at, int(ceiling["expires_at"])),
    )


class _ReloadedPolicy:
    """U1: the policy a run checks against after a policy reload lands while it is in flight.

    It is the fresh policy (its approvers, hash and version), but never looser than the policy the run
    already ran under: a tool needs approval if either one requires it, and a migration must pass both.
    The run's grants, budget and expiry are narrowed separately, by intersection, in _narrow_permit.
    """

    def __init__(self, previous: "HostPolicy | _ReloadedPolicy", fresh: HostPolicy) -> None:
        self._previous = previous
        self._fresh = fresh

    def __getattr__(self, name: str) -> Any:
        return getattr(self._fresh, name)

    def requires_approval(self, tool: str) -> bool:
        return self._previous.requires_approval(tool) or self._fresh.requires_approval(tool)

    def requires_approval_for(self, tool: str, *, side_effecting: bool) -> bool:
        return self._previous.requires_approval_for(tool, side_effecting=side_effecting) or self._fresh.requires_approval_for(
            tool, side_effecting=side_effecting
        )

    def authorize_migration(self, permit: Permit, destination: str) -> None:
        self._previous.authorize_migration(permit, destination)
        self._fresh.authorize_migration(permit, destination)

    @property
    def spend_budgets(self) -> Any:
        # PM-AUTH-015 + U1: a reload in flight can only narrow. The fresh budgets apply to this run only if
        # they are no looser than the ones it ran under (same period, same budgeted tools and arguments,
        # same currencies, limits no higher); otherwise the run keeps its previous budgets. Removing the
        # block, dropping a tool or currency, raising a limit or changing the period does not reach a run
        # in flight; the next run is admitted under the fresh policy as usual.
        previous = getattr(self._previous, "spend_budgets", None)
        fresh = getattr(self._fresh, "spend_budgets", None)
        return fresh if no_looser(previous, fresh) else previous


def _narrow_permit(effective: Permit, fresh: Permit) -> Permit:
    """U1: what both the run's current authority and a reloaded policy allow. Can only narrow."""
    return replace(
        effective,
        grants=intersect_grants(effective.grants, fresh.grants),
        budget=effective.budget.intersect(fresh.budget),
        expires_at=min(effective.expires_at, fresh.expires_at),
    )


def _require_wellformed_decision(decision: Any) -> ProviderDecision:
    """A provider decision is UNTRUSTED input, so check its shape once, up front (auditor round 2).

    The loop used to trust the shape and only meet a bad value where it happened to be hashed,
    compared or written. That let a hostile decision escape the failure boundary by a side door: a
    `tool` that is not a string but compares equal to a granted name passes the grant check and then
    becomes a KEY in `state.memory["tool_results"]`, and the mixed-type key set makes the canonical
    encoding of the checkpoint raise later -- in `_persist`, outside every handler, stranding the
    task at `running`. Arguments that cannot be encoded have the same shape: their first encoding is
    conditional, so which line raises depends on the path taken.

    Checking here, inside the decision boundary, turns all of that into one refusal that terminalizes
    the task. It is a SHAPE check only: what a decision may ASK for is still the policy's business.
    """
    try:
        kind = decision.kind
        tool = decision.tool
        arguments = decision.arguments
        destination = decision.destination
        content = decision.content
    except BaseException as error:  # a missing field, or a property that raises on access
        raise SecurityError("provider decision fields could not be read") from error
    if not isinstance(kind, str):
        raise SecurityError("provider decision kind must be a string")
    if tool is not None and not isinstance(tool, str):
        raise SecurityError("provider decision tool must be a string")
    if destination is not None and not isinstance(destination, str):
        raise SecurityError("provider decision destination must be a string")
    if arguments is not None and not isinstance(arguments, dict):
        raise SecurityError("provider decision arguments must be an object")
    # Encodability of the ARGUMENTS, once and here -- not at whichever later line happens to hash
    # them first, which differs per path. `content` is deliberately NOT checked here: it already has
    # a gentler, tested treatment further down (`_is_encodable` -> a `content.rejected` terminal
    # result that does not raise), and duplicating it here would turn that clean failure into a raise.
    if arguments is not None:
        try:
            arguments = detached_json(arguments)
        except BaseException as error:
            raise SecurityError("provider decision arguments cannot be recorded") from error
    # The host acts on this copy, never on the provider's objects: arguments rebuilt from their
    # canonical JSON (see detached_json), so a dict subclass cannot show the constraint check one
    # value and the tool another.
    return ProviderDecision(kind=kind, tool=tool, arguments=arguments, content=content, destination=destination)


def _recordable_label(source: Any, name: str) -> str | None:
    """A provider-supplied field, reduced to something the audit chain can definitely record.

    Auditor round 2: the refusal handler is the last thing standing between a malformed decision and
    a stranded task, so it must not read that decision naively. A field can RAISE on access (a
    property), or be a value `canonical_json` cannot encode -- and `AuditLog.append` hashes the record
    before storing it, so either one raises INSIDE the handler and strands the very task it exists to
    close. Anything that is not a short plain string becomes None: the event name and the error class
    already say what happened, and a refusal record is evidence, not a debugging dump.
    """
    try:
        value = getattr(source, name, None)
    except BaseException:  # a property that raises is exactly the case this exists for
        return None
    return value if isinstance(value, str) and len(value) <= 128 else None


class AgentHost:
    def __init__(
        self,
        host_id: str,
        signer: EnvelopeSigningIdentity,
        policy: HostPolicy,
        tools: ToolRegistry,
        providers: dict[str, ModelProvider],
        store: RuntimeStore | None = None,
        attestation_policy: AttestationPolicy | None = None,
        migration_attester: MigrationAttesterProtocol | None = None,
        migration_attester_timeout: float | None = 5.0,
        migration_attester_max_inflight: int = 8,
        migration_preflight: MigrationPreflightProtocol | None = None,
        policy_loader: Callable[[], HostPolicy] | None = None,
        reload_policy: bool = False,
        metrics: RuntimeMetrics | None = None,
    ) -> None:
        if policy.audience != host_id:
            raise ValueError("policy audience must equal host id")
        self.host_id = host_id
        self.signer = signer
        self.policy = policy
        self.tools = tools
        self.providers = providers
        self.store = store or InMemoryRuntimeStore()
        # Section 10 PR B: the monotonic witness (local audit floor), set by make_host after its
        # boot checks pass. None = no floor configured.
        self.audit_floor: Any = None
        # EV-013: the remote witness binding (witness_binding.HostWitness), set by make_host after its boot
        # check passes. None = no remote witness configured.
        self.remote_witness: Any = None
        self._capacity_lock = threading.Lock()
        self._capacity_next_refresh = 0.0
        # Section 7 PR 2 (round 3): give the tool registry a READ-ONLY view of this host's durable
        # ledger so it can validate a launch-arm request against the real `started` row. `tools` is a
        # plain attribute again (the round-2 auto-binding property setter is gone -- the gate no longer
        # rests on a rebindable predicate; authority is the one-use launch capability). The armer binds
        # to THIS registry: `host.tools` is IMMUTABLE after construction -- swapping it leaves the new
        # registry with no armer, so every side-effecting launch through it fails closed (a test that
        # swaps host.tools must re-attach explicitly). See TOOLS.md.
        self._effect_armer = self.tools.attach_effect_ledger(self._effect_ledger_row)
        if hasattr(self.store, "set_audit_head_verifier"):
            self.store.set_audit_head_verifier(self.signer)  # type: ignore[attr-defined]  # guarded by hasattr; not on the base RuntimeStore protocol
        self.attestation_policy = attestation_policy or AttestationPolicy()
        # Section 4 #5: destination-side challenge attester. When a migrated envelope demands a challenge,
        # the host uses this to attest to its own identity over the source's fresh challenge at admission.
        # None (default) => the host cannot satisfy a challenge-required migration and fails it closed.
        self.migration_attester = migration_attester
        # Section 4 #5 (finding 2): the attester runs inside the admission path, so the host bounds it
        # rather than trusting each implementation to self-bound. On timeout admission fails CLOSED
        # (nothing persisted); the worker thread is a daemon so a hung attester leaks a thread but can
        # never hold admission open. None disables the host bound (an explicit opt-out).
        self.migration_attester_timeout = migration_attester_timeout
        # Section 4 #5 (finding 2b): cap concurrent in-flight attester calls so a stream of deliveries
        # against a slow/hung attester cannot spawn an unbounded number of worker threads. A timed-out
        # call's worker holds its permit until it actually finishes (a truly-hung one holds it, so at
        # most this many hang before further calls are refused fail-closed); a call that returns -- even
        # after its timeout -- releases its permit, so transient slowness self-heals.
        self._attester_slots = threading.BoundedSemaphore(max(1, migration_attester_max_inflight))
        # Boundary audit ATT-01 (auditor round 1 on #104): SOURCE-side pre-release attestation. When set,
        # every migration first obtains the destination's attestation over a fresh challenge and verifies
        # it, before any state is sealed or released. None = no pre-release attestation.
        self.migration_preflight = migration_preflight
        self._policy_loader = policy_loader
        self._reload_policy = reload_policy
        self.metrics = metrics or RuntimeMetrics()

    def run(self, envelope: AgentEnvelope) -> RunResult:
        started = time.monotonic()
        self.metrics.increment("runs.started")
        try:
            return self._run(envelope)
        except SecurityError:
            self.metrics.increment("runs.failed")
            self.metrics.increment("security.rejections")
            self.metrics.increment_refusal("security")
            raise
        except Exception:
            self.metrics.increment("runs.failed")
            raise
        finally:
            self.metrics.observe_duration("run_duration_seconds", time.monotonic() - started)

    # Section 12 #4: capacity gauges for /metrics, refreshed from the store at most once a minute (a report
    # counts rows, so a scrape storm must not turn into a query storm). A failed report never fails /metrics.
    CAPACITY_REFRESH_SECONDS = 60.0

    def refresh_capacity_metrics(self) -> None:
        # Boundary audit RC-02: cheap and in memory, so it is refreshed on every scrape, before the
        # store report's early return and its refresh interval.
        overdue = getattr(self.tools, "overdue_threads", None)
        if overdue is not None:
            self.metrics.set_gauge("tool_threads_overdue", overdue())
        report_fn = getattr(self.store, "capacity_report", None)
        if report_fn is None:
            return
        with self._capacity_lock:
            now = time.monotonic()
            if now < self._capacity_next_refresh:
                return
            self._capacity_next_refresh = now + self.CAPACITY_REFRESH_SECONDS
        try:
            self.metrics.set_store_capacity(report_fn(), int(time.time()))
        except Exception:  # noqa: BLE001 -- metrics stay available; the failure is logged
            logger.warning("store capacity report failed; /metrics keeps the previous values", exc_info=True)

    def cancel_task(self, task_id: str) -> None:
        """Durably cancel an admitted task (section 5 #3). Idempotent.

        Cancellation is enforced in three tiers: (1) before an approval is redeemed -> refused at
        the gate, nothing burned; (2) racing the redemption transaction -> serialized, rolled back
        if the cancel wins; (3) after redemption -> BEST-EFFORT, caught only if the cancel commits
        before the pre-launch re-check. A cancel that commits after that read does NOT prevent the
        tool effect -- the tool runs and its effect happens even though the task is now cancelled.
        Guaranteeing "no effect after cancel" requires per-tool idempotency keys + a reconciliation
        pass (Section 7); it is not provided here. This is the supported operator entry point; a
        network-triggered cancel endpoint (with its own auth) is future work.

        Fix 2: beyond the approval path, the store refuses every OPEN save and every migration enqueue of
        a cancelled task, in the save transaction. A resume is closed before any provider call, and a
        running task is closed (failed, `agent.cancelled`) at its next save. Batch 2: the run loop also
        re-reads the cancellation right after each provider decision, before it acts, so a cancel that
        lands while the provider decides runs no tool. A cancel after that read does not stop the step's
        tool; the task stops at that step's save. If that step ends the task another way (complete,
        provider or tool failure), that outcome is recorded instead of `agent.cancelled`.
        """
        self.store.cancel_task(task_id)

    def settle_migration(self, task_id: str, receipt: dict[str, Any]) -> None:
        """Source-side delivery settlement against a verified destination receipt (section 4 #2).

        A source marks a migration delivered ONLY on a receipt it has verified here: the receipt's
        signature against this source's trust (the destination's key must be trusted, with the
        `receipt` usage) AND every binding matching the outbox row (task id, this source, the row's
        destination, the delegated permit nonce, the sealed-envelope digest). A receipt that fails
        any check raises and the row stays pending -- an unverifiable receipt can never settle a
        migration. A source that does not trust the destination's key gets a clear
        "signing key is not trusted" error, which is the deployment prerequisite for settlement.
        """
        # Pending OR dead-lettered (section 4 #4): a verified receipt beats the dispatcher's local
        # give-up, so a late-but-valid receipt still settles a row the dispatcher dead-lettered --
        # this is what keeps #4 from regressing the section 4 #2 lost-ack fix. A row already
        # delivered returns None here (re-settlement is out of scope, Part 2b).
        row = self.store.find_migration_for_settlement(task_id)
        if row is None:
            raise SecurityError(f"no pending migration for task {task_id!r} to settle")
        self.signer.verify_migration_receipt(receipt)
        sealed = json.loads(row["sealed_envelope_json"])
        expected = {
            "task_id": task_id,
            "source_host_id": self.host_id,
            "destination_host_id": row["destination"],
            "permit_nonce": sealed["permit"]["nonce"],
            "envelope_digest": migration_envelope_digest(sealed),
        }
        mismatches = [field for field, value in expected.items() if receipt.get(field) != value]
        if mismatches:
            raise SecurityError(f"migration receipt does not match the outbox row: {', '.join(mismatches)}")
        # Section 4 #5 (challenge-passing protocol): when this migration was sealed as challenge-required,
        # the source demands the destination's fresh attestation over the challenge it minted (the sealed
        # permit nonce) and verifies it here against the source's trusted attestation authorities. Because
        # the source chose the challenge, pre-collected or stale destination evidence cannot satisfy it.
        # Runs after the receipt's own signature/shape check, so a present attestation is already
        # destination-signed. A challenge-required row whose receipt carries no attestation fails closed.
        sealed_memory = sealed.get("state", {}).get("memory", {})
        sealed_migration = sealed_memory.get("migration") if isinstance(sealed_memory, dict) else None
        if isinstance(sealed_migration, dict) and sealed_migration.get("challenge_required"):
            self.attestation_policy.verify_migration_challenge(
                receipt.get("destination_attestation"),
                challenge=sealed["permit"]["nonce"],
                destination=row["destination"],
                source_host_id=self.host_id,
            )
        # Persist the canonical body + signature envelope by CONSTRUCTION (not the caller's dict), so a
        # stored receipt only ever holds destination-signed fields even if the verify-side shape check is
        # ever weakened -- every persisted field is one the signature covered.
        canonical = {field: receipt[field] for field in _MIGRATION_RECEIPT_FIELDS}
        for field in _OPTIONAL_MIGRATION_RECEIPT_FIELDS:
            if field in receipt:
                canonical[field] = receipt[field]
        canonical["signature_key_id"] = receipt["signature_key_id"]
        canonical["signature"] = receipt["signature"]
        self.store.mark_migration_delivered(task_id, canonical_json(canonical).decode("utf-8"))

    def reconcile_effect(self, effect_id: str, task_id: str) -> str:
        """Resolve an `unknown` side-effecting effect by asking the tool's reconcile function whether
        the external effect actually landed (Section 7 PR 2). Returns the new ledger state.

        The host NEVER auto-retries an `unknown` effect (a second run could double a real effect); the
        operator invokes this instead. It runs the tool's registered reconcile function (isolated,
        with the effect_id) which returns ``{"landed": bool, "result"?: <json>}``: a landed effect
        settles to `confirmed` (with the reconciled result, so a later replay returns it); a
        not-landed effect settles to `reconciled` (terminal -- a retry is a fresh call, not this id).
        Only an `unknown` effect (or a `reconciling` row whose lease expired) can be reconciled; the
        effect is CLAIMED (`unknown` -> `reconciling`) atomically before the reconciler runs and settled
        only FROM that claimed state, so two concurrent operators cannot clobber each other. If the
        reconcile function itself fails, the claim is released back to `unknown` and the error propagates
        for the operator to retry.

        `task_id` scopes the call: the effect row must belong to it, so a caller cannot reconcile an
        effect of a different task by guessing an id (the analogue of the Section 4 cross-row check).
        """
        row = self.store.get_effect(effect_id)
        if row is None:
            raise SecurityError(f"no effect {effect_id!r} to reconcile")
        if row["task_id"] != task_id:
            raise SecurityError(f"effect {effect_id!r} does not belong to task {task_id!r}")
        tool = row["tool"]
        if not self.tools.has_reconcile(tool):
            raise SecurityError(f"tool {tool!r} has no reconcile function registered; cannot reconcile its effects")
        # Round 3 (remediation): CLAIM the effect under an OWNED lease before running the reconciler, and
        # settle only under that claim id, so two concurrent operators cannot clobber each other -- a
        # stale/expired reconciler can neither overwrite a recorded `confirmed` nor reset a newer holder's
        # live claim (a reclaim mints a DIFFERENT claim_id). The lease is bounded so a dead reconciler's
        # claim is reclaimable (mirrors the migration-outbox lease). Lease expiry uses DB time on Postgres.
        # Known bound: a reconcile that runs longer than the lease window makes the effect reclaimable --
        # a slow reconciler may lose its claim (its terminal settle then no-ops and reports the current
        # state); not a correctness hole (nothing is double-settled), a liveness bound.
        claim_id = secrets.token_urlsafe(24)
        if not self.store.claim_effect_for_reconcile(effect_id, claim_id, _RECONCILE_LEASE_SECONDS):
            current = self.store.get_effect(effect_id)
            state = current["state"] if current is not None else "missing"
            raise SecurityError(
                f"effect {effect_id!r} is {state}; only an unknown (or lease-expired reconciling) effect "
                "can be reconciled -- another reconciler holds a live claim, or it is already settled."
            )
        arguments = json.loads(row["arguments_json"])
        # PR 2b round 3: RENEW the claim atomically (authoritative/DB clock) immediately before running.
        # claim_effect_for_reconcile above set a fresh lease, but the process could have been paused
        # (VM suspend) between the claim and here past the lease window; a reclaimer could then take the
        # row and BOTH reconcile functions would run. Renewing right before execution closes that: if we
        # still own the row the lease is extended (and, since the reconcile timeout << lease, it finishes
        # within the fresh window so no reclaim can race it); if a reclaimer already took it our claim_id
        # no longer matches and renewal fails -> we abort without running. A slow reconcile that itself
        # outruns the renewed lease remains the documented liveness bound, not a double-execution hole.
        if not self.store.renew_effect_claim(effect_id, claim_id, _RECONCILE_LEASE_SECONDS):
            return self._effect_state_after_lost_claim(effect_id)
        try:
            # Run the reconcile target through the PRIVATE authority, bound to this effect_id, tool, the
            # STORED arguments, and the owned claim_id (PR 2b round 2). The public ToolRegistry.reconcile()
            # was removed: it let any registry holder execute an effectful reconcile target with a
            # fabricated effect_id, no ledger row and no claim -- bypassing the launch gate entirely.
            outcome = self._effect_armer.run_reconcile(effect_id, tool, arguments, claim_id)
            if not isinstance(outcome, dict) or not isinstance(outcome.get("landed"), bool):
                raise SecurityError("reconcile function must return {'landed': bool, 'result'?: ...}")
            if outcome["landed"]:
                result = outcome.get("result")
                result_json = canonical_json(result).decode("utf-8") if "result" in outcome else None
                if not self.store.settle_effect_from_claim(effect_id, claim_id, "confirmed", result_json, "reconciled: effect landed"):
                    return self._effect_state_after_lost_claim(effect_id)
                return "confirmed"
            if not self.store.settle_effect_from_claim(effect_id, claim_id, "reconciled", None, "reconciled: effect did not land"):
                return self._effect_state_after_lost_claim(effect_id)
            return "reconciled"
        except Exception:
            # Release OUR claim back to `unknown` so the effect stays retryable (round-3 liveness). Release
            # requires only the claim-id match, NOT a live lease -- an expired holder relinquishing is safe
            # (its claim_id cannot match a DIFFERENT holder, so it never resets a newer live claim).
            self.store.release_effect_claim(effect_id, claim_id)
            raise

    def _effect_state_after_lost_claim(self, effect_id: str) -> str:
        """Our claim-scoped settle did not move the row: our lease expired and another reconciler took
        over (a reclaim minted a different claim_id) and may have settled it. Report the current state
        WITHOUT overwriting their result. The row exists (we just claimed it); `unknown` is a defensive
        fallback only."""
        current = self.store.get_effect(effect_id)
        return current["state"] if current is not None else "unknown"

    def _run(self, envelope: AgentEnvelope) -> RunResult:
        # Section 12 #1: identifiers only, for the bounded-shutdown report of unfinished work.
        _run_progress.note(task_id=envelope.state.task_id, phase="admitting")
        active_policy = self._active_policy()
        self.signer.verify(envelope)
        # Section 4 #2: digest the sealed migration envelope NOW, while it is pristine -- admission
        # mutates envelope.state (status, counters), and the source's stored copy is pre-mutation,
        # so a later digest would not match. None for non-migration envelopes.
        incoming_migration_digest = migration_envelope_digest(asdict(envelope)) if envelope.previous_audit_hash else None
        # Section 4 #7: namespace a migrated task's stored identity by the authenticated
        # source. The digest above was taken on the pristine, source-sealed envelope (the
        # source's outbox row carries the ORIGINAL id), so it is computed BEFORE this
        # rewrite. previous_audit_host_id is only cryptographically verified later in
        # _audit_start; using it here is safe because nothing is PERSISTED under the
        # namespaced id until that verification has passed (a forged source aborts the run),
        # and the lookups below only READ -- a forged namespace finds nothing or a row whose
        # bindings will not match. The original id rides on in receipt_binding for the
        # source-facing receipt; every downstream store key uses the namespaced id.
        original_task_id = envelope.state.task_id
        if envelope.previous_audit_hash:
            envelope.state.task_id = _namespaced_migration_task_id(envelope.previous_audit_host_id, original_task_id)
        # A re-delivery of an already-admitted migration returns a receipt (no re-execution) instead of
        # a replay error, so a source whose acknowledgement was lost can still settle delivery. The
        # lookup happens before any nonce is touched. A stored receipt whose bindings differ means a
        # DIFFERENT envelope is squatting this task id -- reject it.
        if envelope.previous_audit_hash:
            existing_receipt = self.store.get_migration_receipt(envelope.state.task_id)
            if existing_receipt is not None:
                if (
                    existing_receipt.get("permit_nonce") != envelope.permit.nonce
                    or existing_receipt.get("envelope_digest") != incoming_migration_digest
                ):
                    raise SecurityError("a migration receipt already exists for this task under a different envelope")
                delivered_receipt = existing_receipt
                migration_memory = envelope.state.memory.get("migration") if isinstance(envelope.state.memory, dict) else None
                if isinstance(migration_memory, dict) and migration_memory.get("challenge_required"):
                    # Section 4 #5: REGENERATE the challenge attestation on redelivery, keeping the
                    # admission's checkpoint/audit bindings (task id, generation, audit head, accepted_at)
                    # unchanged. Keep-first storage would otherwise freeze the FIRST attester's evidence,
                    # so a first evidence the destination could not locally reject (e.g. signed by a key
                    # only the SOURCE knows it does not trust, or a source-only measurement policy) would
                    # be returned forever and the source could never settle -- an unrecoverable wedge.
                    try:
                        fresh_evidence = self._produce_challenge_evidence(envelope)
                    except SecurityError:
                        # The attester is unavailable or still producing invalid evidence. Fall back to
                        # the STORED receipt rather than raising, so a previously-regenerated VALID
                        # receipt (persisted below) still settles a lost-ack redelivery even after the
                        # attester goes down. A still-bad stored receipt just stays pending -- no worse
                        # than before, and it recovers once the attester is back. First admission (no
                        # existing receipt) still fails closed; only redelivery falls back.
                        fresh_evidence = None
                    if fresh_evidence is not None:
                        delivered_receipt = self.signer.sign_migration_receipt(
                            migration_receipt_payload(
                                task_id=existing_receipt["task_id"],
                                source_host_id=existing_receipt["source_host_id"],
                                destination_host_id=self.host_id,
                                permit_nonce=existing_receipt["permit_nonce"],
                                envelope_digest=existing_receipt["envelope_digest"],
                                destination_checkpoint_generation=existing_receipt["destination_checkpoint_generation"],
                                destination_audit_head=existing_receipt["destination_audit_head"],
                                accepted_at=existing_receipt["accepted_at"],
                                destination_attestation=fresh_evidence,
                            )
                        )
                        # Durability: persist the regenerated receipt (only the attestation + signature
                        # change; every binding is carried over from the stored one), so recovery
                        # survives a lost acknowledgement, a restart, or a later attester outage. Atomic
                        # overwrite; concurrent regenerations are last-write-wins over equally-valid
                        # receipts.
                        self.store.replace_migration_receipt(
                            envelope.state.task_id, canonical_json(delivered_receipt).decode("utf-8")
                        )
                stored_checkpoint = self.store.load_checkpoint(envelope.state.task_id)
                status = stored_checkpoint["status"] if stored_checkpoint else envelope.state.status
                result = stored_checkpoint.get("result") if stored_checkpoint else None
                return RunResult(status, envelope.state.task_id, result, stored_checkpoint or {}, (), migration_receipt=delivered_receipt)
        effective = active_policy.effective_permit(envelope.manifest, envelope.permit)
        self.attestation_policy.verify_execution(effective, self.host_id)
        provider = self.providers.get(envelope.manifest.provider)
        if provider is None:
            raise SecurityError(f"provider {envelope.manifest.provider!r} is not configured")
        provider_digest = getattr(provider, "component_digest", None)
        manifest_digest = envelope.manifest.component_digest
        if provider_digest is not None:
            if manifest_digest != provider_digest:
                raise SecurityError("Wasm component digest does not match the signed manifest")
        elif _is_content_digest(manifest_digest):
            # The signed manifest pins exact component bytes, but the selected
            # provider exposes no digest to verify against. Fail closed rather
            # than run an unverified component under a pinned manifest.
            raise SecurityError("signed manifest pins a component digest but the provider exposes none to verify")

        state = envelope.state
        # Section 8 (terminalization): reject a malformed messages list BEFORE any persist,
        # for fresh / resume / migration alike, so a non-dict message entry cannot be
        # admitted and then crash view construction outside the failure boundary.
        self._require_wellformed_messages(state)
        # Finding EV-008: fresh-vs-resume and replay protection come from the durable
        # store's checkpoint generation, not from caller-supplied state.status. A task
        # with no stored checkpoint is a fresh run: it must carry generation 0 and it
        # consumes the permit nonce. A task with a stored checkpoint is a resume whose
        # admission is a compare-and-swap on that generation. This load only selects the
        # branch and whether to consume the nonce; the atomic CAS in the first _persist
        # is the actual authorization, so a stale or replayed resume is rejected there,
        # before any provider decision, tool call, approval, or migration.
        stored = self.store.load_checkpoint(state.task_id)
        # Section 5 #1 (High): the generation an approval must be bound to is the
        # DURABLE store generation of the checkpoint being admitted -- never the
        # caller-asserted state.checkpoint_generation, which the pre-loop _persist
        # (below) advances before the approval gate runs and which is an unvalidated
        # assertion at the gate. A fresh task (no stored checkpoint) is generation 0.
        # This constant is captured once here and carried to _approval_gate; the live
        # state.checkpoint_generation climbs with every persist and must not be used.
        admission_generation = 0 if stored is None else int(stored["checkpoint_generation"])
        if stored is None:
            if state.checkpoint_generation != 0:
                raise SecurityError("new task has invalid checkpoint generation")
            # Section 4 #7: the migration namespace is reserved. A fresh, NON-migration
            # admission (no previous_audit_hash) may not claim a reserved id -- otherwise a
            # local caller could pre-occupy a migrated task's key and deny a remote peer's
            # migration (the same squat, reached without any credential). A resume of a
            # resident migrated task takes the `else` branch (stored is not None), so this
            # never blocks a legitimate resume; a migration admission has previous_audit_hash
            # set and its id was namespaced above, so it is exempt here.
            if not envelope.previous_audit_hash and state.task_id.startswith(_MIGRATION_TASK_NAMESPACE):
                raise SecurityError("task id uses the reserved migration namespace")
            # Finding #3: budget accounting (max_steps / max_tool_calls) trusts the
            # step/tool_calls counters on the incoming state. A fresh admission with
            # caller-supplied NEGATIVE (or bool/float) counters -- e.g. tool_calls=-3
            # under a 1-call budget -- runs the tool several extra times before the
            # counter climbs to the limit. Reject non-nonnegative-int counters at the
            # door. Only their type/sign is constrained here, not their value: a fresh
            # admission legitimately carries POSITIVE counters and populated memory --
            # a suspended `awaiting_input` envelope resumes by presenting its own
            # signed wire state (its memory holds the injected approval), and a
            # migration arrives with the source run's counters. The exact values are
            # re-bound from the durable checkpoint on a local resume (below), which is
            # where a captured envelope could otherwise under-report consumed budget.
            self._require_nonnegative_counters(state)
            consume_nonce: str | None = envelope.permit.nonce
        else:
            # U7: a resume of a MIGRATED task is capped to the authority it arrived with. The cap
            # is read before the first persist, so a refusal writes nothing and runs nothing; the
            # column is written on the checkpoint CREATE only, so reading it outside the CAS
            # transaction cannot race a change.
            ceiling = self.store.load_authority_ceiling(state.task_id)
            if ceiling is not None:
                effective = _cap_to_ceiling(effective, ceiling, envelope.manifest)
                require_unexpired(effective, "at admission")
                # No second hop: whatever the resume permit says, a migrated task may not migrate on.
                envelope.permit = replace(envelope.permit, delegation_allowed=False)
            elif state.task_id.startswith(_MIGRATION_TASK_NAMESPACE):
                # Admitted before the ceiling existed, or the column was cleared: refuse rather than
                # run uncapped (PM-001 treats an ownerless open row the same way).
                raise SecurityError("migrated task has no recorded authority ceiling; refusing to resume")
            # Local resume: the durable checkpoint is the sole authority on how much
            # budget has been spent. Rebind the counters from the store so a resume
            # envelope cannot under-report step/tool_calls to win extra budget.
            # memory/messages/result stay caller-visible on purpose -- an
            # awaiting_input resume injects approval input into state.memory before
            # re-running, and that wire state is already treated as untrusted
            # (approvals are consumed via a namespaced store nonce, not memory).
            # PM-001: the checkpoint's OWNER decides who may resume it -- the envelope signature
            # proves the sender is *a* trusted identity, and says nothing about this task. The check
            # itself lives in save_checkpoint, inside the same transaction as the generation CAS, so
            # a foreign resume is refused with nothing written (the first persist happens before any
            # provider call, so no tool runs either). A duplicate check here would be unprovable.
            state.step = int(stored["step"])
            state.tool_calls = int(stored["tool_calls"])
            consume_nonce = None
        state.status = "running"
        previous_hash, start_sequence, migration_anchor = self._audit_start(envelope, original_task_id, fresh=consume_nonce is not None)
        audit = AuditLog(previous_hash, start_sequence, self.host_id)
        accepted_details: dict[str, Any] = {
            "agent": envelope.manifest.agent_id,
            "host": self.host_id,
            "policy_version": active_policy.policy_version,
            "policy_hash": active_policy.policy_hash,
        }
        receipt_binding: dict[str, Any] | None = None
        if migration_anchor is not None:
            accepted_details["migration"] = migration_anchor
            # This is a migration admission: bind a destination receipt to the source
            # (previous_audit_host_id == permit.issuer, per finding #1), the delegated permit
            # nonce, and the exact sealed envelope, so the source can settle delivery.
            receipt_binding = {
                "source_host_id": envelope.previous_audit_host_id,
                "permit_nonce": envelope.permit.nonce,
                "envelope_digest": incoming_migration_digest,
                # Section 4 #7: the receipt is source-facing -- the source settles by the
                # ORIGINAL task id its outbox row is keyed on, so the receipt payload keeps
                # the original id even though the destination stores everything under the
                # source-namespaced id.
                "original_task_id": original_task_id,
            }
            # Section 4 #5 (challenge-passing protocol): if the source sealed a `challenge_required`
            # marker into this migration, the destination must attest to ITS OWN identity over the
            # source's fresh challenge (the delegated permit nonce) and return that evidence in the
            # receipt for the source to verify at settlement. This runs BEFORE the first _persist so a
            # missing or failing attester fails admission CLOSED with nothing stored -- a stored
            # evidence-less receipt would be handed back idempotently on every retry and strand the
            # outbox row forever, so fail-open here is unrecoverable, not merely degraded. A recovered
            # attester lets the source re-deliver the same envelope.
            migration_memory = envelope.state.memory.get("migration") if isinstance(envelope.state.memory, dict) else None
            if isinstance(migration_memory, dict) and migration_memory.get("challenge_required"):
                receipt_binding["destination_attestation"] = self._produce_challenge_evidence(envelope)
        audit.append("agent.accepted", accepted_details)
        try:
            persisted_events = self._persist(envelope, effective, state, audit, 0, consume_nonce=consume_nonce, receipt_binding=receipt_binding)
        except TaskCancelledError:
            if consume_nonce is not None:
                # A fresh admission of a cancelled task id: nothing was admitted, no nonce burned.
                raise
            # Fix 2: a resume of a cancelled task. Close its open checkpoint, before any provider call.
            return self._close_cancelled(envelope, effective, state, audit, 0)
        while state.step < effective.budget.max_steps:
            decision_started = time.monotonic()
            # Section 12 #1: atomically refuse (abandoned run) or record the provider call as in flight.
            _run_progress.begin("deciding")
            # Finding #4: hand the provider a host-projected copy of the state, so tool
            # outputs are reduced to each grant's output_projection before any provider
            # -- in-process or a remote adapter -- can read them. Projection is enforced
            # here, not trusted to the adapter. The provider only reads the state to
            # decide; the host mutates the real state via _apply_decision below.
            try:
                # Build the view INSIDE the failure boundary too (defense in depth): even
                # though admission now rejects a malformed messages list, any exception while
                # constructing the view must terminalize the task, never strand it as running.
                # U1: re-check the policy BEFORE the provider sees anything too, so an output
                # projection or grant a reload removed is not disclosed in this step's view.
                active_policy, effective = self._recheck_reloaded_policy(envelope, active_policy, effective, state, audit)
                tool_names = tuple(grant.name for grant in effective.grants)
                view = provider_view(state, effective.grants)
                try:
                    decision = provider.decide(view, tool_names)
                finally:
                    self.metrics.observe_duration("provider_decision_duration_seconds", time.monotonic() - decision_started)
            except Exception as error:
                # Section 8 finding #3: a provider failure AFTER admission (network reset, slow-drip
                # timeout, malformed response, or any provider exception) must reach a DURABLE terminal
                # checkpoint -- it must never leave the admitted task represented only as `running`.
                # The provider only READ the projected state here (no tool ran, no effect landed), so
                # closing the task as `failed` is safe; a retry is a fresh call. Persist a closed
                # `failed` checkpoint + a `provider.failed` event, then re-raise so the caller still
                # sees the error. Mirrors the step-exhaustion terminalization below.
                state.status = "failed"
                state.result = {"error": "provider failed"}
                audit.append("provider.failed", {"error": "provider decision failed"})
                if self._checkpoint_fits(effective, state):
                    self._persist(envelope, effective, state, audit, persisted_events, closed=True)
                else:
                    self._terminalize_over_budget(envelope, effective, state, audit, persisted_events, None, False)
                mark_failed_after_admission(error)
                raise
            self.metrics.increment("provider.decisions")
            tool_calls_before = state.tool_calls
            cancelled, finished, migration = False, False, None
            wellformed = False  # set once the decision's shape is checked: later errors are the host's checks
            try:
                # Batch 2: re-read the cancellation AFTER the provider answers and BEFORE any of its
                # decision acts. A provider call is the longest wait in a step (a remote model takes
                # seconds), so it is where an operator's cancel usually lands; without this the decision
                # made after the cancel, and a non-approval tool it picked, still ran. The decision is then
                # dropped unread. A cancel after this read is still caught at this step's save (Fix 2).
                # The read is a store call, so it sits INSIDE this failure boundary: a store error here
                # must close the task like any other post-admission failure (Codex P2 on batch 2).
                cancelled = self.store.is_task_cancelled(state.task_id)
                if not cancelled:
                    # Auditor round 1: READING the decision is inside the boundary too. A provider that
                    # returns something that is not a ProviderDecision raises on attribute access, and
                    # that raise used to happen here, outside every handler -- stranding the checkpoint
                    # at `running`, the very class PM-004 closes. Round 2: check the SHAPE before reading
                    # it anywhere, so a malformed field cannot escape by a later side door instead.
                    decision = _require_wellformed_decision(decision)
                    wellformed = True
                    active_policy, effective = self._recheck_reloaded_policy(envelope, active_policy, effective, state, audit)
                    audit.append("provider.proposed", {"kind": decision.kind, "tool": decision.tool})
                    finished, migration = self._apply_decision(decision, state, effective, audit, envelope, active_policy, admission_generation)
            except Exception as error:
                # PM-004: _apply_decision sat OUTSIDE every failure boundary, so a provider decision
                # that failed host authorization (a tool with no grant, an exhausted tool-call budget,
                # a missing tool name, a migration with no destination or an off-allowlist one, an
                # expired permit, or any unexpected error from a tool) raised straight out of run()
                # and left the admitted checkpoint open at `running` -- resumable, and claiming the
                # agent is still working. It is the same class the provider handler above closes, so
                # it gets the same treatment: a durable CLOSED failure, then re-raise so the caller
                # still sees the error.
                #
                # The EFFECT ledger, not this checkpoint, stays the authority on side effects: a tool
                # that had already started keeps its own row (`started`/`unknown`) for the reconcile
                # pass, and closing the task here neither settles nor retries it.
                expired = isinstance(error, PermitExpiredError)
                state.status = "failed"
                state.result = {"error": "permit expired" if expired else "decision refused"}
                audit.append(
                    "permit.expired" if expired else "decision.refused",
                    # Identifiers and shapes only -- never the arguments, the state, or the message of
                    # a refusal that may quote them. Read defensively: the decision itself may be the
                    # malformed thing that brought us here.
                    {
                        "kind": _recordable_label(decision, "kind"),
                        "tool": _recordable_label(decision, "tool"),
                        "error": type(error).__name__,
                    },
                )
                if self._checkpoint_fits(effective, state):
                    self._persist(envelope, effective, state, audit, persisted_events, closed=True)
                else:
                    self._terminalize_over_budget(envelope, effective, state, audit, persisted_events, decision, state.tool_calls > tool_calls_before)
                if not expired:
                    # An expired permit is the request's own authority running out: it stays a refusal.
                    mark_failed_after_admission(error)
                    if wellformed:
                        mark_decision_refused(error)
                raise
            if cancelled:
                return self._close_cancelled(envelope, effective, state, audit, persisted_events)
            state.step += 1
            # Close the checkpoint's lineage at this host when the task terminates
            # (completed/failed) or migrates away, so it can never be resumed here
            # again (finding EV-008). An awaiting_input suspend stays open.
            closed = migration is not None or state.status in ("completed", "failed")
            # Terminalization guarantee (generalizes EV-010): an admitted task must
            # always reach a durable CLOSED checkpoint. A closed persist that would
            # exceed the output budget is collapsed to a bounded terminal tombstone
            # instead of raising out of run() and leaving the prior checkpoint
            # resumable. Covers a successful tool whose result overflowed AND a tool
            # exception, a hard kill, step-exhaustion, or an oversized completion whose
            # small terminal state tipped a near-ceiling checkpoint over. The killed
            # side-effecting-tool case is the dangerous one: a resumable pre-tool
            # checkpoint would let the provider re-propose the effect. await_input and
            # migrate are deliberately excluded -- an open or relocating checkpoint
            # cannot be shrunk without losing resume state, so those still raise (rare,
            # and neither carries a re-proposal risk here).
            tool_ran = state.tool_calls > tool_calls_before
            # Finding #1 (extended to migration): terminalize on any closed persist that
            # would overflow, not only tool-fail/kill/completion. A `migrate` closes the
            # source (status="ready", closed) because the working state has moved to the
            # migrated envelope -- already snapshotted in _apply_decision, so dropping
            # the source's now-redundant copy is correct. Without this an oversized
            # source-close raised out of run(), leaving the source checkpoint
            # status="running" and resumable WHILE a sealed migrated envelope existed:
            # the source could resume AND the destination run the same work (double
            # effect). await_input is still excluded (open, not closed).
            try:
                if not self._checkpoint_fits(effective, state) and (tool_ran or closed):
                    persisted_events = self._terminalize_over_budget(
                        envelope, effective, state, audit, persisted_events, decision, tool_ran, migration
                    )
                    result = self._result(envelope, audit, migration)
                    self._record_run_status(result.status)
                    return result
                persisted_events = self._persist(envelope, effective, state, audit, persisted_events, closed=closed, migration=migration)
            except TaskCancelledError:
                # Fix 2: cancelled while this step ran. The store refused the open save (or the
                # migration enqueue) and rolled it back; close the task here instead.
                return self._close_cancelled(envelope, effective, state, audit, persisted_events)
            if finished:
                result = self._result(envelope, audit, migration)
                self._record_run_status(result.status)
                return result

        state.status = "failed"
        state.result = {"error": "step budget exhausted"}
        audit.append("agent.failed", state.result)
        # Same terminalization guarantee as the loop: if the step-exhaustion tombstone
        # tips a near-ceiling checkpoint over the budget, bound it rather than raise.
        if self._checkpoint_fits(effective, state):
            self._persist(envelope, effective, state, audit, persisted_events, closed=True)
        else:
            self._terminalize_over_budget(envelope, effective, state, audit, persisted_events, None, False)
        result = self._result(envelope, audit)
        self._record_run_status(result.status)
        return result

    def _reserve_spend(self, active_policy, effective, state, decision, audit, eid) -> str | None:
        """PM-AUTH-015: reserve this call's amount against the permit signer's running total for the
        current UTC period, or refuse the call. None when the tool is not budgeted.

        Called after the last expiry check and immediately before invoke, so a refusal here means the
        tool never ran: a side-effecting tool's ledger row (already `started`) is settled back to
        `prepared`, as the expiry refusal above does. The owner is the permit issuer, which
        require_identity bound to a trusted signing key. A migrated task is refused: its permit was
        re-minted by the source host, so the original signer is not known here."""
        budgets = getattr(active_policy, "spend_budgets", None)
        try:
            charge = charge_for(budgets, decision.tool, decision.arguments)
            if charge is None:
                return None
            if state.task_id.startswith(_MIGRATION_TASK_NAMESPACE):
                raise SecurityError("a budgeted tool refuses a migrated task: the original permit signer is not known on this host")
            period = period_key(trusted_now(), budgets.period)
            reservation_id = "spend-" + secrets.token_hex(16)
            if not self.store.reserve_spend(
                reservation_id, state.task_id, effective.issuer, charge.currency, period, charge.amount_minor, charge.limit_minor
            ):
                raise SecurityError(f"spend budget exceeded: this call would take {charge.currency} over this {budgets.period}'s limit")
        except BaseException:
            if eid is not None:
                self.store.settle_effect(eid, "prepared", None, "spend budget refused the call; nothing ran")
            raise
        audit.append(
            "spend.reserved",
            {
                "tool": decision.tool,
                "reservation": reservation_id,
                "currency": charge.currency,
                "amount_minor": charge.amount_minor,
                "period": period,
                "total_minor": self.store.spend_total(effective.issuer, charge.currency, period),
                "limit_minor": charge.limit_minor,
            },
        )
        return reservation_id

    def _apply_decision(self, decision, state, effective, audit, envelope, active_policy, admission_generation=0):
        # PM-003: the permit's lifetime is re-read here, on the trusted clock, before ANY action of
        # this step. Admission checked it once; a provider that answered slowly (or a long previous
        # step) can have carried the run past the end of its authority.
        require_unexpired(effective, "after the provider decision")
        if decision.kind == "tool":
            if state.tool_calls >= effective.budget.max_tool_calls:
                raise SecurityError("tool-call budget exhausted")
            if not decision.tool:
                raise SecurityError("provider proposed a tool action without a tool name")
            if not any(grant.name == decision.tool for grant in effective.grants):
                raise SecurityError(
                    active_policy.explain_missing_grant(envelope.manifest, envelope.permit, decision.tool)
                )
            # The argument check, BEFORE the approval gate: a call that breaks its grant's constraints can
            # never run, so no human is asked to approve it (a queue of doomed requests trains approvers to
            # click through). Same grant and same detached arguments as the launch-time check in
            # tools.invoke, which still runs as the last line.
            check_constraints(next(grant for grant in effective.grants if grant.name == decision.tool).constraints, decision.arguments)
            approval_result = self._approval_gate(active_policy, effective, state, decision, audit, admission_generation)
            if approval_result is not None:
                return approval_result
            # Section 5 #3: BEST-EFFORT pre-launch cancellation re-check. Cancellation enforcement
            # has three tiers, and this is the boundary of the last one:
            #   (1) a cancel committed before redemption -> refused at the gate, nothing burned;
            #   (2) a cancel racing the redemption transaction -> serialized, rolled back if it wins;
            #   (3) a cancel committed after redemption -> caught ONLY if it lands before this read.
            # A cancel that commits AFTER this read (in the read->tools.invoke window, or once the tool
            # is running) does NOT prevent the side effect: the tool runs and its effect happens, even
            # though the task is now cancelled. This check and tools.invoke are deliberately not atomic
            # with the effect -- closing that fully requires the tool to carry an idempotency key and a
            # reconciliation pass (Section 7, tool boundary), not available here. So cancellation of an
            # already-redeemed approval is best-effort-before-launch, not a guarantee that the effect is
            # prevented. Fires only for approval-gated tools; the approval is already consumed.
            if self._requires_approval(active_policy, decision.tool, decision.arguments) and self.store.is_task_cancelled(state.task_id):
                return self._approval_failure(state, audit, "approval.denied", "cancelled")
            # Section 7 PR 2: a side-effecting tool runs under the durable effect ledger. The host
            # derives an idempotency key (effect_id) from the DURABLE admission generation and a
            # per-call sequence, records intent BEFORE launch, and settles the outcome after -- so a
            # crash-and-resume REPLAYS a confirmed effect instead of re-running it, and NEVER
            # auto-retries an effect whose status is unknown (Josh's locked decisions).
            # PM-003 (auditor round 1): the LAST authority check, and it sits BEFORE the ledger
            # records intent, not after. An approval wait or a cancellation read can sit between the
            # check at the top of this method and here. Checking after the ledger write would leave a
            # `started` row for an effect that never launched: a later attempt reads `started`,
            # settles it `unknown` and refuses, so a phantom effect would have to be reconciled by
            # hand. The ledger stays truthful because nothing is written under expired authority.
            require_unexpired(effective, "before the ledger write")
            eid = None
            replay_result: Any = _NO_REPLAY
            if self.tools.is_side_effecting(decision.tool) and self.tools.is_isolated(decision.tool):
                eid = effect_id(state.task_id, state.tool_calls)
                # Section 12 #1: ONE atomic step, BEFORE the ledger records intent: an abandoned run
                # stops here with nothing written and nothing launched; otherwise, from this point the
                # shutdown report names this effect id as in flight (its effect may land).
                _run_progress.begin("side_effecting_tool", effect_id=eid)
                mode, payload = self._effect_pre_launch(eid, state.task_id, decision.tool, decision.arguments)
                if mode == "refuse":
                    return self._effect_refused(state, audit, decision, payload)
                if mode == "replay":
                    replay_result = payload

            if replay_result is not _NO_REPLAY:
                result = replay_result
                # The stored result was confirmed under a possibly larger budget; the replay path
                # bypasses invoke()'s size cap, so enforce the CURRENT budget here (and re-check
                # encodability) so a replay can never deliver a result the live path would have refused.
                if not self._is_encodable(result) or len(canonical_json(result)) > effective.budget.max_output_bytes:
                    self.metrics.increment("tools.failed")
                    return self._fail_unserializable(state, audit, "tool", decision.tool)
            else:
                # Section 7 PR 2 (round 3): arm a ONE-USE launch capability bound to this exact
                # (effect_id, tool, canonical arguments) immediately before invoke, which consumes it.
                # The `finally` disarms it on every non-consuming exit (a permit/constraint error raised
                # before the side-effecting gate, a kill, an exec error) so a capability never outlives
                # its single intended launch. eid is None for a non-side-effecting or non-isolated tool,
                # in which case no capability is armed and invoke takes launch_capability=None.
                if eid is None:
                    # Section 12 #1: the same atomic step for a tool without an effect id (a side-effecting
                    # one already began above, before its ledger write).
                    _run_progress.begin("tool")
                launch_cap = self._effect_armer.arm(eid, decision.tool, decision.arguments) if eid is not None else None
                try:
                    tool_started = time.monotonic()
                    try:
                        # PM-003 (auditor round 3): the LAST authority check, with nothing after it
                        # but the call itself. The `prepared` -> `started` transition and arm() are
                        # both store round trips, so a check placed before them can go stale here.
                        #
                        # Here -- and only here -- the host KNOWS the tool has not run: invoke has
                        # not been called and its one-use launch capability is still armed. So an
                        # expiry settles the row back to `prepared` ("intent recorded, never
                        # launched"), which a later run may simply re-run. That is truthful, and it
                        # avoids the `started` phantom that would otherwise need an operator's
                        # reconcile for an effect that never happened. The `finally` below disarms
                        # the capability on this exit exactly as on any other.
                        try:
                            require_unexpired(effective, "before the tool launch")
                        except PermitExpiredError:
                            if eid is not None:
                                self.store.settle_effect(
                                    eid, "prepared", None, "permit expired before the launch; nothing ran"
                                )
                            raise
                        # PM-AUTH-015: charge the cumulative spend budget, durably, right before the launch.
                        spend_reservation = self._reserve_spend(active_policy, effective, state, decision, audit, eid)
                        try:
                            result = self.tools.invoke(
                                effective, decision.tool, decision.arguments, effective.budget.max_output_bytes, launch_capability=launch_cap
                            )
                        except ToolExecutionError:
                            # The tool STARTED and then failed (an error, a kill, a timeout; ToolKilledError
                            # is a subclass). The effect may have landed and the host cannot prove it did
                            # not, so the reservation stays counted (owner decision 3). This clause must stay
                            # BEFORE the SecurityError one: ToolExecutionError subclasses SecurityError.
                            raise
                        except SecurityError:
                            # Any other SecurityError from invoke is raised BEFORE the tool starts (permit,
                            # constraint, launch-capability checks), so nothing was spent: give it back.
                            if spend_reservation is not None and self.store.release_spend(spend_reservation):
                                audit.append("spend.released", {"tool": decision.tool, "reservation": spend_reservation})
                            raise
                    finally:
                        _run_progress.note(phase="tool_returned")
                        self.metrics.observe_duration("tool_invocation_duration_seconds", time.monotonic() - tool_started)
                        self._effect_armer.disarm(launch_cap)
                except ToolKilledError as error:
                    # EV-002: the isolated tool was hard-killed at its deadline. The kill stops any
                    # *new* side effect, but a call already in flight (a payment POST mid-request) may
                    # have landed, so the audit records effect status unknown -- and the ledger row is
                    # settled `unknown` so the reconcile pass, not an auto-retry, resolves it.
                    if eid is not None:
                        self.store.settle_effect(eid, "unknown", None, "tool killed at deadline")
                    self.metrics.increment("tools.failed")
                    state.status = "failed"
                    state.result = {"error": "tool killed at deadline"}
                    killed_details: dict[str, Any] = {
                        "tool": decision.tool,
                        "arguments": decision.arguments,
                        "error": str(error),
                        "effect_status": "unknown",
                    }
                    # Section 7 PR 2b: record the operator's claimed containment on the effect-unknown
                    # event for the incident responder who will decide how to reconcile this effect.
                    if eid is not None and (claim := self._containment_claim()) is not None:
                        killed_details["isolation_profile"] = claim
                    audit.append("tool.killed", killed_details)
                    audit.append("agent.failed", state.result)
                    return True, None
                except ToolExecutionError as error:
                    # Decision 2: a side-effecting tool's clean error also settles `unknown` -- the
                    # effect may have landed before the tool reported failure, so reconcile resolves it.
                    if eid is not None:
                        self.store.settle_effect(eid, "unknown", None, "tool execution failed")
                    self.metrics.increment("tools.failed")
                    state.status = "failed"
                    state.result = {"error": "tool execution failed"}
                    failed_details: dict[str, Any] = {
                        "tool": decision.tool,
                        "arguments": decision.arguments,
                        "error": str(error),
                        "cause": type(error.__cause__).__name__ if error.__cause__ is not None else None,
                        "cause_message": str(error.__cause__) if error.__cause__ is not None else "",
                    }
                    # PR 2: the machine code an isolated tool reported (an MCP tool separates "the server
                    # said isError" from "the connection failed"). Shape-checked in tools.tool_error_code, so
                    # only a short identifier can reach the audit chain -- never the tool's own message.
                    if (code := tool_error_code(error)) is not None:
                        failed_details["error_code"] = code
                    # Section 7 PR 2b: for a side-effecting tool this settled the ledger `unknown`, so
                    # record effect_status:"unknown" (round 2 -- self-contained with tool.killed) AND the
                    # claimed containment, on the same eid-present condition.
                    if eid is not None:
                        failed_details["effect_status"] = "unknown"
                        if (claim := self._containment_claim()) is not None:
                            failed_details["isolation_profile"] = claim
                    audit.append("tool.failed", failed_details)
                    audit.append("agent.failed", state.result)
                    return True, None
                if not self._is_encodable(result):
                    # An in-process (thread-path) tool can return a live Python object -- a NaN, a
                    # reference cycle -- that no JSON transport would have caught. Storing it would
                    # strand the run at the closing _persist; fail closed here instead. Finding #7.
                    # For a side-effecting tool the effect may already have happened -> settle unknown.
                    unserializable_claim = None
                    if eid is not None:
                        self.store.settle_effect(eid, "unknown", None, "tool output not serializable")
                        unserializable_claim = self._containment_claim()
                    self.metrics.increment("tools.failed")
                    return self._fail_unserializable(
                        state, audit, "tool", decision.tool, isolation_profile=unserializable_claim
                    )
                if eid is not None:
                    self.store.settle_effect(eid, "confirmed", canonical_json(result).decode("utf-8"), None)

            state.tool_calls += 1
            # Record the raw tool result generically, keyed by the tool name, so a provider can
            # consult it on a later step. The enforcement core names no specific tool.
            state.memory.setdefault("tool_results", {})[decision.tool] = result
            state.messages.append({"role": "tool", "name": decision.tool, "content": result})
            if replay_result is _NO_REPLAY:
                self.metrics.increment("tools.executed")
                audit.append("tool.executed", {"tool": decision.tool, "arguments": decision.arguments})
            else:
                # Idempotent replay of a previously CONFIRMED effect -- the tool did NOT run again.
                self.metrics.increment("tools.replayed")
                audit.append("tool.replayed", {"tool": decision.tool, "arguments": decision.arguments, "effect_id": eid})
            return False, None
        if decision.kind == "complete":
            if not self._is_encodable(decision.content):
                return self._fail_unserializable(state, audit, "complete")
            state.status = "completed"
            state.result = decision.content
            audit.append("agent.completed", {"result": decision.content})
            return True, None
        if decision.kind == "await_input":
            if not self._is_encodable(decision.content):
                return self._fail_unserializable(state, audit, "await_input")
            state.status = "awaiting_input"
            state.result = decision.content
            audit.append("agent.awaiting_input", {"request": decision.content})
            return True, None
        if decision.kind == "migrate":
            # PM-003: no separate check here. A migration mints a DELEGATED permit that inherits this
            # expiry, and the check at the top of this method runs with nothing in between, so a
            # second one could never observe a different time. (The destination re-checks it too.)
            if not decision.destination:
                raise SecurityError("migration proposal lacks a destination")
            # Finding EV-009: host policy is a ceiling over movement, not only tools.
            # The incoming permit's delegation_allowed alone is not enough; the host
            # must also allow migration and allowlist this destination.
            active_policy.authorize_migration(envelope.permit, decision.destination)
            destination_attestation = self._migration_attestation(decision)
            # Section 4 #5: bind the destination attestation to this migration's permit nonce (the same
            # nonce verify_execution binds to), so a valid attestation can't be replayed for another
            # migration. Enforcement is gated by attestation_policy.require_migration_nonce.
            self.attestation_policy.verify_migration(
                destination_attestation, decision.destination, self.host_id, expected_nonce=effective.nonce
            )
            # Boundary audit ATT-01 (auditor round 1 on #104): verify the destination BEFORE any state is
            # released. The settle-time challenge alone ran after the signed (not encrypted) envelope had
            # already left. One fresh challenge serves both checks: the destination attests over it here,
            # and, in challenge mode, again at admission for the receipt. A refusal raises before the
            # envelope is built, so nothing is sealed, returned, or written to the outbox; the run-loop
            # handler (PM-004) then closes the task as refused.
            challenge = secrets.token_urlsafe(32)
            preflight_measurement = None
            if self.migration_preflight is not None:
                preflight_evidence = self.migration_preflight.attest(decision.destination, self.host_id, challenge)
                self.attestation_policy.verify_migration_challenge(
                    preflight_evidence, challenge, decision.destination, self.host_id
                )
                preflight_measurement = preflight_evidence.get("measurement")
                # U1: the preflight reaches the destination, so it is a long window like the provider
                # call. Re-check a reloaded policy before anything is sealed or released.
                active_policy, effective = self._recheck_reloaded_policy(envelope, active_policy, effective, state, audit)
                active_policy.authorize_migration(envelope.permit, decision.destination)
            state.status = "ready"
            state.memory["migration"] = {"from": self.host_id, "to": decision.destination}
            if destination_attestation is not None:
                state.memory["migration"]["attested_measurement"] = destination_attestation.measurement
            if self.migration_preflight is not None:
                state.memory["migration"]["preflight_measurement"] = preflight_measurement
            # Section 4 #5 (challenge-passing protocol): when the source requires a challenge, mint a
            # FRESH, source-chosen challenge and carry it as the delegated permit nonce (so it inherits
            # the sealed-envelope digest and the receipt permit_nonce binding for free). The destination
            # attests to itself over this challenge at admission and returns that evidence in the
            # receipt, which the source verifies at settlement -- pre-collected/stale evidence cannot
            # satisfy a challenge the source just minted. A `challenge_required` marker rides in the
            # sealed migration memory (set pre-seal, so it is digest-covered) so an honest destination
            # with no attester fails admission closed before persisting anything. This supersedes #64's
            # incoming-nonce reuse: in challenge mode the delegated permit carries NO source-provided
            # attestation, because that attestation (bound to the incoming nonce) would make the
            # destination's verify_execution raise against the fresh challenge nonce.
            if self.attestation_policy.require_migration_challenge:
                delegated_nonce = challenge
                delegated_attestation = None
                state.memory["migration"]["challenge_required"] = True
            else:
                delegated_nonce = effective.nonce
                delegated_attestation = destination_attestation
            state.result = {"destination": decision.destination}
            audit.append("agent.migrating", state.result)
            delegated = type(effective)(
                issuer=self.host_id,
                subject=effective.subject,
                audience=decision.destination,
                expires_at=effective.expires_at,
                # Section 4 #5: the delegated permit nonce is either #64's reused incoming nonce (default)
                # or, in challenge mode, a fresh source-minted challenge (see above). Either way it is
                # unique per migration (so attestation replay across migrations is rejected) and unseen at
                # the destination, so first-admission is still nonce-guarded; the deliberate consequence is
                # that a task migrates to a given destination once (its nonce is consumed there).
                nonce=delegated_nonce,
                grants=effective.grants,
                budget=effective.budget,
                delegation_allowed=False,
                attestation=delegated_attestation,
            )
            previous_sequence = audit.events[-1]["sequence"] + 1
            # Finding EV-008: the destination host runs its own checkpoint lineage,
            # so the migrated envelope must start at generation 0 (a fresh task
            # there). Carrying the source generation would make the destination's
            # fresh-task admission reject it. Safe because the delegated permit's
            # nonce (this migration's incoming nonce, see above) has never been seen
            # at the destination, so the first admission there is nonce-guarded and
            # every later one is generation-guarded. The source task is closed by the
            # final _persist of this run (closed=True).
            # Section 4 #6 (payload confidentiality): reduce the migrated payload to the
            # destination's entitlement BEFORE sealing. `delegated.grants` == this
            # migration's grants, and the delegated permit's audience IS the destination,
            # so a tool's output_projection ceiling (already enforced on the provider
            # path) is applied here to what crosses the trust boundary -- otherwise the
            # source's full raw tool output would reach the destination host unprojected.
            # The source's OWN checkpoint keeps the full state; only this sealed copy is
            # projected. Order is project -> construct -> seal -> digest (the receipt
            # digest, section 4 #2, is taken on the sealed projected bytes at both ends).
            migrated_state = project_state_for_migration(replace(state, checkpoint_generation=0), delegated.grants)
            migrated = AgentEnvelope(
                envelope.manifest,
                delegated,
                migrated_state,
                previous_audit_hash=audit.head,
                previous_audit_sequence=previous_sequence,
                previous_audit_host_id=self.host_id,
                previous_audit_signature_key_id=self.signer.key_id,
                previous_audit_signature=self.signer.sign_audit_head(state.task_id, self.host_id, audit.head, previous_sequence),
            )
            self.signer.seal(migrated)
            return True, asdict(migrated)
        if not self._is_encodable(decision.content):
            return self._fail_unserializable(state, audit, "failed")
        state.status = "failed"
        state.result = decision.content or {"error": "provider failed"}
        audit.append("agent.failed", {"result": state.result})
        return True, None

    def _recheck_reloaded_policy(self, envelope, active_policy, effective: Permit, state: AgentState, audit: AuditLog):
        """U1: with reload_policy on, reload twice per step: before the provider view is built (so nothing
        a reload removed is disclosed), and after the provider answers, before the host acts (the provider
        call is the long window where a reload lands). Without this the run kept the authority it was
        admitted with. The result can only narrow the run. Both calls sit inside a failure boundary, so a
        loader that raises or a policy for another audience ends the task as failed."""
        if self._policy_loader is None or not self._reload_policy:
            return active_policy, effective
        fresh = self._active_policy()
        if (fresh.policy_version, fresh.policy_hash) == (active_policy.policy_version, active_policy.policy_hash):
            return active_policy, effective
        narrowed = _narrow_permit(effective, fresh.effective_permit(envelope.manifest, envelope.permit))
        audit.append("policy.reloaded", {"policy_version": fresh.policy_version, "policy_hash": fresh.policy_hash})
        # The loop tests the step budget only at the top; a reload can shrink it below the current step.
        if state.step >= narrowed.budget.max_steps:
            raise SecurityError("step budget exhausted by a policy reload")
        # The terminalizer's guarantee rests on the CURRENT ceiling having admitted the checkpoint. A
        # reload can shrink it below the checkpoint as it stands, so refuse here, before adopting it:
        # the failure path then closes the task under the last ceiling that did admit it, instead of
        # every close attempt failing and leaving the task open at `running`.
        if not self._checkpoint_fits(narrowed, state):
            raise SecurityError("checkpoint exceeds the output budget of a reloaded policy")
        return _ReloadedPolicy(active_policy, fresh), narrowed

    def _close_cancelled(self, envelope, effective: Permit, state: AgentState, audit: AuditLog, persisted_events: int) -> RunResult:
        """Fix 2: end a cancelled task as a durable CLOSED failure with an `agent.cancelled` event.

        The store refuses every open save (and migration enqueue) of a cancelled task but allows a
        closing one, so this always lands. Events of the refused save were rolled back with it and are
        still in `audit`; they are written here, before the cancel event. No migration is passed, so a
        cancelled task cannot leave through the outbox.
        """
        state.status = "failed"
        state.result = {"error": "task cancelled"}
        audit.append("agent.cancelled", {"task_id": state.task_id})
        if self._checkpoint_fits(effective, state):
            self._persist(envelope, effective, state, audit, persisted_events, closed=True)
        else:
            self._terminalize_over_budget(envelope, effective, state, audit, persisted_events, None, False)
        result = self._result(envelope, audit)
        self._record_run_status(result.status)
        return result

    def _active_policy(self) -> HostPolicy:
        if self._policy_loader is not None and self._reload_policy:
            loaded = self._policy_loader()
            if loaded.audience != self.host_id:
                raise ValueError("policy audience must equal host id")
            self.policy = loaded
        return self.policy

    def _requires_approval(self, policy: "HostPolicy | _ReloadedPolicy", tool: str, arguments: dict[str, Any] | None) -> bool:
        """The ONE approval decision, for the gate and for the pre-launch cancel re-check alike."""
        return self._approval_reason(policy, tool, arguments) is not None

    def _approval_reason(self, policy: "HostPolicy | _ReloadedPolicy", tool: str, arguments: dict[str, Any] | None) -> str | None:
        """Why this call needs a signed approval, or None. "impact": the policy's impact plus the registry's
        side-effecting flag (Fix 3, 3B). "amount": the call is over the spend budget's approval threshold
        for its currency. `arguments` is the detached canonical copy, the same one charged and invoked.
        The impact rule is checked first, so an impact-gated call never has its amount read here."""
        if policy.requires_approval_for(tool, side_effecting=self.tools.is_side_effecting(tool)):
            return "impact"
        if needs_amount_approval(getattr(policy, "spend_budgets", None), tool, arguments):
            return "amount"
        return None

    def _approval_gate(self, policy: HostPolicy, permit, state, decision: ProviderDecision, audit: AuditLog, admission_generation: int) -> tuple[bool, None] | None:
        if decision.tool is None:
            return None
        reason = self._approval_reason(policy, decision.tool, decision.arguments)
        if reason is None:
            return None
        # Section 5 #4: the token is loaded from untrusted mutable memory. Any malformation
        # (missing/extra keys, wrong types) is turned into a controlled approval.denied here,
        # never an uncaught exception out of run() that strands the admitted task nonterminally.
        try:
            token = self._approval_token(state, decision.tool)
        except SecurityError:
            return self._approval_failure(state, audit, "approval.denied", "invalid")
        if token is None:
            state.status = "awaiting_input"
            state.result = {
                "approval_required": True,
                "tool": decision.tool,
                "impact": policy.impact_for(decision.tool, side_effecting=self.tools.is_side_effecting(decision.tool)),
                "arguments_hash": arguments_hash(decision.arguments),
                "policy_version": policy.policy_version,
                "policy_hash": policy.policy_hash,
            }
            if reason == "amount":
                state.result["approval_reason"] = "amount"
            audit.append("approval.requested", state.result)
            return True, None
        # Section 5 #4: used_approval_ids also comes from untrusted memory. A non-list (or a
        # non-string element) would raise inside set()/membership; treat it as a denied approval
        # rather than crash.
        used_ids = state.memory.get("used_approval_ids", [])
        if not isinstance(used_ids, list) or not all(isinstance(item, str) for item in used_ids):
            return self._approval_failure(state, audit, "approval.denied", "invalid")
        if token.approval_id in set(used_ids):
            return self._approval_failure(state, audit, "approval.denied", "replayed")
        try:
            # Section 5 #1: expected_generation is the DURABLE store generation captured at
            # admission, so an approval minted for the suspended state at generation N cannot be
            # redeemed after the task advances to a later generation.
            policy.verify_approval(token, permit, state.task_id, decision.tool, decision.arguments, expected_generation=admission_generation)
        except SecurityError as error:
            event = "approval.expired" if "expired" in str(error) else "approval.denied"
            return self._approval_failure(state, audit, event, "invalid")
        # Durable, replay-proof one-time consumption of this approval. The
        # state.memory guard above lives in *wire* state, so a captured suspended
        # ("awaiting_input") envelope could replay the same approval to re-run a
        # side-effecting tool. Consume a namespaced token in the runtime store —
        # atomic on every backend and independent of the replayable wire state.
        # Section 5 #3: the cancellation check runs in the SAME transaction, AFTER the consume,
        # so a cancel that wins the race rolls the consume back (nothing is burned) and one that
        # loses is caught by the pre-launch re-check in _apply_decision.
        # Section 12 #1: redeeming consumes a nonce durably, so it is an operation an abandoned run
        # must not start (atomic check-and-record, like every other write).
        # PM-003: the approval is about to be burned durably and a side-effecting tool follows, so
        # the permit's own lifetime is re-read here. The approval token's expiry is checked above and
        # is a separate, narrower bound; neither one covers the other.
        require_unexpired(permit, "before the approval redemption")
        _run_progress.begin("approving")
        try:
            with self.store.transaction() as approval_transaction:
                approval_transaction.consume_nonce(
                    f"approval:{state.task_id}:{token.approval_id}",
                    permit.subject,
                    permit.audience,
                    state.task_id,
                    # Section 12 #4 (D2): the approval's own expiry is stored with its nonce, the only
                    # fact that later justifies pruning it.
                    expires_at=token.expires_at,
                )
                # Section 12 #6: a security-relevant write, so the durable time floor rides it (at most
                # once per cadence; it never waits for, or fails, this transaction).
                approval_floor = approval_transaction.advance_time_floor(trusted_now())
                if approval_transaction.is_task_cancelled(state.task_id):
                    raise _TaskCancelled
                if approval_floor is not None and self.audit_floor is not None:
                    self.audit_floor.advance_time_floor(approval_floor)
        except _TaskCancelled:
            return self._approval_failure(state, audit, "approval.denied", "cancelled")
        except SecurityError:
            return self._approval_failure(state, audit, "approval.denied", "replayed")
        audit.append("approval.approved", {"approval_id": token.approval_id, "tool": decision.tool, "approved_by": token.approved_by})
        used_values = list(used_ids)
        used_values.append(token.approval_id)
        state.memory["used_approval_ids"] = used_values
        audit.append("approval.used", {"approval_id": token.approval_id, "tool": decision.tool})
        return None

    def _approval_failure(self, state, audit: AuditLog, event: str, reason: str) -> tuple[bool, None]:
        state.status = "failed"
        state.result = {"error": "approval rejected"}
        audit.append(event, {"reason": reason})
        audit.append("agent.failed", state.result)
        return True, None

    def _effect_ledger_row(self, effect_id: str) -> dict[str, Any] | None:
        """The registry's read-only view of this host's durable ledger (attached in __init__). Returns
        the ledger row for effect_id (or None). arm_effect_launch validates a launch request against it
        -- it must find a `started` row whose tool + canonical arguments match -- so a fabricated
        effect_id cannot be armed. Read-only; the effect_id PRIMARY KEY makes the lookup exact."""
        return self.store.get_effect(effect_id)

    def _containment_claim(self) -> dict[str, str] | None:
        """The operator's acknowledged containment claim (Section 7 PR 2b), stamped on an effect's
        audit event when it settles `unknown`. This is the profile's real on-path consumer: an
        incident responder reading a `tool.killed`/`tool.failed` event for a side-effecting effect
        that went unknown sees WHAT containment the operator claimed at registration -- otherwise the
        acknowledged IsolationProfile would be a gate input that nothing downstream ever reads."""
        profile = self.tools.isolation_profile
        return profile.audit_summary() if profile is not None else None

    def _effect_pre_launch(self, eid: str, task_id: str, tool: str, arguments: dict[str, Any]) -> tuple[str, Any]:
        """Effect-ledger state machine for a side-effecting tool BEFORE it launches (Section 7 PR 2).

        Returns one of: ("replay", stored_result) -- a prior identical call already CONFIRMED, so
        return its result and do NOT run; ("refuse", reason) -- the effect is unknown/reconciled/
        interrupted, so fail closed and never auto-retry; ("run", None) -- proceed to launch, with a
        durable `started` row recorded. Records `prepared` on a first sighting and advances it to
        `started` right before the launch, so a crash tells "never launched" (prepared) from "may
        have landed" (started).

        Single-writer assumption: this is the sole call site (the run loop is single-threaded per
        task), so the read-then-settle of a `started` row into `unknown` is not raced. Two concurrent
        hosts on the same task would race that transition; per-task admission (one run per task) is
        what makes it safe, backed by the effect_id PRIMARY KEY as the hard uniqueness floor.
        """
        row = self.store.get_effect(eid)
        if row is not None:
            existing = row["state"]
            if existing == "started":
                # A prior attempt launched (or was about to) and never settled -- the effect may have
                # landed. Settle unknown and refuse; the reconcile pass, not a retry, resolves it. This
                # runs BEFORE the drift check below: the prior effect's resolution obligation is
                # independent of whether the current decision drifted, and refusing-for-drift here would
                # strand the row `started` (reconcile_effect only accepts `unknown`), leaving it
                # permanently unreconcilable.
                self.store.settle_effect(eid, "unknown", None, "host interrupted while the effect was in flight")
                return "refuse", "effect is unknown after an interrupted run; reconcile before re-running"
            if existing in ("unknown", "reconciled", "reconciling"):
                # `reconciling` = a reconcile pass is in flight (or its lease is live). Launching now
                # would run the tool WHILE reconciliation is resolving whether the prior effect landed --
                # exactly the double-effect this ledger exists to prevent. Refuse; never auto-retry.
                return "refuse", f"effect is {existing}; reconcile it or issue a new call -- never auto-retry"
            # `confirmed` or `prepared`: this position is already BOUND to a (tool, arguments). The
            # effect_id is position-only, so a provider re-proposing the same position with a different
            # tool or different arguments must NOT replay the recorded result nor re-run at a bound
            # position -- that would corrupt state and audit meaning (the auditor's round-2 finding).
            # Refuse on any drift; a legitimate deterministic resume re-proposes the SAME tool+args and
            # passes cleanly.
            tool_drift = row["tool"] != tool
            arg_drift = row["arguments_json"] != canonical_json(arguments).decode("utf-8")
            if tool_drift or arg_drift:
                what = "tool and arguments" if tool_drift and arg_drift else "tool" if tool_drift else "arguments"
                return "refuse", (
                    f"effect at this position was recorded for tool {row['tool']!r}; the current "
                    f"decision drifts in {what} -- refusing to replay or re-run a drifted effect, "
                    "reconcile or issue a new call instead"
                )
            if existing == "confirmed":
                stored = row["result_json"]
                return "replay", (json.loads(stored) if stored is not None else None)
            # `prepared`: intent recorded, never launched, and same tool+args -- safe to run.
        else:
            self.store.record_effect_prepared(
                eid, task_id, tool, canonical_json(arguments).decode("utf-8")
            )
        self.store.mark_effect_started(eid)
        return "run", None

    def _effect_refused(self, state, audit: AuditLog, decision: ProviderDecision, reason: str) -> tuple[bool, None]:
        self.metrics.increment("tools.failed")
        state.status = "failed"
        state.result = {"error": "tool effect refused"}
        audit.append("tool.refused", {"tool": decision.tool, "arguments": decision.arguments, "reason": reason})
        audit.append("agent.failed", state.result)
        return True, None

    def _approval_token(self, state, tool: str) -> ApprovalToken | None:
        approvals = state.memory.get("approvals")
        value = None
        if isinstance(approvals, dict):
            value = approvals.get(tool)
        elif isinstance(approvals, list):
            value = next((item for item in approvals if isinstance(item, dict) and item.get("tool") == tool), None)
        if value is None:
            return None
        if isinstance(value, ApprovalToken):
            return value
        # Section 5 #4: exact-schema + type validation (raises SecurityError on any malformation),
        # so a hand-built dict from untrusted memory can never crash run() via ApprovalToken(**value).
        return verified_approval_token(value)

    def _migration_attestation(self, decision: ProviderDecision) -> AttestationEvidence | None:
        if not isinstance(decision.content, dict):
            return None
        value = decision.content.get("attestation")
        if value is None:
            return None
        if isinstance(value, AttestationEvidence):
            return value
        if not isinstance(value, dict):
            raise SecurityError("migration attestation has invalid shape")
        return AttestationEvidence(**value)

    def _attest_migration_challenge(self, *, subject: str, audience: str, challenge: str) -> AttestationEvidence:
        # Section 4 #5 (finding 2): run the injected attester with a host-enforced timeout so a hung
        # attester cannot hold admission open. The worker is a daemon thread; on timeout admission fails
        # closed (nothing persisted) while the thread is abandoned (it cannot be force-killed, but it
        # never blocks admission and does not keep the process alive). `migration_attester_timeout=None`
        # is an explicit opt-out that calls the attester synchronously.
        attester = self.migration_attester
        if attester is None:  # guarded by the caller; re-checked so this helper is safe in isolation
            raise SecurityError("migration requires a challenge attestation but no attester is configured")
        timeout = self.migration_attester_timeout
        if timeout is None:
            return attester.attest(subject=subject, audience=audience, challenge=challenge)
        # Finding 2b: refuse (fail closed) rather than spawn a worker when the in-flight bound is
        # already saturated by earlier hung calls, so a flood of deliveries cannot grow threads without
        # limit. The permit is released by the worker itself (below), so a call that eventually returns
        # -- even past its timeout -- frees its slot; only truly-hung calls hold slots indefinitely.
        if not self._attester_slots.acquire(blocking=False):
            raise SecurityError("migration challenge attester capacity is exhausted")
        outcome: dict[str, Any] = {}

        def _invoke() -> None:
            try:
                outcome["value"] = attester.attest(subject=subject, audience=audience, challenge=challenge)
            except Exception as error:  # surfaced to the caller below (fail closed)
                outcome["error"] = error
            finally:
                self._attester_slots.release()

        worker = threading.Thread(target=_invoke, daemon=True)
        try:
            worker.start()
        except RuntimeError as error:
            # Section 12 #5: _invoke never ran, so its finally will never release the permit reserved
            # above. Release it here and fail closed (no attestation, nothing persisted).
            self._attester_slots.release()
            raise SecurityError("could not start the migration challenge attester") from error
        worker.join(timeout)
        if worker.is_alive():
            raise SecurityError("migration challenge attestation timed out")
        if "error" in outcome:
            raise outcome["error"]
        return outcome["value"]

    def _produce_challenge_evidence(self, envelope: AgentEnvelope) -> dict[str, Any]:
        # Section 4 #5: obtain + locally validate the destination's challenge evidence, returning it as a
        # dict for the receipt. Shared by first admission and by redelivery regeneration so a corrected
        # attester recovers from a bad first evidence. Fails closed (nothing persisted) on a missing,
        # failing, or locally-detectably-invalid attester output.
        if self.migration_attester is None:
            raise SecurityError("migration requires a challenge attestation but no attester is configured")
        try:
            evidence = self._attest_migration_challenge(
                subject=self.host_id,
                audience=envelope.previous_audit_host_id,
                challenge=envelope.permit.nonce,
            )
        except SecurityError:
            raise
        except Exception as error:
            # A flaky/erroring attester fails admission CLOSED (nothing persisted) as a SecurityError,
            # not an uncaught error out of run() (the EV-010 defect class).
            raise SecurityError("migration challenge attestation failed") from error
        if not isinstance(evidence, AttestationEvidence):
            raise SecurityError("migration attester returned invalid evidence")
        # Validate the attester's OWN output before it can be persisted, so a defective attester's
        # evidence is never frozen into the keep-first receipt store (which the source would reject
        # forever). The source's verify_migration_challenge stays the trust authority at settlement.
        self.attestation_policy.check_local_migration_evidence(
            evidence,
            subject=self.host_id,
            audience=envelope.previous_audit_host_id,
            challenge=envelope.permit.nonce,
        )
        return asdict(evidence)

    def _result(self, envelope, audit, migration=None):
        # No size guard here: _result runs only right after a _persist that already
        # sized this exact state against the output budget, so a guard here could
        # never fire -- and if a future call path ever reached it, it would raise out
        # of run() (the very uncaught-raise EV-010 removed). Persist is the one place
        # the checkpoint ceiling is enforced.
        checkpoint = asdict(envelope.state)
        # Section 4 #2: surface the receipt this run issued as a migration destination (None for
        # ordinary runs and on the source side), read from the store so it reflects what committed.
        # `envelope.state.task_id` here is the storage key: source-namespaced for a migration
        # admission (rewritten above, section 4 #7), the unchanged original for a local run -- either
        # way it matches the key store_migration_receipt used, so this lookup is always consistent.
        receipt = self.store.get_migration_receipt(envelope.state.task_id)
        return RunResult(envelope.state.status, envelope.state.task_id, envelope.state.result, checkpoint, audit.events, migration, migration_receipt=receipt)

    def _checkpoint_fits(self, effective, state) -> bool:
        # Mirrors the ceiling _persist enforces (effective.budget = min(permit, host)),
        # so the loop can foresee a persist that would refuse the checkpoint and turn it
        # into an honest terminal event rather than an uncaught raise.
        return len(canonical_json(asdict(state))) <= effective.budget.max_output_bytes

    def _terminalize_over_budget(self, envelope, effective, state, audit, persisted_events, decision, tool_ran, migration=None):
        # Collapse an over-budget terminal state to a bounded closed tombstone that is
        # provably <= the admitted checkpoint, so the closed persist always lands. The
        # admitted checkpoint already held the goal plus this working state, so goal +
        # empty memory + empty messages + a null result cannot exceed it -- and the
        # audit chain, not the checkpoint, is the durable record of what happened.
        ceiling = effective.budget.max_output_bytes
        oversized = len(canonical_json(asdict(state)))
        state.memory = {}
        state.messages = []
        if tool_ran and state.status == "running":
            # A successful tool's result overflowed the checkpoint and no failure has
            # been recorded yet (EV-010). The tool ran, so the effect status is unknown,
            # exactly as for a hard kill: a resume must not re-propose it.
            state.status = "failed"
            state.result = {"error": "checkpoint exceeds output budget after tool execution"}
            audit.append(
                "output.refused",
                {
                    "tool": _recordable_label(decision, "tool") if decision is not None else None,
                    "encoded_size": oversized,
                    "max_output_bytes": ceiling,
                    "effect_status": "unknown",
                },
            )
            audit.append("agent.failed", state.result)
        else:
            # The state is already terminal (a tool exception or hard kill, an oversized
            # completion, or step-exhaustion). Its cause -- including tool.killed with
            # effect_status "unknown" -- is already in the audit; keep the status and
            # the result when they fit, and record that the checkpoint was terminalized
            # under budget pressure with its working state dropped.
            audit.append(
                "checkpoint.terminalized",
                {
                    "status": state.status,
                    "encoded_size": oversized,
                    "max_output_bytes": ceiling,
                    "dropped": ["memory", "messages"],
                },
            )
        self.metrics.increment("checkpoints.terminalized")
        # Guarantee fit: with memory and messages emptied the checkpoint is the admitted
        # one minus its working state plus this result. If the result still tips it over
        # (a large kill reason or an oversized completion payload), drop it to null --
        # goal + empty memory + empty messages + null result is <= the admitted
        # checkpoint, which admitted under the ceiling with the goal already present.
        if len(canonical_json(asdict(state))) > ceiling:
            state.result = None
        # Pass `migration` through: an over-budget migration closes the source via
        # this branch (host.py comment above), so the outbox write must ride the same
        # close here too, or the exact data-loss hole reopens on the terminalize path.
        return self._persist(envelope, effective, state, audit, persisted_events, closed=True, migration=migration)

    def _record_run_status(self, status: str) -> None:
        self.metrics.increment(f"runs.{status}")
        if status == "failed":
            self.metrics.increment("runs.failed")

    @staticmethod
    def _is_encodable(value: Any) -> bool:
        # A value canonical_json cannot render -- a non-finite float (now that
        # allow_nan=False, finding #2), a reference cycle, or an unsupported type
        # (finding #7) -- must never be written into state: it would raise out of
        # _persist and leave the prior checkpoint status="running" and resumable,
        # exactly the failure class _terminalize_over_budget was built to eliminate.
        try:
            canonical_json(value)
        except (ValueError, TypeError, RecursionError):
            return False
        return True

    def _fail_unserializable(
        self, state, audit, source: str, tool: str | None = None, isolation_profile: dict[str, str] | None = None
    ) -> tuple[bool, None]:
        # Convert un-encodable provider/tool content into a clean, bounded terminal
        # failure at the boundary where it would enter state. state.result is a small
        # fixed dict that always encodes, so the closing _persist succeeds and the
        # task lands failed+closed instead of raising mid-run. Finding #7.
        self.metrics.increment("provider.rejected")
        state.status = "failed"
        state.result = {"error": "non-serializable content rejected", "source": source}
        details: dict[str, Any] = {"source": source, "reason": "content is not JSON-encodable"}
        if tool is not None:
            details["tool"] = tool
        # Section 7 PR 2b: when a SIDE-EFFECTING tool's output is non-serializable its effect also
        # settled `unknown`, so carry effect_status:"unknown" (round 2 -- consistent with tool.killed /
        # tool.failed) plus the same containment claim. isolation_profile is passed only for that
        # eid-present case, so it is the correct guard for both.
        if isolation_profile is not None:
            details["effect_status"] = "unknown"
            details["isolation_profile"] = isolation_profile
        audit.append("content.rejected", details)
        audit.append("agent.failed", state.result)
        return True, None

    @staticmethod
    def _require_wellformed_messages(state) -> None:
        # Section 8 (terminalization). provider_view()/project_tool_messages iterate
        # state.messages and call .get() on each entry, so a caller-supplied message that
        # is NOT a dict -- e.g. a validly signed envelope carrying messages=[42] -- would
        # raise AttributeError during view construction, AFTER admission, stranding the
        # checkpoint as `running` (view construction is outside the provider-failure
        # boundary). Reject a malformed messages list at the door, before the first
        # persist, so nothing is stored. Only the SHAPE is checked (a list of dicts);
        # message CONTENT is untrusted and projected/validated on the provider path.
        messages = state.messages
        if not isinstance(messages, list) or not all(isinstance(message, dict) for message in messages):
            raise SecurityError("state.messages must be a list of message objects")

    @staticmethod
    def _require_nonnegative_counters(state) -> None:
        # A bool is an int subclass and a float slips past a bare `>= 0` while still
        # arithmetic-working through `+= 1`, so exclude both -- same root cause as the
        # numeric-limit fix (Finding #2), kept consistent here.
        for name in ("step", "tool_calls"):
            value = getattr(state, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise SecurityError(f"migrated state has invalid {name} counter")

    def _audit_start(self, envelope: AgentEnvelope, original_task_id: str, *, fresh: bool) -> tuple[str, int, dict[str, Any] | None]:
        # `envelope.state.task_id` is the destination storage key (source-namespaced for a
        # migration, section 4 #7), so store lookups use it; `original_task_id` is the
        # source-signed id, used only to reconstruct the SOURCE's audit-head signature.
        stored = self.store.audit_head(envelope.state.task_id)
        if envelope.previous_audit_hash:
            if stored is not None and stored[0] != envelope.previous_audit_hash:
                raise SecurityError("envelope audit head does not match stored audit head")
            if stored is None:
                # A migration accepted onto a fresh local chain. The prior head is
                # signature-verified here but the local sequence restarts at 0, so
                # record the verified anchor (prior head hash + sequence + host) in
                # the first audit event. It lands inside the hashed event, making the
                # migration point durable and tamper-evident. Finding #3.
                self._verify_previous_audit_head(envelope, original_task_id)
                # Section 10 F2: also keep the source's PROOF (key id, signature, and the
                # original source-signed task id), so a later auditor can re-verify the
                # anchor from this destination database alone. Anchors written before this
                # carry only the first three fields and verify as `legacy-anchor`.
                anchor = {
                    "previous_audit_hash": envelope.previous_audit_hash,
                    "previous_audit_sequence": envelope.previous_audit_sequence,
                    "previous_audit_host_id": envelope.previous_audit_host_id,
                    "previous_audit_task_id": original_task_id,
                    "previous_audit_signature_key_id": envelope.previous_audit_signature_key_id,
                    "previous_audit_signature": envelope.previous_audit_signature,
                }
                return envelope.previous_audit_hash, 0, anchor
            return envelope.previous_audit_hash, stored[1], None
        if stored is not None:
            if fresh:
                # Fix 1 (1A): a fresh, non-migration admission writes the task's FIRST audit events, so it
                # can never find a chain already there. Finding one means the checkpoint and nonce rows
                # were removed (an insider replay of the original envelope) or another task owns this id.
                # Refuse before any work, instead of silently continuing the chain and running it again.
                raise SecurityError(_FRESH_WITH_HISTORY)
            return stored[0], stored[1], None
        return "", 0, None

    def _verify_previous_audit_head(self, envelope: AgentEnvelope, original_task_id: str) -> None:
        if (
            not envelope.previous_audit_host_id
            or not envelope.previous_audit_signature_key_id
            or not envelope.previous_audit_signature
            or envelope.previous_audit_sequence <= 0
        ):
            raise SecurityError("previous audit head signature is missing")
        # Finding S4-#1 (provenance splice): bind the anchor's host to the permit issuer.
        # verify_audit_head below already ties previous_audit_signature_key_id's identity.issuer
        # to previous_audit_host_id (via the payload host_id check on the Ed25519 path); without
        # this line an anchor validly signed by a DIFFERENT trusted, migration-capable host could
        # be spliced onto this permit and recorded as false lineage. Together this makes
        # previous_audit_host_id == permit.issuer == identity.issuer. A custom signer whose
        # verify_audit_head checks neither host_id nor usage relies on this equality alone.
        if envelope.previous_audit_host_id != envelope.permit.issuer:
            raise SecurityError("migration audit host does not match permit issuer")
        # A migration handoff is a distinct purpose from ordinary audit-head signing
        # (finding #5/#2): require the source key to carry the "migration" usage, so an
        # operator can scope a key to audit-only and it cannot mint migration handoffs.
        self.signer.verify_audit_head(
            envelope.previous_audit_signature_key_id,
            audit_head_payload(
                # The source signed its audit head over the ORIGINAL task id; the
                # destination reconstructs that exact payload here (section 4 #7).
                original_task_id,
                envelope.previous_audit_host_id,
                envelope.previous_audit_hash,
                envelope.previous_audit_sequence,
            ),
            envelope.previous_audit_signature,
            required_usage="migration",
        )

    def _persist(
        self,
        envelope: AgentEnvelope,
        effective,
        state,
        audit: AuditLog,
        persisted_events: int,
        consume_nonce: str | None = None,
        closed: bool = False,
        migration: dict[str, Any] | None = None,
        receipt_binding: dict[str, Any] | None = None,
    ) -> int:
        # Section 12 #1: atomically refuse (abandoned run) or record the checkpoint write as in flight.
        _run_progress.begin("persisting")
        checkpoint = asdict(state)
        encoded_size = len(canonical_json(checkpoint))
        # The checkpoint is host-owned state, and a migration can transport it to a
        # peer host, so its size ceiling must be the host minimum (effective.budget =
        # min(permit, host)), not the visitor's permit alone -- otherwise a narrower
        # host output budget is silently widened to the permit's, against "budgets
        # take the minimum". The nonce below still binds to envelope.permit, the
        # incoming permit that minted it.
        if encoded_size > effective.budget.max_output_bytes:
            raise SecurityError("checkpoint exceeds output budget")
        # Finding EV-008: nonce consumption, audit append, and the checkpoint-generation
        # compare-and-swap all commit or roll back together. save_checkpoint raises on a
        # stale or closed generation, so a replayed resume is rejected here — before any
        # provider decision, tool call, approval, or migration — and the nonce it tried
        # to reuse and the audit it tried to append are rolled back with it. The store
        # owns the generation; state.checkpoint_generation is only the CAS assertion.
        floor = self.audit_floor
        remote = self.remote_witness
        floor_advanced = False
        try:
            with self.store.transaction() as transaction:
                if floor is not None:
                    # Section 10 PR B, compare-before-use: inside the transaction and BEFORE signing, the
                    # database chain must not be behind or diverged from the floor. A refusal raises here
                    # and rolls back the nonce, events, and checkpoint together; the floor is untouched.
                    floor.check_head(
                        state.task_id,
                        transaction.audit_head(state.task_id),
                        lambda index: transaction.audit_event_hash(state.task_id, index),
                    )
                    # Auditor round 3: a task the floor has NEVER witnessed but that already has a chain
                    # (e.g. another host's task in a shared database, or one whose floor entry was lost)
                    # must verify STRICTLY before this save lets the floor record it. Otherwise the floor
                    # would witness the head of a chain that is itself invalid.
                    current_head = transaction.audit_head(state.task_id)
                    if current_head is not None and floor.witnessed_head(state.task_id) is None:
                        verdict = self.store.verify_audit_chain_status(state.task_id)
                        if not verdict.valid:
                            raise SecurityError(
                                f"task {state.task_id!r} is not in the audit floor and its chain does not verify "
                                f"({verdict.status}: {verdict.reason}); refusing to witness it"
                            )
                if consume_nonce is not None and not envelope.previous_audit_hash and transaction.audit_head(state.task_id) is not None:
                    # Fix 1 (1A), inside the admission transaction: the same rule as _audit_start, re-read
                    # with the nonce and the checkpoint CAS, so a chain written between that read and this
                    # commit is refused too. A migration admission is exempt here: _audit_start already
                    # requires its stored head, if any, to equal the envelope's previous head.
                    raise SecurityError(_FRESH_WITH_HISTORY)
                if consume_nonce is not None:
                    # Section 12 #4 (D2): the permit's expiry is stored with its nonce (never re-derived later).
                    transaction.consume_nonce(
                        consume_nonce, envelope.permit.subject, envelope.permit.audience, state.task_id,
                        expires_at=envelope.permit.expires_at,
                    )
                # Finding #3 (Option B): sign audit heads as v2 with an attested signed_at so
                # verification can be judged at signing time. One timestamp per persist; returned
                # alongside (key_id, signature) so the store persists it for later verification.
                # Section 12 #6: the signing time is a security timestamp -> the trusted clock.
                head_signed_at = trusted_now()
                # Section 12 #6: the durable time floor advances with the save (at most once per cadence;
                # Postgres uses the database clock and never waits on the floor row).
                advanced_floor = transaction.advance_time_floor(head_signed_at)
                # Finding #2 (runtime enforcement): fail closed if the audit-signing key stopped
                # being usable while the process ran (e.g. it expired past its expires_at, which
                # no on-disk file change would catch). We are about to sign a new audit head; if
                # the key can no longer sign one we refuse rather than write evidence that is
                # invalid from birth. Raising inside the transaction rolls back the nonce, the
                # audit append, and the checkpoint together -- a closing _persist that trips this
                # leaves the task in its prior (resumable) state, to be completed after a restart
                # with a usable key. A custom signer that exposes no registry is not checked here.
                audit_trust = getattr(self.signer, "registry", None)
                if audit_trust is not None and hasattr(audit_trust, "audit_signing_reason"):
                    signing_reason = audit_trust.audit_signing_reason(self.signer.key_id, now=head_signed_at)
                    if signing_reason is not None:
                        raise SecurityError(
                            f"audit-signing key {self.signer.key_id!r} is no longer usable ({signing_reason}); "
                            "refusing to sign a new audit head"
                        )
                transaction.append_audit_events(
                    state.task_id,
                    self.host_id,
                    audit.events[persisted_events:],
                    lambda head_hash, sequence: (
                        self.signer.key_id,
                        self.signer.sign_audit_head(state.task_id, self.host_id, head_hash, sequence, signed_at=head_signed_at),
                        head_signed_at,
                    ),
                )
                new_generation = transaction.save_checkpoint(
                    state.task_id, state, state.checkpoint_generation, closed,
                    # PM-001: recorded on the CREATE, compared on every later save, in this same
                    # transaction as the generation CAS.
                    owner=(envelope.permit.issuer, envelope.permit.subject),
                    # U7: on a migration admission, the authority the task arrived with. The store
                    # keeps it from the CREATE only, so passing it on later saves changes nothing.
                    authority_ceiling=(
                        _authority_ceiling_json(effective, envelope.manifest) if envelope.previous_audit_hash else None
                    ),
                )
                # Section 4 #2: the destination issues a signed migration receipt in the SAME
                # transaction that commits the admission checkpoint, so a crash can never leave a
                # task admitted without a receipt to prove it. Bound to the just-committed
                # generation and audit head; keep-first, so a duplicate delivery returns this same
                # receipt instead of re-executing. accepted_at is destination-set (recorded, not gated).
                if receipt_binding is not None:
                    receipt = self.signer.sign_migration_receipt(
                        migration_receipt_payload(
                            # Section 4 #7: the receipt payload carries the ORIGINAL task id (the
                            # source settles against its outbox row keyed on it); the receipt ROW
                            # below is stored under the source-namespaced state.task_id.
                            task_id=receipt_binding["original_task_id"],
                            source_host_id=receipt_binding["source_host_id"],
                            destination_host_id=self.host_id,
                            permit_nonce=receipt_binding["permit_nonce"],
                            envelope_digest=receipt_binding["envelope_digest"],
                            destination_checkpoint_generation=new_generation,
                            destination_audit_head=audit.head,
                            accepted_at=head_signed_at,
                            # Section 4 #5: present only for a challenge-required migration; part of the
                            # signed body, so the source can verify the destination's fresh evidence.
                            destination_attestation=receipt_binding.get("destination_attestation"),
                        )
                    )
                    transaction.store_migration_receipt(state.task_id, canonical_json(receipt).decode("utf-8"))
                # Section 1, finding #2: a migration's sealed destination envelope is
                # written to the outbox in the SAME transaction that closes the source
                # checkpoint. Either both commit or both roll back, so the source can
                # never be closed (un-resumable) while the migration is lost. The sealed
                # envelope was snapshotted in _apply_decision, so terminalizing the
                # source's own checkpoint here does not alter it. A dispatcher delivers it
                # later; duplicate delivery is safe (destination nonce/CAS reject replays).
                if migration is not None and closed:
                    transaction.enqueue_migration(
                        state.task_id, migration["permit"]["audience"], canonical_json(migration).decode("utf-8")
                    )
                if remote is not None:
                    # EV-013 (owner decision F1): the remote witness advances INSIDE this transaction, after
                    # everything the commit will contain and before the local floor. The advance names the
                    # receipt this database committed last, and the new receipt is stored here, in the same
                    # commit. A refusal (rolled-back / forked / ...) or an unreachable witness raises
                    # FloorError and rolls the whole save back; nothing local has been advanced yet. If the
                    # commit fails after this, the witness holds a pending advance the next save discards.
                    remote_head = transaction.audit_head(state.task_id)
                    remote.advance(
                        transaction,
                        {} if remote_head is None else {state.task_id: {"sequence": remote_head[1], "head_hash": remote_head[0]}},
                        advanced_floor or 0,
                    )
                if floor is not None and advanced_floor is not None:
                    # Section 12 #6: mirror the time floor OUTSIDE the database, so restoring an older
                    # database snapshot cannot also restore an older floor. Before the commit and before
                    # the head advance: a failure here rolls the save back with nothing witnessed.
                    # debt: a second signed floor-file write per advancing save (at most once a minute);
                    # upgrade to one combined write with advance_head when floor writes show up in save latency.
                    floor.advance_time_floor(advanced_floor)
                if floor is not None:
                    # Section 10 PR B (auditor round 2, High): the witness advances BEFORE the database
                    # commit, as the LAST step inside the transaction, so no commit is ever acknowledged
                    # that the floor has not already recorded. Advancing after the commit left a window
                    # (commit N+1, crash, restore N) that no evidence survived. A floor write failure
                    # raises here and rolls the whole transaction back -- nothing is committed.
                    new_head = transaction.audit_head(state.task_id)
                    if new_head is not None:
                        floor.advance_head(state.task_id, new_head[1], new_head[0])
                        floor_advanced = True
        except BaseException:
            if floor_advanced:
                # The floor recorded this head but the commit itself failed. The floor is now AHEAD of
                # the database: indistinguishable from "committed, then rolled back", so it is NEVER
                # lowered automatically. This task is refused until an operator runs `floor-reset`.
                logger.critical(
                    "audit floor advanced for task %s but the database commit failed: the floor is ahead of the "
                    "database and the task will be refused until an operator runs `portmark floor-reset`",
                    state.task_id,
                )
            raise
        state.checkpoint_generation = new_generation
        _run_progress.note(checkpoint_generation=new_generation, phase="persisted")
        return len(audit.events)
