from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from gyges.flow import (
    ROOT,
    chunks_for_bytes,
    chunks_to_bytes,
    generate_message_chunks,
    share_message_chunks,
)


PARTIES = ["P0", "P1", "P2", "P3"]


def client_name(client_id: int) -> str:
    return f"C{client_id}"


def hash_share(value: list[int], *, client: str, component: int) -> str:
    h = hashlib.sha256()
    h.update(client.encode("utf-8"))
    h.update(component.to_bytes(1, "little"))
    for item in value:
        h.update(item.to_bytes(8, "little"))
    return h.hexdigest()


def xor_mask(value: list[int], mask: int) -> list[int]:
    return [(item ^ mask) & ((1 << 64) - 1) for item in value]


@dataclass
class Transition:
    step: int
    protocol: str
    rule: str
    trigger: str
    before: dict[str, Any]
    after: dict[str, Any]
    explanation: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class MaliciousStateMachine:
    possible_corrupt_parties: set[str] = field(default_factory=lambda: set(PARTIES))
    honest_parties: set[str] = field(default_factory=set)
    corrupt_clients: set[str] = field(default_factory=set)
    client_conflicts: dict[str, list[set[str]]] = field(default_factory=dict)
    resolved_client_conflicts: list[dict[str, Any]] = field(default_factory=list)
    deferred_client_accusations: list[dict[str, Any]] = field(default_factory=list)
    deferred_party_accusations: list[dict[str, Any]] = field(default_factory=list)
    assumption_violations: list[dict[str, Any]] = field(default_factory=list)
    transitions: list[Transition] = field(default_factory=list)
    step: int = 0

    def snapshot(self) -> dict[str, Any]:
        return {
            "Pc": sorted(self.possible_corrupt_parties),
            "Ph": sorted(self.honest_parties),
            "Cc": sorted(self.corrupt_clients),
            "client_conflicts": {
                client: [sorted(group) for group in groups]
                for client, groups in sorted(self.client_conflicts.items())
            },
            "resolved_client_conflicts": list(self.resolved_client_conflicts),
            "deferred_client_accusations": list(self.deferred_client_accusations),
            "deferred_party_accusations": list(self.deferred_party_accusations),
            "assumption_violations": list(self.assumption_violations),
        }

    def emit(
        self,
        *,
        protocol: str,
        rule: str,
        trigger: str,
        before: dict[str, Any],
        explanation: str,
        evidence: dict[str, Any] | None = None,
    ) -> None:
        self.step += 1
        self.transitions.append(
            Transition(
                step=self.step,
                protocol=protocol,
                rule=rule,
                trigger=trigger,
                before=before,
                after=self.snapshot(),
                explanation=explanation,
                evidence=evidence or {},
            )
        )

    def refresh_honest_parties(self) -> None:
        self.honest_parties = set(PARTIES) - self.possible_corrupt_parties

    def record_assumption_violation(self, *, kind: str, evidence: dict[str, Any]) -> None:
        self.assumption_violations.append(
            {
                "kind": kind,
                "at_step": self.step + 1,
                "evidence": evidence,
            }
        )

    def resolve_pending_client_conflicts(
        self,
        *,
        trigger: str,
        evidence: dict[str, Any],
    ) -> None:
        if self.assumption_violations:
            return
        for client, groups in sorted(self.client_conflicts.items()):
            if client in self.corrupt_clients:
                continue
            honest_accusers = sorted(
                party
                for group in groups
                for party in group
                if party in self.honest_parties
            )
            if honest_accusers:
                before = self.snapshot()
                self.corrupt_clients.add(client)
                self.emit(
                    protocol="Pi_Blame",
                    rule="Rule-4/5/6",
                    trigger=trigger,
                    before=before,
                    explanation=(
                        "A pending server-client conflict is resolved after the accuser enters Ph. "
                        "Under the protocol assumption that honest parties never blame honest users, "
                        "the accused client is moved into Cc."
                    ),
                    evidence={
                        **evidence,
                        "client": client,
                        "honest_accusers": honest_accusers,
                        "pending_conflicts": [sorted(group) for group in groups],
                    },
                )
                continue
            known_corrupt_accusers = []
            remaining_groups = []
            for group in groups:
                group_accusers = sorted(party for party in group if party.startswith("P"))
                known_in_group = [
                    party
                    for party in group_accusers
                    if self.possible_corrupt_parties == {party}
                ]
                if known_in_group:
                    known_corrupt_accusers.extend(known_in_group)
                else:
                    remaining_groups.append(group)
            if not known_corrupt_accusers:
                continue
            before = self.snapshot()
            resolved = {
                "client": client,
                "known_corrupt_accusers": sorted(set(known_corrupt_accusers)),
                "reason": "known-corrupt-accuser",
                "pending_conflicts": [sorted(group) for group in groups],
            }
            self.resolved_client_conflicts.append(resolved)
            if remaining_groups:
                self.client_conflicts[client] = remaining_groups
            else:
                self.client_conflicts.pop(client, None)
            self.emit(
                protocol="Pi_Blame",
                rule="Rule-4/5/6",
                trigger=trigger,
                before=before,
                explanation=(
                    "A pending server-client conflict is resolved after the accuser is isolated "
                    "as the known corrupted relay. The client is not added to Cc; the flow "
                    "continues with repaired or dummy-safe shares."
                ),
                evidence={**evidence, **resolved},
            )

    def mark_client_corrupt(
        self, *, client: str, protocol: str, rule: str, trigger: str, evidence: dict[str, Any]
    ) -> str:
        before = self.snapshot()
        if self.assumption_violations:
            deferred = {
                "client": client,
                "rule": rule,
                "reason": "assumption-violation",
                "evidence": evidence,
            }
            self.deferred_client_accusations.append(deferred)
            self.emit(
                protocol=protocol,
                rule=rule,
                trigger=trigger,
                before=before,
                explanation=(
                    "The complaint pattern would identify the client under the protocol "
                    "one-corrupt-relay model. Because that model has already been violated "
                    "in this transcript, the artifact uses the dummy-safe flow action but "
                    "does not add the client to Cc."
                ),
                evidence={**evidence, "resolution": "deferred-after-assumption-violation"},
            )
            return "deferred-after-assumption-violation"
        self.corrupt_clients.add(client)
        self.emit(
            protocol=protocol,
            rule=rule,
            trigger=trigger,
            before=before,
            explanation=(
                "The complaint pattern contains an honest complaint under the one-corrupt-server "
                "assumption, so the client is moved into Cc and its message is replaced by a dummy."
            ),
            evidence={**evidence, "resolution": "client-corrupt-dummy"},
        )
        return "client-corrupt-dummy"

    def mark_party_corrupt(
        self, *, party: str, protocol: str, rule: str, trigger: str, evidence: dict[str, Any]
    ) -> None:
        before = self.snapshot()
        if self.assumption_violations:
            self.deferred_party_accusations.append(
                {
                    "party": party,
                    "rule": rule,
                    "reason": "assumption-violation",
                    "evidence": evidence,
                }
            )
            self.emit(
                protocol=protocol,
                rule=rule,
                trigger=trigger,
                before=before,
                explanation=(
                    "The transcript is already outside the static one-corrupt-relay "
                    "model. The party accusation is recorded, but Pc and Ph are not updated."
                ),
                evidence={**evidence, "resolution": "deferred-after-assumption-violation"},
            )
            return
        previous = set(self.possible_corrupt_parties)
        narrowed = previous & {party}
        if not narrowed:
            self.record_assumption_violation(
                kind="identified_party_outside_current_pc",
                evidence={
                    "previous_pc": sorted(previous),
                    "identified_party": party,
                    "source_protocol": protocol,
                    "source_rule": rule,
                    **evidence,
                },
            )
        self.possible_corrupt_parties = narrowed
        valid_reduction = bool(narrowed)
        if valid_reduction:
            self.refresh_honest_parties()
        self.emit(
            protocol=protocol,
            rule=rule,
            trigger=trigger,
            before=before,
            explanation=(
                "The server-side reduction identifies a single possible corrupted party; "
                "all other relay parties enter Ph."
            ),
            evidence=evidence,
        )
        if valid_reduction:
            self.resolve_pending_client_conflicts(
                trigger=f"{party} identified as corrupted; resolve pending honest-client complaints",
                evidence={"identified_party": party, "source_protocol": protocol, "source_rule": rule},
            )

    def party_conflict(
        self,
        *,
        left: str,
        right: str,
        protocol: str,
        rule: str,
        trigger: str,
        evidence: dict[str, Any],
    ) -> None:
        before = self.snapshot()
        if self.assumption_violations:
            self.deferred_party_accusations.append(
                {
                    "parties": sorted([left, right]),
                    "rule": rule,
                    "reason": "assumption-violation",
                    "evidence": evidence,
                }
            )
            self.emit(
                protocol=protocol,
                rule=rule,
                trigger=trigger,
                before=before,
                explanation=(
                    "The transcript is already outside the static one-corrupt-relay "
                    "model. The conflict is recorded, but Pc and Ph are not updated."
                ),
                evidence={**evidence, "resolution": "deferred-after-assumption-violation"},
            )
            return
        group = {left, right}
        previous = set(self.possible_corrupt_parties)
        narrowed = previous & group
        if not narrowed:
            self.record_assumption_violation(
                kind="disjoint_party_conflict",
                evidence={
                    "previous_pc": sorted(previous),
                    "conflict_group": sorted(group),
                    "source_protocol": protocol,
                    "source_rule": rule,
                    **evidence,
                },
            )
        self.possible_corrupt_parties = narrowed
        valid_reduction = bool(narrowed)
        if valid_reduction:
            self.refresh_honest_parties()
        self.emit(
            protocol=protocol,
            rule=rule,
            trigger=trigger,
            before=before,
            explanation=(
                "A two-party inconsistency creates a conflict group G={Pi,Pj}; "
                "the possible corrupted party set is reduced by Pc := Pc cap G."
            ),
            evidence=evidence,
        )
        if valid_reduction:
            self.resolve_pending_client_conflicts(
                trigger=f"party conflict {left},{right} reduced Pc; resolve pending honest-client complaints",
                evidence={"conflict_group": sorted(group), "source_protocol": protocol, "source_rule": rule},
            )

    def client_conflict(
        self,
        *,
        client: str,
        accuser: str,
        protocol: str,
        rule: str,
        trigger: str,
        evidence: dict[str, Any],
    ) -> str:
        before = self.snapshot()
        if accuser in self.honest_parties:
            self.corrupt_clients.add(client)
            resolution = "client-corrupt-by-honest-accuser"
            explanation = (
                "The accusing party is already in Ph; by the protocol rule honest parties "
                "do not blame honest users, so the client is added to Cc."
            )
        elif self.possible_corrupt_parties == {accuser}:
            resolution = "known-corrupt-accuser-contained"
            self.resolved_client_conflicts.append(
                {
                    "client": client,
                    "known_corrupt_accusers": [accuser],
                    "reason": "known-corrupt-accuser",
                    "pending_conflicts": [[client, accuser]],
                }
            )
            explanation = (
                "The accusing relay is already the unique member of Pc. The accusation is "
                "contained as known-cheater behavior, the client is not added to Cc, and the "
                "flow continues from a non-complaining server's copy."
            )
        else:
            resolution = "pending-ambiguous"
            self.client_conflicts.setdefault(client, []).append({client, accuser})
            explanation = (
                "A single server-client complaint leaves an ambiguity between the client "
                "and the complaining server; the share is repaired from a non-complaining server."
            )
        self.emit(
            protocol=protocol,
            rule=rule,
            trigger=trigger,
            before=before,
            explanation=explanation,
            evidence={**evidence, "resolution": resolution},
        )
        return resolution

    def reduce_repeated_client_conflicts(self, *, client: str) -> None:
        groups = self.client_conflicts.get(client, [])
        accusers = sorted({next(item for item in group if item.startswith("P")) for group in groups})
        if len(accusers) < 2 or client in self.corrupt_clients:
            return
        before = self.snapshot()
        if self.assumption_violations:
            self.deferred_client_accusations.append(
                {
                    "client": client,
                    "rule": "Rule-4/5/6",
                    "reason": "assumption-violation",
                    "accusers": accusers,
                    "conflict_groups": [sorted(g) for g in groups],
                }
            )
            self.emit(
                protocol="Pi_Blame",
                rule="Rule-4/5/6",
                trigger=f"repeated single complaints against {client} by {','.join(accusers)}",
                before=before,
                explanation=(
                    "Repeated singleton complaints would identify the client under the "
                    "one-corrupt-relay model. Because the model has already been violated, "
                    "the accusation is deferred and the client is not added to Cc."
                ),
                evidence={
                    "client": client,
                    "accusers": accusers,
                    "conflict_groups": [sorted(g) for g in groups],
                    "resolution": "deferred-after-assumption-violation",
                },
            )
            return
        self.corrupt_clients.add(client)
        self.emit(
            protocol="Pi_Blame",
            rule="Rule-4/5/6",
            trigger=f"repeated single complaints against {client} by {','.join(accusers)}",
            before=before,
            explanation=(
                "Repeated singleton WCS complaints reduce the ambiguity. With at most one "
                "corrupted relay party, two distinct server-client conflict pairs cannot both "
                "be false; the client is therefore marked corrupted. If one accuser is later "
                "shown malicious, the same transition corresponds to the symmetric Rule-5/6 cases."
            ),
            evidence={"client": client, "accusers": accusers, "conflict_groups": [sorted(g) for g in groups]},
        )


@dataclass(frozen=True)
class MaliciousConfig:
    name: str
    clients: int
    message_bytes: int
    seed: int
    output_dir: Path
    scenario: str = "all"


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def make_component_copies(
    *,
    client_id: int,
    component: int,
    message_bytes: int,
    seed: int,
) -> tuple[str, list[int], dict[str, list[int]], str]:
    chunks = chunks_for_bytes(message_bytes)
    message_chunks = generate_message_chunks(client_id, chunks, seed)
    shares = share_message_chunks(client_id, message_chunks, seed)
    client = client_name(client_id)
    canonical = shares[component]
    recipients = {
        party: list(canonical)
        for idx, party in enumerate(PARTIES)
        if idx != component
    }
    commitment = hash_share(canonical, client=client, component=component)
    return client, canonical, recipients, commitment


def run_wcs_check(
    state: MaliciousStateMachine,
    *,
    client_id: int,
    component: int,
    message_bytes: int,
    seed: int,
    corrupt_recipients: list[str] | None = None,
    false_complaints: list[str] | None = None,
    mask: int = 0x0101010101010101,
) -> dict[str, Any]:
    client, canonical, copies, commitment = make_component_copies(
        client_id=client_id,
        component=component,
        message_bytes=message_bytes,
        seed=seed,
    )
    corrupt_recipients = corrupt_recipients or []
    false_complaints = false_complaints or []
    for party in corrupt_recipients:
        copies[party] = xor_mask(copies[party], mask)

    complaints = []
    hashes = {}
    for party, value in copies.items():
        digest = hash_share(value, client=client, component=component)
        hashes[party] = digest
        if digest != commitment or party in false_complaints:
            complaints.append(party)

    evidence = {
        "client": client,
        "component": component,
        "commitment": commitment,
        "recipient_hashes": hashes,
        "complaints": complaints,
        "flag_c": len(complaints),
    }
    if len(complaints) >= 2:
        rule = "Rule-1" if len(complaints) == 3 else "Rule-2"
        resolution = state.mark_client_corrupt(
            client=client,
            protocol="Pi_WCS",
            rule=rule,
            trigger=f"{len(complaints)} servers reject the committed share copy",
            evidence=evidence,
        )
        repaired = [0] * len(canonical)
        action = "dummy"
    elif len(complaints) == 1:
        accuser = complaints[0]
        non_complainers = [party for party in copies if party != accuser]
        repaired = list(copies[non_complainers[0]])
        resolution = state.client_conflict(
            client=client,
            accuser=accuser,
            protocol="Pi_WCS",
            rule="Rule-3",
            trigger=f"one server rejects the committed share copy for {client}",
            evidence={**evidence, "repair_source": non_complainers[0]},
        )
        state.reduce_repeated_client_conflicts(client=client)
        action = "repair-from-non-complaining-server"
    else:
        repaired = canonical
        action = "accept"
        resolution = "accepted"

    return {
        "client": client,
        "component": component,
        "action": action,
        "flow_continues": True,
        "resolution": resolution,
        "complaints": complaints,
        "repaired_share_sha256": hash_share(repaired, client=client, component=component),
        "message_preview_hex": chunks_to_bytes(repaired, message_bytes).hex(),
    }


def run_rmc_three_copy(
    state: MaliciousStateMachine,
    *,
    bad_party: str,
    complaint_count: int,
    term: str,
) -> dict[str, Any]:
    value = [0xA5A5A5A5A5A5A5A5]
    copies = {"P0": list(value), "P1": list(value), "P2": list(value)}
    copies[bad_party] = xor_mask(copies[bad_party], 0xDEADBEEFDEADBEEF)
    good = [party for party, copy in copies.items() if copy == value]
    evidence = {
        "term": term,
        "copies": {party: [hex(item) for item in copy] for party, copy in copies.items()},
        "majority_value": [hex(item) for item in value],
        "complaints_against": bad_party,
        "flag_b2": complaint_count,
    }
    rule = "Rule-7" if complaint_count == 3 else "Rule-8"
    state.mark_party_corrupt(
        party=bad_party,
        protocol="Pi_RMC",
        rule=rule,
        trigger=f"{complaint_count} server-side complaints identify {bad_party}",
        evidence=evidence,
    )
    return {
        "term": term,
        "repair": "majority",
        "majority_holders": good,
        "bad_party": bad_party,
        "rule": rule,
    }


def run_rmc_cross_two_copy(
    state: MaliciousStateMachine,
    *,
    left: str,
    right: str,
    meaningful_from: str,
) -> dict[str, Any]:
    primary = [0x1111111111111111]
    secondary = [0x2222222222222222]
    state.party_conflict(
        left=left,
        right=right,
        protocol="Pi_RMC",
        rule="Rule-9",
        trigger=f"two-copy cross subterm disagreement between {left} and {right}",
        evidence={
            "left": left,
            "right": right,
            "flag_b2": 1,
            "candidate_from_left": [hex(item) for item in primary],
            "candidate_from_right": [hex(item) for item in secondary],
        },
    )
    cheater = right if meaningful_from == left else left
    state.mark_party_corrupt(
        party=cheater,
        protocol="Pi_Blame",
        rule="Rule-10",
        trigger=f"RMC candidate from {meaningful_from} is meaningful",
        evidence={
            "meaningful_from": meaningful_from,
            "cover_candidate_from": right if meaningful_from == left else left,
            "identified_party": cheater,
        },
    )
    return {
        "term": "cross",
        "repair": "two-candidates",
        "candidate_from_left_hex": chunks_to_bytes(primary, 8).hex(),
        "candidate_from_right_hex": chunks_to_bytes(secondary, 8).hex(),
        "meaningful_from": meaningful_from,
        "identified_party": cheater,
    }


def run_trace_policy_violation(state: MaliciousStateMachine, *, requester: str) -> dict[str, Any]:
    state.mark_party_corrupt(
        party=requester,
        protocol="Pi_4PT/Pi_Blame",
        rule="Rule-7",
        trigger=f"{requester} requests trace shares without satisfying policy D",
        evidence={
            "requester": requester,
            "policy_accept": False,
            "honest_responses": [party for party in PARTIES if party != requester],
            "flag_b2": 3,
        },
    )
    return {"trace_released": False, "identified_party": requester}


def run_amortized_client_reduction(
    state: MaliciousStateMachine,
    *,
    message_bytes: int,
    seed: int,
) -> dict[str, Any]:
    pending = run_wcs_check(
        state,
        client_id=4,
        component=3,
        message_bytes=message_bytes,
        seed=seed,
        corrupt_recipients=["P1"],
    )
    server_reduction = run_rmc_three_copy(
        state,
        bad_party="P0",
        complaint_count=2,
        term="later-output-term",
    )
    return {
        "pending_client_complaint": pending,
        "server_reduction": server_reduction,
        "amortized_resolution": state.snapshot(),
    }


def run_finite_server_reduction(
    state: MaliciousStateMachine,
    *,
    message_bytes: int,
    seed: int,
) -> dict[str, Any]:
    pending = run_wcs_check(
        state,
        client_id=5,
        component=3,
        message_bytes=message_bytes,
        seed=seed,
        corrupt_recipients=["P2"],
    )
    state.party_conflict(
        left="P0",
        right="P2",
        protocol="Pi_RMC",
        rule="Rule-9",
        trigger="first server-server inconsistency keeps two possible corrupted relays",
        evidence={"candidate_from_left": ["0x10"], "candidate_from_right": ["0x20"]},
    )
    after_first_conflict = state.snapshot()
    state.party_conflict(
        left="P1",
        right="P2",
        protocol="Pi_RMC",
        rule="Rule-9",
        trigger="second overlapping server-server inconsistency isolates P2",
        evidence={"candidate_from_left": ["0x30"], "candidate_from_right": ["0x40"]},
    )
    return {
        "pending_client_complaint": pending,
        "after_first_conflict": after_first_conflict,
        "after_second_conflict": state.snapshot(),
        "finite_resolution": state.snapshot(),
    }


def run_disjoint_server_conflict_counterexample(state: MaliciousStateMachine) -> dict[str, Any]:
    state.party_conflict(
        left="P0",
        right="P1",
        protocol="Pi_RMC",
        rule="Rule-9",
        trigger="first two-copy disagreement narrows Pc to P0/P1",
        evidence={"candidate_from_left": ["0x01"], "candidate_from_right": ["0x02"]},
    )
    state.party_conflict(
        left="P2",
        right="P3",
        protocol="Pi_RMC",
        rule="Rule-9",
        trigger="second disjoint disagreement would require another corrupted party",
        evidence={"candidate_from_left": ["0x03"], "candidate_from_right": ["0x04"]},
    )
    return {
        "counterexample_scope": "violates static at-most-one-corrupted-relay assumption",
        "state": state.snapshot(),
    }


def run_post_violation_conservative_client(
    state: MaliciousStateMachine,
    *,
    message_bytes: int,
    seed: int,
) -> dict[str, Any]:
    violation = run_disjoint_server_conflict_counterexample(state)
    post_violation_wcs = run_wcs_check(
        state,
        client_id=6,
        component=3,
        message_bytes=message_bytes,
        seed=seed,
        corrupt_recipients=["P0", "P1"],
    )
    return {
        "initial_violation": violation,
        "post_violation_wcs": post_violation_wcs,
        "conservative_state": state.snapshot(),
    }


def session(
    name: str,
    action: Callable[[MaliciousStateMachine], dict[str, Any]],
) -> dict[str, Any]:
    state = MaliciousStateMachine()
    result = action(state)
    return {
        "name": name,
        "result": result,
        "final_state": state.snapshot(),
        "transitions": [asdict(transition) for transition in state.transitions],
    }


def selected_sessions(config: MaliciousConfig) -> list[dict[str, Any]]:
    all_sessions = {
        "wcs-rule1": lambda: session(
            "wcs-rule1-three-complaints",
            lambda state: run_wcs_check(
                state,
                client_id=0,
                component=3,
                message_bytes=config.message_bytes,
                seed=config.seed,
                corrupt_recipients=["P0", "P1", "P2"],
            ),
        ),
        "wcs-rule2": lambda: session(
            "wcs-rule2-two-complaints",
            lambda state: run_wcs_check(
                state,
                client_id=1,
                component=3,
                message_bytes=config.message_bytes,
                seed=config.seed,
                corrupt_recipients=["P0", "P1"],
            ),
        ),
        "wcs-rule3": lambda: session(
            "wcs-rule3-single-complaint-repair",
            lambda state: run_wcs_check(
                state,
                client_id=2,
                component=3,
                message_bytes=config.message_bytes,
                seed=config.seed,
                false_complaints=["P0"],
            ),
        ),
        "wcs-reduction": lambda: session(
            "wcs-rule4-5-6-repeated-singletons",
            lambda state: {
                "first": run_wcs_check(
                    state,
                    client_id=3,
                    component=3,
                    message_bytes=config.message_bytes,
                    seed=config.seed,
                    corrupt_recipients=["P0"],
                ),
                "second": run_wcs_check(
                    state,
                    client_id=3,
                    component=2,
                    message_bytes=config.message_bytes,
                    seed=config.seed,
                    corrupt_recipients=["P1"],
                ),
            },
        ),
        "rmc-rule7": lambda: session(
            "rmc-rule7-three-server-complaints",
            lambda state: run_rmc_three_copy(
                state, bad_party="P0", complaint_count=3, term="trace-policy-or-bpc-share"
            ),
        ),
        "rmc-rule8": lambda: session(
            "rmc-rule8-majority-repair",
            lambda state: run_rmc_three_copy(
                state, bad_party="P2", complaint_count=2, term="diagonal-output-term"
            ),
        ),
        "rmc-rule9-10": lambda: session(
            "rmc-rule9-10-cross-two-candidates",
            lambda state: run_rmc_cross_two_copy(
                state, left="P0", right="P1", meaningful_from="P0"
            ),
        ),
        "trace-policy": lambda: session(
            "trace-policy-violation",
            lambda state: run_trace_policy_violation(state, requester="P0"),
        ),
        "amortized-reduction": lambda: session(
            "amortized-pending-client-resolution",
            lambda state: run_amortized_client_reduction(
                state,
                message_bytes=config.message_bytes,
                seed=config.seed,
            ),
        ),
        "finite-server-reduction": lambda: session(
            "finite-server-reduction",
            lambda state: run_finite_server_reduction(
                state,
                message_bytes=config.message_bytes,
                seed=config.seed,
            ),
        ),
        "counterexample-disjoint-pc": lambda: session(
            "counterexample-disjoint-server-conflicts",
            run_disjoint_server_conflict_counterexample,
        ),
        "post-violation-conservative-client": lambda: session(
            "post-violation-conservative-client",
            lambda state: run_post_violation_conservative_client(
                state,
                message_bytes=config.message_bytes,
                seed=config.seed,
            ),
        ),
    }
    default_scenarios = [
        "wcs-rule1",
        "wcs-rule2",
        "wcs-rule3",
        "wcs-reduction",
        "rmc-rule7",
        "rmc-rule8",
        "rmc-rule9-10",
        "trace-policy",
        "amortized-reduction",
        "finite-server-reduction",
    ]
    if config.scenario == "all":
        return [all_sessions[name]() for name in default_scenarios]
    if config.scenario not in all_sessions:
        raise SystemExit(f"unknown malicious scenario {config.scenario}")
    return [all_sessions[config.scenario]()]


def write_transcript(path: Path, sessions: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for item in sessions:
            for transition in item["transitions"]:
                row = {"session": item["name"], **transition}
                f.write(json.dumps(row, sort_keys=True) + "\n")


def write_summary(path: Path, *, config: MaliciousConfig, sessions: list[dict[str, Any]]) -> None:
    lines = [
        "# Gyges Malicious Handling",
        "",
        "## Scope",
        "",
        "This run exercises the malicious-state protocols outside the performance-critical shuffle path.",
        "Each session starts from `Pc=P`, `Ph=empty`, and `Cc=empty`, matching the static one-corrupt-server setting.",
        "",
        "## Sessions",
        "",
    ]
    for item in sessions:
        state = item["final_state"]
        rules = ", ".join(transition["rule"] for transition in item["transitions"])
        lines.append(f"- `{item['name']}`: rules `{rules}`; final `Pc={state['Pc']}`, `Ph={state['Ph']}`, `Cc={state['Cc']}`")
        if state.get("assumption_violations"):
            kinds = ", ".join(
                violation["kind"] for violation in state["assumption_violations"]
            )
            lines.append(f"  assumption violations: `{kinds}`")
        if state.get("deferred_client_accusations"):
            clients = ", ".join(
                item["client"] for item in state["deferred_client_accusations"]
            )
            lines.append(f"  deferred client accusations: `{clients}`")
        if state.get("deferred_party_accusations"):
            lines.append(
                f"  deferred party accusations: `{len(state['deferred_party_accusations'])}`"
            )
    lines.extend(
        [
            "",
            "## Protocol Mapping",
            "",
            "- `Pi_WCS`: commitment checking, complaint counter, dummy replacement, single-complaint repair.",
            "- `Pi_RMC`: majority repair for three-copy terms and two-candidate recovery for cross terms.",
            "- `Pi_Blame`: conflict-group creation, `Pc := Pc cap G`, `Ph := P - Pc`, and client set `Cc` updates.",
            "- `Pi_4PT`: policy-violating trace requests are converted into server blame events.",
            "",
        ]
    )
    path.write_text("\n".join(lines), encoding="utf-8")


def run_malicious(config: MaliciousConfig) -> dict[str, Any]:
    config.output_dir.mkdir(parents=True, exist_ok=True)
    sessions = selected_sessions(config)
    scenario = {
        "name": config.name,
        "clients": config.clients,
        "message_bytes": config.message_bytes,
        "seed": config.seed,
        "scenario": config.scenario,
        "protocols": ["Pi_WCS", "Pi_RMC", "Pi_Blame", "Pi_4PT"],
        "rules": [f"Rule-{idx}" for idx in range(1, 11)],
    }
    write_json(config.output_dir / "scenario.json", scenario)
    write_json(config.output_dir / "sessions.json", sessions)
    write_transcript(config.output_dir / "malicious-transcript.jsonl", sessions)
    write_summary(config.output_dir / "summary.md", config=config, sessions=sessions)
    covered = set()
    for item in sessions:
        for transition in item["transitions"]:
            rule = transition["rule"]
            if rule == "Rule-4/5/6":
                covered.update({"Rule-4", "Rule-5", "Rule-6"})
            else:
                covered.add(rule)
    return {
        "output_dir": str(config.output_dir),
        "sessions": len(sessions),
        "transitions": sum(len(item["transitions"]) for item in sessions),
        "rules_covered": sorted(covered, key=lambda item: int(item.split("-")[1])),
        "dummy_sessions": [
            item["name"]
            for item in sessions
            if json.dumps(item["result"], sort_keys=True).find("dummy") >= 0
        ],
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run Gyges malicious-state protocol scenarios")
    parser.add_argument("--name", default="malicious-demo")
    parser.add_argument("--clients", type=int, default=8)
    parser.add_argument("--message-bytes", type=int, default=32)
    parser.add_argument("--seed", type=lambda value: int(value, 0), default=0x4759474553)
    parser.add_argument(
        "--scenario",
        default="all",
        choices=[
            "all",
            "wcs-rule1",
            "wcs-rule2",
            "wcs-rule3",
            "wcs-reduction",
            "rmc-rule7",
            "rmc-rule8",
            "rmc-rule9-10",
            "trace-policy",
            "amortized-reduction",
            "finite-server-reduction",
            "counterexample-disjoint-pc",
            "post-violation-conservative-client",
        ],
    )
    parser.add_argument("--output-dir", type=Path)
    return parser


def config_from_args(args: argparse.Namespace) -> MaliciousConfig:
    if args.clients <= 0:
        raise SystemExit("--clients must be positive")
    if args.message_bytes <= 0:
        raise SystemExit("--message-bytes must be positive")
    output_dir = args.output_dir or (ROOT / "artifacts" / "malicious" / args.name)
    return MaliciousConfig(
        name=args.name,
        clients=args.clients,
        message_bytes=args.message_bytes,
        seed=args.seed,
        output_dir=output_dir,
        scenario=args.scenario,
    )


def main(argv: list[str] | None = None) -> None:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    print(json.dumps(run_malicious(config_from_args(args)), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
