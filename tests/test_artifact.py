from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "build" / "gyges_core"
sys.path.insert(0, str(ROOT / "src"))

from gyges.malicious import (  # noqa: E402
    MaliciousStateMachine,
    run_disjoint_server_conflict_counterexample,
    run_finite_server_reduction,
    run_post_violation_conservative_client,
    run_rmc_three_copy,
    run_wcs_check,
)
from gyges.tdx import (
    ConfigfsTsmQuoteProvider,
    binding_report_data,
    probe_tdx,
)  # noqa: E402


class GygesArtifactTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        subprocess.run(["make"], cwd=ROOT, check=True)

    def test_selftest(self) -> None:
        subprocess.run([str(CORE), "selftest"], cwd=ROOT, check=True)

    def test_direct_run(self) -> None:
        completed = subprocess.run(
            [
                str(CORE),
                "run",
                "--n",
                "128",
                "--message-bytes",
                "32",
                "--alpha",
                "6",
                "--threads",
                "1",
                "--verify-protocol-trace",
            ],
            cwd=ROOT,
            check=True,
            text=True,
            capture_output=True,
        )
        data = json.loads(completed.stdout)
        self.assertEqual(data["online_server_comm_mb"], 0)
        self.assertTrue(data["party_projection_valid"])
        self.assertTrue(data["shuffle_valid"])
        self.assertTrue(data["trace_valid"])

    def test_end_to_end_flow(self) -> None:
        out = ROOT / "artifacts" / "flows" / "unit-flow"
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT / "src")
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "gyges.cli",
                "flow",
                "--name",
                "unit-flow",
                "--clients",
                "96",
                "--message-bytes",
                "16",
                "--threads",
                "2",
                "--trace-row",
                "11",
                "--reports",
                "3",
                "--threshold",
                "2",
                "--output-dir",
                str(out),
            ],
            cwd=ROOT,
            check=True,
            text=True,
            capture_output=True,
            env=env,
        )
        result = json.loads(completed.stdout)
        self.assertEqual(result["online_server_shuffle_bytes"], 0)
        self.assertTrue(result["party_projection_valid"])
        self.assertTrue(result["shuffle_valid"])
        self.assertTrue(result["trace_valid"])
        self.assertTrue(result["duplicate_terms_match"])
        self.assertTrue(result["computed_reconstruction_matches_expected"])
        for name in [
            "scenario.json",
            "transcript.jsonl",
            "communication.csv",
            "input_messages.jsonl",
            "message_shares.jsonl",
            "shuffle_mapping.jsonl",
            "reconstructed_output.jsonl",
            "reconstruction-check.json",
            "published_messages.jsonl",
            "trace.json",
            "servers.json",
            "summary.md",
        ]:
            self.assertTrue((out / name).exists(), name)
        trace = json.loads((out / "trace.json").read_text(encoding="utf-8"))
        self.assertEqual(trace["row"], 11)
        self.assertFalse(trace["trace_aborted"])
        check = json.loads(
            (out / "reconstruction-check.json").read_text(encoding="utf-8")
        )
        self.assertEqual(check["reconstruction_source"], "computed-output-terms")
        self.assertTrue(check["matches_direct_permutation"])
        self.assertTrue(check["computed_reconstruction_matches_expected"])
        self.assertTrue(check["multiset_equal"])
        self.assertTrue(check["order_changed"])
        self.assertGreater(check["moved_messages"], 0)

    def test_plaintext_messages_are_shuffled_readably_over_tcp_cluster(self) -> None:
        out = ROOT / "artifacts" / "network" / "unit-plaintext-network"
        fixture = ROOT / "tests" / "fixtures" / "plaintext-messages.txt"
        expected = fixture.read_text(encoding="utf-8").splitlines()
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT / "src")
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "gyges.cli",
                "cluster",
                "--name",
                "unit-plaintext-network",
                "--clients",
                str(len(expected)),
                "--message-bytes",
                "32",
                "--threads",
                "2",
                "--trace-row",
                "3",
                "--reports",
                "3",
                "--threshold",
                "2",
                "--messages-file",
                str(fixture),
                "--output-dir",
                str(out),
            ],
            cwd=ROOT,
            check=True,
            text=True,
            capture_output=True,
            env=env,
        )
        result = json.loads(completed.stdout)
        self.assertTrue(result["input_output_multiset_equal"])
        self.assertTrue(result["network_reconstruction_valid"])
        self.assertEqual(result["reconstruction_source"], "computed-output-terms")
        self.assertTrue(result["order_changed"])

        input_rows = [
            json.loads(line)
            for line in (out / "input_messages.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
        ]
        output_rows = [
            json.loads(line)
            for line in (out / "reconstructed_output.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
        ]
        check = json.loads(
            (out / "reconstruction-check.json").read_text(encoding="utf-8")
        )
        self.assertEqual(check["reconstruction_source"], "computed-output-terms")
        self.assertTrue(check["valid"])
        self.assertFalse(check["mapping_exported"])
        input_text = [row["message_text"] for row in input_rows]
        output_text = [row["message_text"] for row in output_rows]
        self.assertEqual(input_text, expected)
        self.assertEqual(sorted(output_text), sorted(expected))
        self.assertNotEqual(output_text, expected)

    def test_localhost_network_flow(self) -> None:
        out = ROOT / "artifacts" / "network" / "unit-network"
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT / "src")
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "gyges.cli",
                "cluster",
                "--name",
                "unit-network",
                "--clients",
                "24",
                "--message-bytes",
                "16",
                "--threads",
                "2",
                "--trace-row",
                "5",
                "--reports",
                "3",
                "--threshold",
                "2",
                "--output-dir",
                str(out),
            ],
            cwd=ROOT,
            check=True,
            text=True,
            capture_output=True,
            env=env,
        )
        result = json.loads(completed.stdout)
        self.assertEqual(result["transport"], "tcp-framed-subprocess-nodes")
        self.assertEqual(result["helper_mode"], "native")
        self.assertEqual(len(result["server_nodes"]), 4)
        self.assertGreater(result["actual_framed_tcp_bytes"], 0)
        self.assertEqual(result["online_server_shuffle_bytes"], 0)
        self.assertTrue(result["duplicate_terms_match"])
        self.assertTrue(result["network_reconstruction_valid"])
        self.assertTrue(result["input_output_multiset_equal"])
        self.assertTrue(result["order_changed"])
        check = json.loads(
            (out / "reconstruction-check.json").read_text(encoding="utf-8")
        )
        self.assertEqual(check["reconstruction_source"], "computed-output-terms")
        self.assertTrue(check["valid"])
        self.assertFalse(check["mapping_exported"])
        self.assertFalse((out / "shuffle_mapping.jsonl").exists())
        scenario = json.loads((out / "scenario.json").read_text(encoding="utf-8"))
        self.assertEqual(scenario["helper"]["mode"], "native")
        self.assertIn("base_commitment", scenario["helper"])
        self.assertNotIn("base", scenario["helper"])
        for name in [
            "network-transcript.jsonl",
            "network-communication.csv",
            "network-communication-summary.json",
            "network-servers.json",
            "reconstructed_output.jsonl",
            "reconstruction-check.json",
            "summary.md",
        ]:
            self.assertTrue((out / name).exists(), name)

    def test_tdx_binding_covers_nonce_token_and_tls_certificate(self) -> None:
        nonce = bytes(range(32))
        token = "11" * 32
        certificate = b"test-certificate-der"
        report_data = binding_report_data(nonce, token, certificate)
        self.assertEqual(len(report_data), 64)
        self.assertNotEqual(
            report_data,
            binding_report_data(bytes(reversed(nonce)), token, certificate),
        )
        self.assertNotEqual(
            report_data, binding_report_data(nonce, "22" * 32, certificate),
        )
        self.assertNotEqual(
            report_data, binding_report_data(nonce, token, certificate + b"x"),
        )

    def test_tdx_probe_is_structured(self) -> None:
        result = probe_tdx()
        self.assertEqual(result.report_root, "/sys/kernel/config/tsm/report")
        self.assertIsInstance(result.configfs_available, bool)
        self.assertIsInstance(result.quote_generation_available, bool)

    def test_tdx_quote_provider_fails_closed_without_configfs(self) -> None:
        provider = ConfigfsTsmQuoteProvider(ROOT / "artifacts" / "missing-tsm-root")
        with self.assertRaisesRegex(
            RuntimeError, "TSM report interface is unavailable"
        ):
            provider.quote(bytes(64))

    def test_gpu_probe_is_structured(self) -> None:
        out = ROOT / "artifacts" / "gpu" / "unit-probe.json"
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT / "src")
        completed = subprocess.run(
            [sys.executable, "-m", "gyges.cli", "gpu-probe", "--output", str(out),],
            cwd=ROOT,
            check=True,
            text=True,
            capture_output=True,
            env=env,
        )
        result = json.loads(completed.stdout)
        self.assertIn("cuda_available", result)
        self.assertIn("piranha_adapter_installed", result)
        self.assertIn("can_run", result)
        self.assertIn("reasons", result)
        self.assertTrue(out.exists())

    def test_malicious_state_machine_flow(self) -> None:
        out = ROOT / "artifacts" / "malicious" / "unit-malicious"
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT / "src")
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "gyges.cli",
                "malicious",
                "--name",
                "unit-malicious",
                "--clients",
                "8",
                "--message-bytes",
                "16",
                "--output-dir",
                str(out),
            ],
            cwd=ROOT,
            check=True,
            text=True,
            capture_output=True,
            env=env,
        )
        result = json.loads(completed.stdout)
        self.assertEqual(result["sessions"], 10)
        for rule in [f"Rule-{idx}" for idx in range(1, 11)]:
            self.assertIn(rule, result["rules_covered"])
        self.assertTrue((out / "sessions.json").exists())
        self.assertTrue((out / "malicious-transcript.jsonl").exists())
        sessions = json.loads((out / "sessions.json").read_text(encoding="utf-8"))
        by_name = {item["name"]: item for item in sessions}
        for item in sessions:
            self.assertFalse(item["final_state"]["assumption_violations"], item["name"])
            self.assertFalse(
                item["final_state"]["deferred_client_accusations"], item["name"]
            )
            self.assertFalse(
                item["final_state"]["deferred_party_accusations"], item["name"]
            )
        self.assertEqual(
            by_name["wcs-rule1-three-complaints"]["final_state"]["Cc"], ["C0"],
        )
        self.assertEqual(
            by_name["rmc-rule9-10-cross-two-candidates"]["final_state"]["Pc"], ["P1"],
        )
        self.assertIn(
            "P0", by_name["rmc-rule9-10-cross-two-candidates"]["final_state"]["Ph"],
        )
        amortized = by_name["amortized-pending-client-resolution"]
        self.assertEqual(amortized["final_state"]["Pc"], ["P0"])
        self.assertIn("P1", amortized["final_state"]["Ph"])
        self.assertIn("C4", amortized["final_state"]["Cc"])
        self.assertFalse(amortized["final_state"]["assumption_violations"])
        finite = by_name["finite-server-reduction"]
        self.assertEqual(finite["final_state"]["Pc"], ["P2"])
        self.assertNotIn("C5", finite["final_state"]["Cc"])
        self.assertFalse(finite["final_state"]["client_conflicts"])
        self.assertEqual(
            finite["final_state"]["resolved_client_conflicts"][0]["reason"],
            "known-corrupt-accuser",
        )

    def test_malicious_pending_client_conflict_resolves_after_pc_reduction(
        self,
    ) -> None:
        state = MaliciousStateMachine()
        run_wcs_check(
            state,
            client_id=4,
            component=3,
            message_bytes=16,
            seed=0x4759474553,
            corrupt_recipients=["P1"],
        )
        self.assertNotIn("C4", state.corrupt_clients)
        self.assertEqual(len(state.client_conflicts["C4"]), 1)

        run_rmc_three_copy(
            state, bad_party="P0", complaint_count=2, term="later-output-term",
        )
        self.assertEqual(state.possible_corrupt_parties, {"P0"})
        self.assertIn("P1", state.honest_parties)
        self.assertIn("C4", state.corrupt_clients)
        self.assertFalse(state.assumption_violations)
        self.assertEqual(state.transitions[-1].rule, "Rule-4/5/6")

    def test_malicious_disjoint_server_conflicts_flag_model_violation(self) -> None:
        state = MaliciousStateMachine()
        result = run_disjoint_server_conflict_counterexample(state)
        self.assertEqual(
            result["counterexample_scope"],
            "violates static at-most-one-corrupted-relay assumption",
        )
        self.assertEqual(state.possible_corrupt_parties, set())
        self.assertTrue(state.assumption_violations)
        self.assertEqual(
            state.assumption_violations[0]["kind"], "disjoint_party_conflict"
        )

    def test_malicious_finite_server_reduction_contains_known_cheater_complaint(
        self,
    ) -> None:
        state = MaliciousStateMachine()
        result = run_finite_server_reduction(
            state, message_bytes=16, seed=0x4759474553,
        )
        self.assertTrue(result["pending_client_complaint"]["flow_continues"])
        self.assertEqual(
            result["pending_client_complaint"]["resolution"], "pending-ambiguous"
        )
        self.assertEqual(state.possible_corrupt_parties, {"P2"})
        self.assertIn("P0", state.honest_parties)
        self.assertIn("P1", state.honest_parties)
        self.assertNotIn("C5", state.corrupt_clients)
        self.assertFalse(state.client_conflicts)
        self.assertEqual(
            state.resolved_client_conflicts[0]["known_corrupt_accusers"], ["P2"]
        )
        self.assertEqual(state.transitions[-1].rule, "Rule-4/5/6")

    def test_malicious_model_violation_defers_client_blame(self) -> None:
        state = MaliciousStateMachine()
        result = run_post_violation_conservative_client(
            state, message_bytes=16, seed=0x4759474553,
        )
        self.assertTrue(state.assumption_violations)
        self.assertTrue(result["post_violation_wcs"]["flow_continues"])
        self.assertEqual(
            result["post_violation_wcs"]["resolution"],
            "deferred-after-assumption-violation",
        )
        self.assertEqual(result["post_violation_wcs"]["action"], "dummy")
        self.assertNotIn("C6", state.corrupt_clients)
        self.assertEqual(state.deferred_client_accusations[0]["client"], "C6")


if __name__ == "__main__":
    unittest.main()
