#!/usr/bin/env python3
"""Tests for the in-toto predicate validators beyond SLSA/VSA/SVR/receipt."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from attestation import (  # noqa: E402
    AttestationError,
    PREDICATE_CYCLONEDX_V1,
    PREDICATE_LINK_V03,
    PREDICATE_RELEASE_V01,
    PREDICATE_RUNTIME_TRACE_V02,
    PREDICATE_SCAI_V03,
    PREDICATE_SPDX_LEGACY,
    PREDICATE_SPDX_V23,
    PREDICATE_SPDX_V3,
    PREDICATE_TEST_RESULT_V01,
    PREDICATE_VULNS_V01,
    PREDICATE_VULNS_V02,
    make_statement,
    summarize_statement,
    validate_cyclonedx,
    validate_link,
    validate_predicate,
    validate_release,
    validate_runtime_trace,
    validate_scai,
    validate_spdx,
    validate_statement,
    validate_test_result,
    validate_vulns,
)

DIGEST = "a" * 64
SUBJECT = [{"name": "app.tar.gz", "digest": {"sha256": DIGEST}}]


def _link(**overrides):
    predicate = {
        "name": "build",
        "command": ["make", "dist"],
        "materials": [{"name": "src/main.c", "digest": {"sha256": "b" * 64}}],
        "byproducts": {"stdout": "ok"},
        "environment": {"arch": "x86_64"},
    }
    predicate.update(overrides)
    return predicate


def _test_result(**overrides):
    predicate = {
        "result": "PASSED",
        "configuration": [{"name": "unit", "uri": "https://example.test/ci/1"}],
        "url": "https://example.test/ci/1/log",
        "passedTests": ["tests.test_a"],
        "warnedTests": [],
        "failedTests": [],
    }
    predicate.update(overrides)
    return predicate


def _runtime_trace(**overrides):
    predicate = {
        "monitor": {"type": "https://example.test/monitor/v1"},
        "monitoredProcess": {
            "hostID": "host-1",
            "type": "https://example.test/process/v1",
            "event": "execve",
        },
        "monitorLog": {
            "process": [{"pid": 1}],
            "network": [],
            "fileAccess": [{"name": "/etc/hosts", "digest": {"sha256": "c" * 64}}],
        },
    }
    predicate.update(overrides)
    return predicate


def _scai(**overrides):
    predicate = {
        "attributes": [
            {
                "attribute": "ATTESTATION_VERIFICATION",
                "target": {"name": "app.tar.gz", "digest": {"sha256": DIGEST}},
                "conditions": {"passed": True},
            }
        ],
        "producer": {"uri": "https://example.test/producer"},
    }
    predicate.update(overrides)
    return predicate


def _release(**overrides):
    predicate = {"purl": "pkg:pypi/dirgha-witness@0.1.0", "packageId": "pkg-1"}
    predicate.update(overrides)
    return predicate


def _vulns(**overrides):
    predicate = {
        "scanner": {
            "uri": "https://example.test/scanner",
            "version": "1.0.0",
            "db": {"uri": "https://example.test/db", "lastUpdate": "2026-12-27T00:00:00Z"},
            "result": [{"id": "CVE-2026-0001", "severity": "LOW"}],
        },
    }
    predicate.update(overrides)
    return predicate


def _spdx2(**overrides):
    predicate = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "dataLicense": "CC0-1.0",
        "documentNamespace": "https://example.test/spdx/app",
        "name": "app",
        "creationInfo": {"created": "2026-12-27T00:00:00Z", "creators": ["Tool: dirgha-witness"]},
        "packages": [{"name": "app", "SPDXID": "SPDXRef-Package-app"}],
    }
    predicate.update(overrides)
    return predicate


def _spdx3(**overrides):
    predicate = {
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": [{"type": "SpdxDocument", "name": "app"}],
    }
    predicate.update(overrides)
    return predicate


def _cyclonedx(**overrides):
    predicate = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "app",
                "hashes": [{"alg": "SHA-256", "content": DIGEST}],
            }
        },
        "components": [{"type": "library", "name": "dep"}],
    }
    predicate.update(overrides)
    return predicate


class LinkPredicateTest(unittest.TestCase):
    def test_valid_link(self):
        summary = validate_link(_link(), subjects=SUBJECT)
        self.assertEqual(summary.kind, "link")
        self.assertEqual(summary.name, "build")
        self.assertEqual(summary.command, ("make", "dist"))
        self.assertEqual(len(summary.materials), 1)
        self.assertEqual(summary.byproducts, {"stdout": "ok"})

    def test_link_requires_name_and_command(self):
        with self.assertRaises(AttestationError) as ctx:
            validate_link(_link(name=""))
        self.assertEqual(ctx.exception.code, "invalid_predicate")
        with self.assertRaises(AttestationError):
            validate_link(_link(command="make"))
        with self.assertRaises(AttestationError):
            validate_link(_link(command=[1]))

    def test_link_materials_require_name_and_digest_and_unique_names(self):
        with self.assertRaises(AttestationError) as ctx:
            validate_link(_link(materials=[{"name": "a", "uri": "https://example.test/a"}]))
        self.assertIn("name and digest", ctx.exception.detail)
        with self.assertRaises(AttestationError) as ctx:
            validate_link(
                _link(
                    materials=[
                        {"name": "a", "digest": {"sha256": "b" * 64}},
                        {"name": "a", "digest": {"sha256": "c" * 64}},
                    ]
                )
            )
        self.assertIn("duplicate", ctx.exception.detail)
        with self.assertRaises(AttestationError):
            validate_link(_link(materials={"a": {"sha256": "b" * 64}}))

    def test_link_subject_names_must_be_unique(self):
        with self.assertRaises(AttestationError) as ctx:
            validate_link(
                _link(),
                subjects=[{"name": "x", "digest": {"sha256": DIGEST}}, {"name": "x", "digest": {"sha256": "b" * 64}}],
            )
        self.assertIn("unique", ctx.exception.detail)

    def test_link_byproducts_and_environment_must_be_objects(self):
        with self.assertRaises(AttestationError):
            validate_link(_link(byproducts=[]))
        with self.assertRaises(AttestationError):
            validate_link(_link(environment="x"))


class TestResultPredicateTest(unittest.TestCase):
    def test_valid_test_result(self):
        summary = validate_test_result(_test_result())
        self.assertEqual(summary.result, "PASSED")
        self.assertEqual(summary.passed_tests, ("tests.test_a",))
        self.assertEqual(summary.url, "https://example.test/ci/1/log")

    def test_result_must_be_known(self):
        for value in ("passed", "SKIPPED", "", None):
            with self.assertRaises(AttestationError) as ctx:
                validate_test_result(_test_result(result=value))
            self.assertEqual(ctx.exception.path, "predicate.result")

    def test_configuration_is_required_and_descriptors_validated(self):
        predicate = _test_result()
        del predicate["configuration"]
        with self.assertRaises(AttestationError) as ctx:
            validate_test_result(predicate)
        self.assertEqual(ctx.exception.path, "predicate.configuration")
        with self.assertRaises(AttestationError):
            validate_test_result(_test_result(configuration=[{"name": "no-digest"}]))

    def test_test_lists_must_be_strings(self):
        with self.assertRaises(AttestationError):
            validate_test_result(_test_result(failedTests="tests.test_b"))
        with self.assertRaises(AttestationError):
            validate_test_result(_test_result(warnedTests=[1]))


class RuntimeTracePredicateTest(unittest.TestCase):
    def test_valid_runtime_trace(self):
        summary = validate_runtime_trace(_runtime_trace())
        self.assertEqual(summary.monitor_type, "https://example.test/monitor/v1")
        self.assertEqual(summary.host_id, "host-1")
        self.assertEqual(summary.process_count, 1)
        self.assertEqual(summary.network_count, 0)
        self.assertEqual(summary.file_access_count, 1)

    def test_monitor_type_must_be_uri(self):
        with self.assertRaises(AttestationError) as ctx:
            validate_runtime_trace(_runtime_trace(monitor={"type": "not a uri"}))
        self.assertEqual(ctx.exception.path, "predicate.monitor.type")

    def test_monitored_process_requires_host_and_event(self):
        with self.assertRaises(AttestationError):
            validate_runtime_trace(_runtime_trace(monitoredProcess={"type": "https://example.test/p/v1", "event": "x"}))
        with self.assertRaises(AttestationError):
            validate_runtime_trace(
                _runtime_trace(monitoredProcess={"hostID": "h", "type": "https://example.test/p/v1"})
            )

    def test_monitor_log_shapes(self):
        with self.assertRaises(AttestationError):
            validate_runtime_trace(_runtime_trace(monitorLog={"process": "nope"}))
        with self.assertRaises(AttestationError):
            validate_runtime_trace(_runtime_trace(monitorLog={"fileAccess": [{"name": "no-digest"}]}))
        summary = validate_runtime_trace(_runtime_trace(monitorLog={}))
        self.assertEqual(summary.file_access_count, 0)


class ScaiPredicateTest(unittest.TestCase):
    def test_valid_scai(self):
        summary = validate_scai(_scai())
        self.assertEqual(summary.attributes, ("ATTESTATION_VERIFICATION",))
        self.assertEqual(summary.producer["uri"], "https://example.test/producer")

    def test_attributes_required_and_non_empty(self):
        with self.assertRaises(AttestationError) as ctx:
            validate_scai({"attributes": []})
        self.assertEqual(ctx.exception.path, "predicate.attributes")
        with self.assertRaises(AttestationError):
            validate_scai({"attributes": [{}]})
        with self.assertRaises(AttestationError):
            validate_scai({"attributes": [{"attribute": "X", "target": {"name": "no-digest"}}]})
        with self.assertRaises(AttestationError):
            validate_scai({"attributes": [{"attribute": "X", "conditions": []}]})


class ReleasePredicateTest(unittest.TestCase):
    def test_valid_release(self):
        summary = validate_release(_release())
        self.assertEqual(summary.purl, "pkg:pypi/dirgha-witness@0.1.0")
        self.assertEqual(summary.package_id, "pkg-1")

    def test_purl_must_carry_type_name_and_version(self):
        for purl in ("dirgha-witness@0.1.0", "pkg:pypi/dirgha-witness", "pkg:pypi/dirgha-witness@", "pkg:/x@1", "pkg:pypi/@1"):
            with self.assertRaises(AttestationError) as ctx:
                validate_release({"purl": purl})
            self.assertEqual(ctx.exception.path, "predicate.purl")
        with self.assertRaises(AttestationError):
            validate_release({"purl": "pkg:pypi/x@1", "packageId": 7})


class VulnsPredicateTest(unittest.TestCase):
    def test_valid_vulns_v01_and_v02_shapes(self):
        summary = validate_vulns(_vulns())
        self.assertEqual(summary.vulnerability_ids, ("CVE-2026-0001",))
        self.assertEqual(summary.db_last_update, "2026-12-27T00:00:00Z")
        v02 = _vulns(
            scanner={
                "uri": "https://example.test/scanner",
                "db": {"lastUpdate": "2026-12-27T00:00:00Z"},
                "result": [{"vulnerability": {"id": "GHSA-xxxx-yyyy-zzzz"}}],
            }
        )
        self.assertEqual(validate_vulns(v02).vulnerability_ids, ("GHSA-xxxx-yyyy-zzzz",))

    def test_scanner_requires_uri_db_and_result(self):
        with self.assertRaises(AttestationError):
            validate_vulns({"scanner": {"db": {"lastUpdate": "2026-12-27T00:00:00Z"}, "result": []}})
        with self.assertRaises(AttestationError):
            validate_vulns({"scanner": {"uri": "https://example.test/s", "result": []}})
        with self.assertRaises(AttestationError):
            validate_vulns({"scanner": {"uri": "https://example.test/s", "db": {"lastUpdate": "2026-12-27T00:00:00Z"}}})
        with self.assertRaises(AttestationError):
            validate_vulns(
                {"scanner": {"uri": "https://example.test/s", "db": {"lastUpdate": "yesterday"}, "result": []}}
            )

    def test_result_entries_need_an_id(self):
        with self.assertRaises(AttestationError) as ctx:
            validate_vulns(
                {
                    "scanner": {
                        "uri": "https://example.test/s",
                        "db": {"lastUpdate": "2026-12-27T00:00:00Z"},
                        "result": [{"severity": "HIGH"}],
                    }
                }
            )
        self.assertIn("id", ctx.exception.detail)


class SpdxPredicateTest(unittest.TestCase):
    def test_valid_spdx_2_3(self):
        summary = validate_spdx(_spdx2(), version="2")
        self.assertEqual(summary.version, "SPDX-2.3")
        self.assertEqual(summary.name, "app")
        self.assertEqual(summary.package_count, 1)

    def test_spdx_2_requires_core_fields(self):
        for field in ("SPDXID", "dataLicense", "documentNamespace", "name", "creationInfo"):
            predicate = _spdx2()
            del predicate[field]
            with self.assertRaises(AttestationError):
                validate_spdx(predicate, version="2")
        with self.assertRaises(AttestationError):
            validate_spdx(_spdx2(spdxVersion="SPDX-3.0"), version="2")
        with self.assertRaises(AttestationError):
            validate_spdx(_spdx2(creationInfo={"created": "2026-12-27T00:00:00Z"}), version="2")
        with self.assertRaises(AttestationError):
            validate_spdx(_spdx2(packages="nope"), version="2")

    def test_valid_spdx_3(self):
        summary = validate_spdx(_spdx3(), version="3")
        self.assertEqual(summary.version, "3")
        self.assertEqual(summary.package_count, 1)
        with self.assertRaises(AttestationError):
            validate_spdx({"@graph": [{}]}, version="3")
        with self.assertRaises(AttestationError):
            validate_spdx({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []}, version="3")


class CycloneDxPredicateTest(unittest.TestCase):
    def test_valid_cyclonedx_with_matching_subject_hash(self):
        summary = validate_cyclonedx(_cyclonedx(), subjects=SUBJECT)
        self.assertEqual(summary.spec_version, "1.6")
        self.assertEqual(summary.version, 1)
        self.assertEqual(summary.component_count, 1)

    def test_cyclonedx_hash_must_match_a_subject_digest(self):
        with self.assertRaises(AttestationError) as ctx:
            validate_cyclonedx(_cyclonedx(), subjects=[{"name": "other", "digest": {"sha256": "d" * 64}}])
        self.assertIn("MUST match a subject digest", ctx.exception.detail)
        with self.assertRaises(AttestationError):
            validate_cyclonedx(_cyclonedx(), subjects=[{"name": "other", "digest": {"sha512": DIGEST}}])
        # Without subjects the association check is skipped.
        self.assertEqual(validate_cyclonedx(_cyclonedx()).kind, "cyclonedx")

    def test_cyclonedx_requires_bom_format_and_spec_version(self):
        with self.assertRaises(AttestationError) as ctx:
            validate_cyclonedx(_cyclonedx(bomFormat="SPDX"))
        self.assertEqual(ctx.exception.path, "predicate.bomFormat")
        for spec in ("2.0", "1", "1.x", 1.6):
            with self.assertRaises(AttestationError):
                validate_cyclonedx(_cyclonedx(specVersion=spec))
        with self.assertRaises(AttestationError):
            validate_cyclonedx(_cyclonedx(version=0))
        with self.assertRaises(AttestationError):
            validate_cyclonedx(_cyclonedx(version=True))
        with self.assertRaises(AttestationError):
            validate_cyclonedx(_cyclonedx(components={}))
        with self.assertRaises(AttestationError):
            validate_cyclonedx(_cyclonedx(metadata={"component": {"hashes": "nope"}}), subjects=SUBJECT)


class DispatchTest(unittest.TestCase):
    def test_validate_predicate_dispatches_every_new_type(self):
        cases = [
            (PREDICATE_LINK_V03, _link(), "link"),
            (PREDICATE_TEST_RESULT_V01, _test_result(), "test_result"),
            (PREDICATE_RUNTIME_TRACE_V02, _runtime_trace(), "runtime_trace"),
            (PREDICATE_SCAI_V03, _scai(), "scai"),
            (PREDICATE_RELEASE_V01, _release(), "release"),
            (PREDICATE_VULNS_V02, _vulns(), "vulns"),
            (PREDICATE_VULNS_V01, _vulns(), "vulns"),
            (PREDICATE_SPDX_V23, _spdx2(), "spdx"),
            (PREDICATE_SPDX_LEGACY, _spdx2(), "spdx"),
            (PREDICATE_SPDX_V3, _spdx3(), "spdx"),
            (PREDICATE_CYCLONEDX_V1, _cyclonedx(), "cyclonedx"),
        ]
        for predicate_type, predicate, kind in cases:
            with self.subTest(predicate_type=predicate_type):
                summary = validate_predicate(predicate_type, copy.deepcopy(predicate), subjects=SUBJECT)
                self.assertEqual(summary.kind, kind)

    def test_summarize_statement_passes_subjects_for_cyclonedx(self):
        statement = validate_statement(make_statement(SUBJECT, PREDICATE_CYCLONEDX_V1, _cyclonedx()))
        summary = summarize_statement(statement)
        self.assertEqual(summary["predicate"]["kind"], "cyclonedx")
        bad = validate_statement(
            make_statement([{"name": "other", "digest": {"sha256": "d" * 64}}], PREDICATE_CYCLONEDX_V1, _cyclonedx())
        )
        with self.assertRaises(AttestationError):
            summarize_statement(bad)

    def test_unknown_predicate_type_stays_opaque(self):
        summary = validate_predicate("https://example.test/predicate/v1", {"anything": True})
        self.assertEqual(summary.kind, "opaque")


if __name__ == "__main__":
    unittest.main()
