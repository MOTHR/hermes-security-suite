"""Issue #5 regression tests — BIC detector false positives + ISO 9362 validation.

Issue: https://github.com/MOTHR/hermes-security-suite/issues/5
Privacy-Shield 1.9.3 matched ``_BIC_RE`` against any 8/11-char uppercase
token: 83% of the masks in the reported session were BIC false positives.

Fix contract (ISO 9362):

(a) strict 8 or 11 characters,
(b) positions 5-6 must be an ISO 3166-1 alpha-2 country code,
(c) optional, operator-configurable context cues (SWIFT/BIC/IBAN).

TEST-FIRST: the ISSUE-5 baseline cases in TestIssue5BICFalsePositives were
written against the released 1.9.3 behaviour and fail before the fix.
"""

import re

import pytest

from privacy_shield.config import PrivacyShieldConfig
from privacy_shield.detectors.regex_detector import RegexPIIDetector


# The exact ten words from the Issue reproduction: every one is an 8-char
# uppercase word, none is a bank identifier code.
ISSUE5_BASELINE_WORDS = [
    "WORKFLOW",
    "SHUTDOWN",
    "DATABASE",
    "PASSWORD",
    "CONTINUE",
    "DOWNLOAD",
    "CATEGORY",
    "PLATFORM",
    "SETTINGS",
    "RESPONSE",
]

# Words masked in the delegated-transit evidence (Issue #5 comment):
# "STRONG REVIEWER", "ASYNC DELEGATION BATCH COMPLETE".
ISSUE5_TRANSIT_WORDS = ["REVIEWER", "COMPLETE"]


@pytest.fixture
def detector():
    return RegexPIIDetector()


@pytest.fixture
def bic_cue_detector():
    """Detector with context cues enabled (operator opt-in)."""
    return RegexPIIDetector(bic_context_cues=("BIC", "SWIFT", "IBAN"))


class TestIssue5BICFalsePositives:
    """Regression: ordinary uppercase words must never mask as BIC."""

    def test_issue5_baseline_ten_words(self, detector):
        for word in ISSUE5_BASELINE_WORDS:
            matches = [m for m in detector.scan(word) if m.type == "bic"]
            assert matches == [], f"False positive BIC for {word!r}"

    def test_issue5_transit_role_labels(self, detector):
        text = "ASYNC DELEGATION BATCH COMPLETE — STRONG REVIEWER"
        matches = [m for m in detector.scan(text) if m.type == "bic"]
        assert matches == [], "Role labels must not mask as BIC (Issue #5 comment)"

    def test_issue5_session_audit_line(self, detector):
        """Line quoted from the corrupted subagent result in Issue #5."""
        text = "line 117 of STRONG REVIEWER: fix applied"
        matches = [m for m in detector.scan(text) if m.type == "bic"]
        assert matches == []

    def test_issue5_realistic_text_now_clean(self, detector):
        """Multi-word uppercase prose without BIC context: zero bic masks."""
        text = "WORKFLOW SHUTDOWN PASSWORD REVIEWER"
        matches = [m for m in detector.scan(text) if m.type == "bic"]
        assert matches == []

    def test_issue5_baseline_count_in_mixed_text(self, detector):
        """83%-FP-baseline: 10 false-positive words in a config discussion."""
        text = " ".join(ISSUE5_BASELINE_WORDS)
        matches = [m for m in detector.scan(text) if m.type == "bic"]
        assert matches == [], "All 10 baseline words must be below FP threshold"


    def test_swift_code_extended_type_also_validated(self, detector):
        """The extended patterns emit the same loose regex as type
        'swift_code'; the ISO 9362 gate must cover that path too (found via
        the delegated-transit sanitizer flow)."""
        text = "BATCH COMPLETE STRONG REVIEWER"
        matches = [
            m for m in detector.scan(text)
            if m.type in ("bic", "swift_code")
        ]
        assert matches == []


class TestIssue5BICTruePositives:
    """Fix must not suppress genuine ISO 9362 BICs."""

    @pytest.mark.parametrize(
        "bic,expected",
        [
            ("DEUTDEFF", 8),          # DE — Germany
            ("COBADEFF", 8),          # DE — Commerzbank
            ("DEUTDEFF500", 11),      # DE — 11-char with branch code
            ("CHASUS33XXX", 11),      # US — Chase
            ("BNPAFRPP", 8),          # FR — BNP Paribas
            ("MIDLGB22XXX", 11),      # GB — HSBC
            ("BYLADEMM", 8),          # AT? BY — Belarusbank (BY)
            ("NWBKGB2L", 8),          # GB
        ],
    )
    def test_real_bics_still_match(self, detector, bic, expected):
        matches = [m for m in detector.scan(bic) if m.type == "bic"]
        assert matches, f"Real BIC {bic!r} masked away by the fix"
        assert matches[0].value == bic


class TestIssue5BICStrictShape:
    """ISO 9362 structural rules the loose regex never enforced."""

    def test_invalid_country_suffix_rejected(self, detector):
        # "WORKFLOW": positions 5-6 are "LO" — not a country code.
        matches = [m for m in detector.scan("WORKFLOW") if m.type == "bic"]
        assert matches == []

    def test_wrong_length_rejected(self, detector):
        for bogus in ("DEUTDEFF5", "DEUTDEFF50", "DEUTDEFF5000"):
            matches = [m for m in detector.scan(bogus) if m.type == "bic"]
            assert matches == [], f"Length-invalid {bogus!r} must not match"

    def test_country_slot_validation_is_real_country(self, detector):
        # Valid shape, but "QQ" is an unassigned ISO 3166 alpha-2 code.
        matches = [m for m in detector.scan("DEUTQQFF") if m.type == "bic"]
        assert matches == []


class TestIssue5BICContextCues:
    """Fix (c): operator-configurable context cues."""

    def test_cue_mode_requires_cue(self, bic_cue_detector):
        text = "Payment will route via DEUTDEFF tomorrow."
        matches = [m for m in bic_cue_detector.scan(text) if m.type == "bic"]
        assert matches == [], "Without a cue, BIC match must be dropped in cue mode"

    def test_cue_mode_accepts_bic_label(self, bic_cue_detector):
        text = "BIC: DEUTDEFF"
        matches = [m for m in bic_cue_detector.scan(text) if m.type == "bic"]
        assert matches and matches[0].value == "DEUTDEFF"

    def test_cue_mode_accepts_swift_label(self, bic_cue_detector):
        text = "Please send the SWIFT code DEUTDEFF500."
        matches = [m for m in bic_cue_detector.scan(text) if m.type == "bic"]
        assert matches and matches[0].value == "DEUTDEFF500"

    def test_cue_mode_accepts_iban_line(self, bic_cue_detector):
        """IBAN nearby in the same window keeps the BIC match."""
        text = "IBAN DE89370400440532013000 BIC DEUTDEFF"
        matches = [m for m in bic_cue_detector.scan(text) if m.type == "bic"]
        assert matches and matches[0].value == "DEUTDEFF"

    def test_cue_mode_case_insensitive(self, bic_cue_detector):
        text = "swift: DEUTDEFF"
        matches = [m for m in bic_cue_detector.scan(text) if m.type == "bic"]
        assert matches and matches[0].value == "DEUTDEFF"

    def test_default_detector_has_no_cue_gate(self, detector):
        """Cues default to disabled: country-code validation is the only gate."""
        config = PrivacyShieldConfig()
        assert config.bic_context_cues == ()

    def test_config_field_exists_for_yaml_override(self):
        config = PrivacyShieldConfig(bic_context_cues=("SWIFT",))
        assert "SWIFT" in config.bic_context_cues


# Reporter compound-word list (Issue #5 comment thread, 20.11.2026): offered
# as canonical blocklist additions. Empirically verified 2026-12-13 against
# main b8325c0 (v1.9.7): 33/34 words already blocked (word blocklist or the
# ISO 3166-1 country check); the single leak is SNAPSHOT (positions 5-6 =
# "SH", Saint Helena — a valid country code), which therefore must come
# from the word blocklist. MANIFEST and ENDPOINT are added as regression insurance
# even though the country check already rejects them.
# Real BICs from the same reporter verification (all must keep masking).
ISSUE5_REPORTER_REAL_BICS = [
    "DEUTDEFF500",       # DE — 11-char with branch code
    "CHASUS33XXX",       # US — Chase
    "NWBKGB2L",          # GB
    "BARCGB22",          # GB
    "GENODEF1S02",       # DE — 11-char
    "COBADEFF",          # DE — Commerzbank
    "BYLADEMM",          # BY — Belarusbank
]


class TestIssue5ReporterCompoundList:
    """Delta for the reporter's canonical compound-word list (20.11.2026)."""

    def test_snapshot_is_not_masked(self, detector):
        """SNAPSHOT must not mask: SH (Saint Helena) at positions 5-6 is a
        valid ISO 3166-1 code, so only the word blocklist can reject it."""
        for matches in (
            [m for m in detector.scan("SNAPSHOT") if m.type == "bic"],
            [
                m
                for m in detector.scan("SNAPSHOT")
                if m.type in ("bic", "swift_code")
            ],
        ):
            assert matches == [], "SNAPSHOT false positive must stay blocked"

    def test_swift_type_also_blocks_snapshot(self, detector):
        text = "SNAPSHOT SNAPSHOT SNAPSHOT"
        matches = [m for m in detector.scan(text) if m.type == "swift_code"]
        assert matches == []

    def test_manifest_and_endpoint_insurance(self, detector):
        for word in ("MANIFEST", "ENDPOINT"):
            matches = [
                m for m in detector.scan(word)
                if m.type in ("bic", "swift_code")
            ]
            assert matches == [], f"False positive BIC for {word!r}"

    def test_reporter_real_bics_still_mask(self, detector):
        for bic in ISSUE5_REPORTER_REAL_BICS:
            matches = [m for m in detector.scan(bic) if m.type == "bic"]
            assert matches, f"Real BIC {bic!r} masked away by the fix"
            assert matches[0].value == bic


class TestIssue5BICRegexShape:
    """The raw _BIC_RE must only emit 8/11-char candidates (fix (a))."""

    def test_regex_candidate_lengths(self):
        from privacy_shield.detectors import regex_detector as rd

        for candidate in rd._BIC_RE.finditer("WORKFLOWX REVIEWER2 DEUTDEFF DEUTDEFF500"):
            token = candidate.group(0)
            assert len(token) in (8, 11), token


class TestIssue5ScanTypesFastPath:
    """scan_types() (fast check) must apply the same ISO 9362 gate as scan().

    Fund 2026-12-13 (ad-hoc verification to t_ad1ed19d): the fast path only
    required ``pattern.search`` — SNAPSHOT/SHUTDOWN/DATABASE reported both
    ``bic`` and ``swift_code`` although scan() filters the same loose regex
    through _is_valid_bic_token (regex_detector.py, _scan_pattern_block).
    Pre-existing since v1.9.5 (ec49aa2), no production consumer found.
    """

    def test_scan_types_fast_path_applies_bic_gate(self, detector):
        for word in ("SNAPSHOT", "SHUTDOWN", "DATABASE"):
            types = detector.scan_types(word)
            assert "bic" not in types, f"Fast-path false positive bic for {word!r}"
            assert "swift_code" not in types, (
                f"Fast-path false positive swift_code for {word!r}"
            )

    def test_scan_types_still_reports_real_bics(self, detector):
        for bic in ("DEUTDEFF", "GENODEF1S02"):
            types = detector.scan_types(bic)
            assert {"bic", "swift_code"} <= types, (
                f"Fast path lost real BIC {bic!r}: got {types!r}"
            )
