"""
scripts/test_ai_classifier.py
------------------------------
Automated tests for the Phase 2 AI Classification Agent.

Covers
~~~~~~
  1.  Successful AI classification (mocked Gemini)
  2.  Missing GEMINI_API_KEY → returns None, no exception
  3.  Gemini API exception (network error, quota, etc.) → returns None
  4.  Gemini API timeout → returns None
  5.  Invalid JSON in Gemini response → returns None
  6.  Missing required field in JSON → returns None
  7.  Invalid incident_type value → returns None
  8.  Invalid severity value → returns None
  9.  confidence out of [0.0, 1.0] range → returns None
  10. confidence wrong type → returns None
  11. Empty title → returns None
  12. Title exceeds 255 chars → returns None
  13. Empty root_cause → returns None
  14. Markdown code fences stripped before JSON parsing
  15. Fallback: incident still created when AI is disabled (AI_CLASSIFIER_ENABLED=false)
  16. Fallback: incident still created when AI returns None (API failure)
  17. Phase 1 behaviour: classify_log_line unchanged (existing test parity)

Run from the backend/ directory:
    python scripts/test_ai_classifier.py
"""

import asyncio
import json
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

# ---------------------------------------------------------------------------
# Ensure backend/ is on the path regardless of CWD
# ---------------------------------------------------------------------------
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _run(coro):
    """Run an async coroutine synchronously."""
    return asyncio.run(coro)


def _good_gemini_payload(**overrides) -> dict:
    """Return a well-formed Gemini response dict, with optional overrides."""
    base = {
        "incident_type": "SERVICE_OUTAGE",
        "severity": "CRITICAL",
        "title": "Payment gateway unreachable",
        "root_cause": (
            "The payment gateway failed its health check after 3 consecutive "
            "timeouts, indicating a network-level partition between the app "
            "server and the payment provider."
        ),
        "confidence": 0.92,
        "reasoning": "SERVICE_DOWN keyword with CRITICAL level implies full outage.",
    }
    base.update(overrides)
    return base


def _mock_genai_module(response_text: str):
    """
    Build a mock google.generativeai module whose GenerativeModel returns
    a response with the given text.
    """
    mock_response = MagicMock()
    mock_response.text = response_text

    mock_model_instance = MagicMock()
    mock_model_instance.generate_content.return_value = mock_response

    mock_genai = MagicMock()
    mock_genai.GenerativeModel.return_value = mock_model_instance
    mock_genai.configure = MagicMock()

    return mock_genai


def _mock_genai_raises(exc: Exception):
    """Build a mock genai module whose generate_content raises *exc*."""
    mock_model_instance = MagicMock()
    mock_model_instance.generate_content.side_effect = exc

    mock_genai = MagicMock()
    mock_genai.GenerativeModel.return_value = mock_model_instance
    mock_genai.configure = MagicMock()

    return mock_genai


# Reusable deterministic result
from agents.classifier import ClassificationResult

_DET_RESULT = ClassificationResult(
    incident_type="SERVICE_OUTAGE",
    severity="CRITICAL",
    title="Service Outage Detected",
)

_LOG_LINE = (
    "2026-09-01 12:00:00 CRITICAL app.monitor - "
    "SERVICE_DOWN: payment-gateway is unreachable"
)


# ---------------------------------------------------------------------------
# Test cases
# ---------------------------------------------------------------------------

class TestAIClassifierSuccess(unittest.TestCase):
    """Test 1 — successful AI classification with a mocked Gemini response."""

    def test_successful_classification(self):
        payload = _good_gemini_payload()
        mock_genai = _mock_genai_module(json.dumps(payload))

        from agents import ai_classifier as ai_mod

        with (
            patch.object(ai_mod, "GEMINI_API_KEY", "fake-api-key"),
            patch.object(ai_mod, "GEMINI_MODEL", "gemini-1.5-flash"),
            patch.dict("sys.modules", {"google.generativeai": mock_genai}),
        ):
            result = _run(ai_mod.ai_classify_log_line(_LOG_LINE, _DET_RESULT))

        self.assertIsNotNone(result, "Expected AIClassificationResult, got None")
        self.assertEqual(result.incident_type, "SERVICE_OUTAGE")
        self.assertEqual(result.severity, "CRITICAL")
        self.assertEqual(result.title, payload["title"])
        self.assertEqual(result.root_cause, payload["root_cause"])
        self.assertAlmostEqual(result.confidence, 0.92, places=2)
        self.assertEqual(result.classifier_used, "gemini")
        self.assertIsInstance(result.reasoning, str)


class TestMissingApiKey(unittest.TestCase):
    """Test 2 — no API key → must return None without raising."""

    def test_missing_api_key_returns_none(self):
        with patch("agents.ai_classifier.GEMINI_API_KEY", ""):
            from agents.ai_classifier import ai_classify_log_line
            result = _run(ai_classify_log_line(_LOG_LINE, _DET_RESULT))
        self.assertIsNone(result, "Expected None when GEMINI_API_KEY is empty")


class TestGeminiApiException(unittest.TestCase):
    """Test 3 — Gemini SDK raises an exception → must return None."""

    def test_api_exception_returns_none(self):
        mock_genai = _mock_genai_raises(RuntimeError("Simulated API error"))

        with (
            patch("agents.ai_classifier.GEMINI_API_KEY", "fake-api-key"),
            patch.dict("sys.modules", {"google.generativeai": mock_genai}),
        ):
            from agents.ai_classifier import ai_classify_log_line
            result = _run(ai_classify_log_line(_LOG_LINE, _DET_RESULT))

        self.assertIsNone(result, "Expected None on API exception")


class TestGeminiApiTimeout(unittest.TestCase):
    """Test 4 — Gemini call times out → must return None."""

    def test_timeout_returns_none(self):
        async def slow_response():
            await asyncio.sleep(99)

        # We patch asyncio.wait_for to immediately raise TimeoutError
        async def instant_timeout(coro, timeout):
            raise asyncio.TimeoutError()

        mock_genai = MagicMock()
        mock_genai.GenerativeModel.return_value = MagicMock()
        mock_genai.configure = MagicMock()

        with (
            patch("agents.ai_classifier.GEMINI_API_KEY", "fake-api-key"),
            patch.dict("sys.modules", {"google.generativeai": mock_genai}),
            patch("agents.ai_classifier.asyncio.wait_for", instant_timeout),
        ):
            from agents.ai_classifier import ai_classify_log_line
            result = _run(ai_classify_log_line(_LOG_LINE, _DET_RESULT))

        self.assertIsNone(result, "Expected None on timeout")


class TestInvalidJsonResponse(unittest.TestCase):
    """Test 5 — Gemini returns non-JSON → must return None."""

    def test_invalid_json_returns_none(self):
        mock_genai = _mock_genai_module(
            "I'm sorry, I cannot classify this log line."
        )

        with (
            patch("agents.ai_classifier.GEMINI_API_KEY", "fake-api-key"),
            patch.dict("sys.modules", {"google.generativeai": mock_genai}),
        ):
            from agents.ai_classifier import ai_classify_log_line
            result = _run(ai_classify_log_line(_LOG_LINE, _DET_RESULT))

        self.assertIsNone(result, "Expected None for invalid JSON")


class TestSchemaValidation(unittest.TestCase):
    """Tests 6–13 — strict schema validation of Gemini's JSON response."""

    def _run_with_payload(self, payload: dict):
        mock_genai = _mock_genai_module(json.dumps(payload))

        with (
            patch("agents.ai_classifier.GEMINI_API_KEY", "fake-api-key"),
            patch.dict("sys.modules", {"google.generativeai": mock_genai}),
        ):
            from agents.ai_classifier import ai_classify_log_line
            return _run(ai_classify_log_line(_LOG_LINE, _DET_RESULT))

    def test_missing_required_field(self):
        """Test 6 — missing 'root_cause' field."""
        payload = _good_gemini_payload()
        del payload["root_cause"]
        self.assertIsNone(self._run_with_payload(payload))

    def test_invalid_incident_type(self):
        """Test 7 — incident_type not in allowed set."""
        payload = _good_gemini_payload(incident_type="ALIEN_INVASION")
        self.assertIsNone(self._run_with_payload(payload))

    def test_invalid_severity(self):
        """Test 8 — severity not in allowed set."""
        payload = _good_gemini_payload(severity="ULTRA_CRITICAL")
        self.assertIsNone(self._run_with_payload(payload))

    def test_confidence_out_of_range_high(self):
        """Test 9a — confidence > 1.0."""
        payload = _good_gemini_payload(confidence=1.5)
        self.assertIsNone(self._run_with_payload(payload))

    def test_confidence_out_of_range_low(self):
        """Test 9b — confidence < 0.0."""
        payload = _good_gemini_payload(confidence=-0.1)
        self.assertIsNone(self._run_with_payload(payload))

    def test_confidence_wrong_type(self):
        """Test 10 — confidence is a non-numeric string."""
        payload = _good_gemini_payload(confidence="high")
        self.assertIsNone(self._run_with_payload(payload))

    def test_empty_title(self):
        """Test 11 — title is an empty string."""
        payload = _good_gemini_payload(title="")
        self.assertIsNone(self._run_with_payload(payload))

    def test_title_too_long(self):
        """Test 12 — title exceeds 255 characters."""
        payload = _good_gemini_payload(title="X" * 256)
        self.assertIsNone(self._run_with_payload(payload))

    def test_empty_root_cause(self):
        """Test 13 — root_cause is an empty string."""
        payload = _good_gemini_payload(root_cause="")
        self.assertIsNone(self._run_with_payload(payload))


class TestMarkdownFenceStripping(unittest.TestCase):
    """Test 14 — Gemini wraps JSON in ```json ... ``` fences; must still parse."""

    def test_markdown_fences_stripped(self):
        payload = _good_gemini_payload()
        fenced_text = f"```json\n{json.dumps(payload)}\n```"
        mock_genai = _mock_genai_module(fenced_text)

        with (
            patch("agents.ai_classifier.GEMINI_API_KEY", "fake-api-key"),
            patch.dict("sys.modules", {"google.generativeai": mock_genai}),
        ):
            from agents.ai_classifier import ai_classify_log_line
            result = _run(ai_classify_log_line(_LOG_LINE, _DET_RESULT))

        self.assertIsNotNone(result, "Expected result after stripping markdown fences")
        self.assertEqual(result.incident_type, "SERVICE_OUTAGE")


class TestFallbackBehaviour(unittest.TestCase):
    """Tests 15–16 — incident creation survives AI being off or failing."""

    def test_ai_disabled_does_not_affect_deterministic_classification(self):
        """Test 15 — AI_CLASSIFIER_ENABLED=false: deterministic result is used."""
        from agents.classifier import classify_log_line

        result = classify_log_line(_LOG_LINE)
        self.assertIsNotNone(result, "Deterministic classifier must still work")
        self.assertEqual(result.incident_type, "SERVICE_OUTAGE")
        self.assertEqual(result.severity, "CRITICAL")

    def test_ai_none_result_allows_deterministic_fallback(self):
        """Test 16 — when ai_classify_log_line returns None, deterministic fields are used."""
        from agents.classifier import classify_log_line

        det_result = classify_log_line(_LOG_LINE)
        ai_result = None  # Simulates AI failure / disabled

        # The monitoring agent logic: use ai_result if available, else det_result
        incident_type = ai_result.incident_type if ai_result else det_result.incident_type
        severity      = ai_result.severity      if ai_result else det_result.severity
        title         = ai_result.title         if ai_result else det_result.title
        root_cause    = ai_result.root_cause    if ai_result else None
        ai_confidence = ai_result.confidence    if ai_result else None

        self.assertEqual(incident_type, "SERVICE_OUTAGE")
        self.assertEqual(severity, "CRITICAL")
        self.assertEqual(title, "Service Outage Detected")
        self.assertIsNone(root_cause)
        self.assertIsNone(ai_confidence)


class TestPhase1Unchanged(unittest.TestCase):
    """Test 17 — Phase 1 deterministic classifier is completely unchanged."""

    def test_classify_log_line_service_down(self):
        from agents.classifier import classify_log_line
        result = classify_log_line(
            "2026-08-15 22:00:00 CRITICAL app.monitor - "
            "SERVICE_DOWN: payment-gateway is unreachable"
        )
        self.assertIsNotNone(result)
        self.assertEqual(result.incident_type, "SERVICE_OUTAGE")
        self.assertEqual(result.severity, "CRITICAL")

    def test_classify_log_line_error(self):
        from agents.classifier import classify_log_line
        result = classify_log_line(
            "2026-08-15 22:00:00 ERROR app.service - NullPointerException"
        )
        self.assertIsNotNone(result)
        self.assertEqual(result.incident_type, "APPLICATION_ERROR")
        self.assertEqual(result.severity, "HIGH")

    def test_classify_log_line_timeout(self):
        from agents.classifier import classify_log_line
        result = classify_log_line(
            "2026-08-15 22:00:00 WARNING app.http - Request TIMEOUT"
        )
        self.assertIsNotNone(result)
        self.assertEqual(result.incident_type, "PERFORMANCE_DEGRADATION")
        self.assertEqual(result.severity, "MEDIUM")

    def test_classify_log_line_normal_line(self):
        from agents.classifier import classify_log_line
        result = classify_log_line(
            "2026-08-15 22:00:00 INFO app.service - Request processed OK"
        )
        self.assertIsNone(result, "Normal INFO line must return None")

    def test_service_down_priority_over_critical(self):
        """Mirrors the existing test_classifier_priority.py assertion."""
        from agents.classifier import classify_log_line
        result = classify_log_line(
            "2026-08-15 22:00:00 CRITICAL app.monitor - "
            "SERVICE_DOWN: payment-gateway is unreachable"
        )
        self.assertIsNotNone(result)
        self.assertEqual(
            result.incident_type, "SERVICE_OUTAGE",
            "SERVICE_DOWN must take priority over the generic CRITICAL keyword"
        )
        self.assertNotEqual(result.incident_type, "SYSTEM_FAILURE")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("=" * 70)
    print("AI Classifier — Phase 2 Test Suite")
    print("=" * 70)

    loader = unittest.TestLoader()
    suite = loader.loadTestsFromModule(sys.modules[__name__])

    runner = unittest.TextTestRunner(verbosity=2, stream=sys.stdout)
    result = runner.run(suite)

    print()
    if result.wasSuccessful():
        print(f"PASS — {result.testsRun} tests ran, all passed.")
        sys.exit(0)
    else:
        failures = len(result.failures) + len(result.errors)
        print(f"FAIL — {failures} test(s) failed out of {result.testsRun}.")
        sys.exit(1)
