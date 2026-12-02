"""Block model releases that lack multilingual, held-out validation evidence."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


REQUIRED_LANGUAGES = ("en", "fil", "taglish")


def release_failures(metrics: dict, *, min_f1: float, min_recall: float, min_precision: float, max_false_positive_rate: float) -> list[str]:
    failures: list[str] = []
    if "demo" in str(metrics.get("version", "")).casefold() or "synthetic" in str(metrics.get("version", "")).casefold():
        failures.append("demo or synthetic model versions cannot be released")
    if not metrics.get("dataset_validation", {}).get("production_eligible"):
        failures.append("dataset permission and diversity validation is missing or failed")
    if metrics.get("test_rows", 0) < 60:
        failures.append("held-out test set must contain at least 60 records")
    if not metrics.get("evaluation_protocol", {}).get("holdout_digest"):
        failures.append("held-out evaluation evidence is missing")
    scopes = {"overall": metrics}
    language_results = metrics.get("by_language", {})
    for language in REQUIRED_LANGUAGES:
        result = language_results.get(language)
        if not isinstance(result, dict):
            failures.append(f"{language} held-out evaluation is missing")
        else:
            scopes[language] = result
    for scope, result in scopes.items():
        if scope != "overall" and result.get("test_rows", 0) < 10:
            failures.append(f"{scope} has fewer than 10 held-out test records")
            continue
        if result.get("f1", 0) < min_f1:
            failures.append(f"{scope} F1 is below {min_f1}")
        if result.get("recall", 0) < min_recall:
            failures.append(f"{scope} recall is below {min_recall}")
        if result.get("precision", 0) < min_precision:
            failures.append(f"{scope} precision is below {min_precision}")
        if result.get("false_positive_rate", 1) > max_false_positive_rate:
            failures.append(f"{scope} false-positive rate exceeds {max_false_positive_rate}")
    scam_type_results = metrics.get("by_scam_type", {})
    for scam_type in ("phishing", "impersonation", "investment", "marketplace", "job", "loan", "delivery", "romance", "other"):
        result = scam_type_results.get(scam_type)
        if not isinstance(result, dict):
            failures.append(f"{scam_type} held-out evaluation is missing")
            continue
        if result.get("scam_test_rows", 0) < 10:
            failures.append(f"{scam_type} has fewer than 10 held-out scam records")
            continue
        if result.get("recall", 0) < min_recall:
            failures.append(f"{scam_type} recall is below {min_recall}")
        if result.get("precision", 0) < min_precision:
            failures.append(f"{scam_type} precision is below {min_precision}")
        if result.get("false_positive_rate", 1) > max_false_positive_rate:
            failures.append(f"{scam_type} false-positive rate exceeds {max_false_positive_rate}")
    unknown = metrics.get("unknown_link_performance", {})
    if not unknown.get("available"):
        failures.append("independent unknown-link evaluation is missing")
    elif not unknown.get("dataset_validation", {}).get("independent_from_training"):
        failures.append("unknown-link evaluation is not verified as independent from training")
    else:
        if unknown.get("test_rows", 0) < 60:
            failures.append("unknown-link evaluation must contain at least 60 records")
        for metric, minimum, label in (("f1", min_f1, "F1"), ("recall", min_recall, "recall"), ("precision", min_precision, "precision")):
            if unknown.get(metric, 0) < minimum:
                failures.append(f"unknown-link {label} is below {minimum}")
        if unknown.get("false_positive_rate", 1) > max_false_positive_rate:
            failures.append(f"unknown-link false-positive rate exceeds {max_false_positive_rate}")
        unknown_languages = unknown.get("by_language", {})
        for language in REQUIRED_LANGUAGES:
            result = unknown_languages.get(language)
            if not isinstance(result, dict) or result.get("test_rows", 0) < 10:
                failures.append(f"unknown-link {language} evaluation has fewer than 10 records")
    return failures


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("metrics", type=Path)
    parser.add_argument("--min-f1", type=float, default=.80)
    parser.add_argument("--min-recall", type=float, default=.85)
    parser.add_argument("--min-precision", type=float, default=.80)
    parser.add_argument("--max-false-positive-rate", type=float, default=.10)
    args = parser.parse_args()
    metrics = json.loads(args.metrics.read_text(encoding="utf-8"))
    failures = release_failures(metrics, min_f1=args.min_f1, min_recall=args.min_recall, min_precision=args.min_precision, max_false_positive_rate=args.max_false_positive_rate)
    if failures:
        raise SystemExit("Model release blocked: " + "; ".join(failures))
    print("Model release checks passed")


if __name__ == "__main__":
    main()
