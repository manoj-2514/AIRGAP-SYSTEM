"""Offline unit tests for retrieval, metrics, and report generation."""

import json
import math
import tempfile
import unittest
from pathlib import Path

from rag_evaluation import (build_report, evaluate_query, tfidf_ranker,
                            validate_dataset, write_reports)
from rag_retrieval_comparison import bm25_ranker
from rag_visualization import GLYPHS, generate_charts


BASE = Path(__file__).parent


def sample():
    return {
        "documents": [{"id": "A", "passage": "amber amber books"},
                      {"id": "B", "passage": "cedar workshop"}],
        "questions": [
            {"id": "Q1", "question": "amber books", "answer_present": True, "relevant_document_ids": ["A"]},
            {"id": "Q2", "question": "amber opening", "answer_present": False, "relevant_document_ids": []},
        ],
    }


class MetricTests(unittest.TestCase):
    def test_metrics_and_deduplication(self):
        result = evaluate_query(["X", "A", "A", "B"], ["A", "B"], 2)
        self.assertEqual(result["top_k"], ["X", "A"])
        self.assertEqual(result["precision_at_k"], 0.5)
        self.assertEqual(result["recall_at_k"], 0.5)
        self.assertEqual(result["f1_at_k"], 0.5)
        self.assertEqual(result["hit_rate_at_k"], 1)
        self.assertEqual(result["reciprocal_rank"], 0.5)
        self.assertAlmostEqual(result["average_precision"], 7 / 12)
        self.assertAlmostEqual(result["ndcg_at_k"], (1 / math.log2(3)) / (1 + 1 / math.log2(3)))
        self.assertEqual(result["missing_relevant_ids"], ["B"])
        self.assertEqual(result["irrelevant_top_k"], ["X"])

    def test_empty_results(self):
        result = evaluate_query([], ["A"], 3)
        for key in ("precision_at_k", "recall_at_k", "f1_at_k", "hit_rate_at_k",
                    "ndcg_at_k", "average_precision", "reciprocal_rank"):
            self.assertEqual(result[key], 0)
        self.assertEqual(result["missing_relevant_ids"], ["A"])

    def test_unanswerable_metrics_are_undefined(self):
        result = evaluate_query(["A"], [], 2)
        self.assertIsNone(result["precision_at_k"])
        self.assertIsNone(result["average_precision"])
        self.assertEqual(result["irrelevant_top_k"], ["A"])

    def test_full_rank_and_cutoff_differ(self):
        result = evaluate_query(["X", "Y", "A"], ["A"], 2)
        self.assertEqual(result["reciprocal_rank_at_k"], 0)
        self.assertEqual(result["reciprocal_rank"], 1 / 3)
        self.assertEqual(result["average_precision"], 1 / 3)
        with self.assertRaises(ValueError):
            evaluate_query([], [], 0)


class RetrievalTests(unittest.TestCase):
    def test_rankings_and_ties(self):
        docs = [{"id": "B", "passage": "amber"}, {"id": "A", "passage": "amber"},
                {"id": "C", "passage": "cedar"}]
        for factory in (tfidf_ranker, bm25_ranker):
            with self.subTest(factory=factory.__name__):
                rank = factory(docs)
                self.assertEqual([doc for doc, _ in rank("amber")], ["A", "B"])
                self.assertEqual(rank("unknown"), [])
                self.assertEqual(rank("amber", 100), [])

    def test_bm25_term_frequency_and_length(self):
        docs = [{"id": "A", "passage": "amber amber"},
                {"id": "B", "passage": "amber cedar cedar cedar"}]
        self.assertEqual(bm25_ranker(docs)("amber")[0][0], "A")
        with self.assertRaises(ValueError):
            bm25_ranker(docs, b=2)

    def test_threshold_inclusive(self):
        for factory in (tfidf_ranker, bm25_ranker):
            rank = factory(sample()["documents"])
            score = rank("amber")[0][1]
            self.assertTrue(rank("amber", score))
            self.assertFalse(rank("amber", score + 0.001))

    def test_missing_answer_diagnostics(self):
        report = build_report(sample(), ["tfidf", "bm25"], k=1)
        for result in report["methods"].values():
            self.assertEqual(result["queries"][1]["status"], "unanswerable_returned")
            self.assertEqual(result["unanswerable_returned"], 1)
            self.assertEqual(result["metrics"]["hit_rate_at_k"], 1)
        strict = build_report(sample(), ["tfidf", "bm25"], k=1, min_score=1, bm25_min_score=100)
        self.assertEqual(strict["methods"]["bm25"]["unanswerable_abstained"], 1)
        self.assertEqual(strict["methods"]["bm25"]["answerable_missed_at_k"], 1)

    def test_no_answerable_questions(self):
        data = sample()
        data["questions"] = [data["questions"][1]]
        result = build_report(data, ["tfidf"])["methods"]["tfidf"]
        self.assertTrue(all(value is None for value in result["metrics"].values()))

    def test_invalid_datasets(self):
        for mutate in (
            lambda d: d["documents"].append(d["documents"][0]),
            lambda d: d["questions"][0].update(relevant_document_ids=["missing"]),
            lambda d: d["questions"][0].update(answer_present=False),
            lambda d: d["documents"][0].update(passage=" "),
            lambda d: d["questions"][0].update(question=None),
        ):
            data = sample()
            mutate(data)
            with self.assertRaises(ValueError):
                validate_dataset(data)
        with self.assertRaises(ValueError):
            build_report(sample(), ["tfidf"], bm25_min_score=float("nan"))

    def test_original_dataset_and_outputs(self):
        data = json.loads((BASE / "rag_evaluation_dataset.json").read_text(encoding="utf-8"))
        self.assertEqual(len(validate_dataset(data)), 8)
        report = build_report(data, ["tfidf", "bm25"])
        # Temporary artifacts stay within the contribution directory.
        with tempfile.TemporaryDirectory(dir=BASE) as tmp:
            path = Path(tmp)
            write_reports(report, path / "report.json", path / "report.csv")
            self.assertEqual(json.loads((path / "report.json").read_text(encoding="utf-8")), report)
            self.assertIn("summary", (path / "report.csv").read_text(encoding="utf-8"))
            generate_charts(report, path)
            for name in ("precision_comparison.png", "recall_comparison.png", "metric_summary.png",
                         "retrieval_diagnostics.png", "performance_comparison.png"):
                self.assertEqual((path / name).read_bytes()[:8], b"\x89PNG\r\n\x1a\n")
        self.assertTrue(all(len(glyph) == 14 for glyph in GLYPHS.values()))


if __name__ == "__main__":
    unittest.main()
