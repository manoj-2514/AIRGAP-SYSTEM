"""Offline document-level RAG evaluation and reporting."""

import argparse
import csv
import json
import math
import re
from collections import Counter
from pathlib import Path


def tokens(text):
    return re.findall(r"[a-z0-9]+", text.lower())


def tfidf_ranker(documents):
    """Return a scored TF-IDF cosine ranker with deterministic tie breaking."""
    counts = {doc["id"]: Counter(tokens(doc["passage"])) for doc in documents}
    frequency = Counter(term for count in counts.values() for term in count)
    size = len(counts)
    idf = {term: math.log((1 + size) / (1 + n)) + 1 for term, n in frequency.items()}

    def vector(count):
        return {term: n * idf[term] for term, n in count.items() if term in idf}

    def norm(vec):
        return math.sqrt(sum(value * value for value in vec.values()))

    vectors = {doc_id: vector(count) for doc_id, count in counts.items()}
    norms = {doc_id: norm(vec) for doc_id, vec in vectors.items()}

    def rank(question, minimum_score=0.0):
        query = vector(Counter(tokens(question)))
        query_norm = norm(query)
        results = []
        for doc_id, vec in vectors.items():
            denominator = query_norm * norms[doc_id]
            score = sum(value * vec.get(term, 0) for term, value in query.items()) / denominator if denominator else 0.0
            score = min(1.0, score)
            if score > 0 and score >= minimum_score:
                results.append((doc_id, score))
        return sorted(results, key=lambda item: (-item[1], item[0]))

    return rank


def baseline_ranker(documents):
    """Compatibility wrapper returning IDs only."""
    rank = tfidf_ranker(documents)
    return lambda question, minimum_score: [doc_id for doc_id, _ in rank(question, minimum_score)]


def evaluate_query(ranked_ids, relevant_ids, k):
    """Binary document relevance, with duplicate IDs collapsed before scoring."""
    if k < 1:
        raise ValueError("k must be positive")
    unique = list(dict.fromkeys(ranked_ids))
    top = unique[:k]
    relevant = set(relevant_ids)
    hits = len(set(top) & relevant)
    rr = next((1 / rank for rank, doc_id in enumerate(unique, 1) if doc_id in relevant), 0.0)
    rr_k = next((1 / rank for rank, doc_id in enumerate(top, 1) if doc_id in relevant), 0.0)
    precision = hits / k
    recall = hits / len(relevant) if relevant else 0.0
    found = 0
    precision_sum = 0.0
    for rank, doc_id in enumerate(unique, 1):
        if doc_id in relevant:
            found += 1
            precision_sum += found / rank
    dcg = sum(1 / math.log2(rank + 1) for rank, doc_id in enumerate(top, 1) if doc_id in relevant)
    ideal = sum(1 / math.log2(rank + 1) for rank in range(1, min(k, len(relevant)) + 1))
    return {
        "top_k": top,
        "precision_at_k": precision if relevant else None,
        "recall_at_k": recall if relevant else None,
        "hit_rate_at_k": float(hits > 0) if relevant else None,
        "f1_at_k": 2 * precision * recall / (precision + recall) if relevant and hits else (0.0 if relevant else None),
        "average_precision": precision_sum / len(relevant) if relevant else None,
        "ndcg_at_k": dcg / ideal if ideal else None,
        "reciprocal_rank_at_k": rr_k if relevant else None,
        "reciprocal_rank": rr if relevant else None,
        "missing_relevant_ids": sorted(relevant - set(top)),
        "irrelevant_top_k": [doc_id for doc_id in top if doc_id not in relevant],
    }


METRIC_NAMES = ("precision_at_k", "recall_at_k", "hit_rate_at_k", "f1_at_k", "ndcg_at_k", "mrr_at_k", "mrr", "map")
ROW_METRICS = ("precision_at_k", "recall_at_k", "hit_rate_at_k", "f1_at_k", "ndcg_at_k",
               "reciprocal_rank_at_k", "reciprocal_rank", "average_precision")


def validate_dataset(data):
    if not isinstance(data, dict) or not isinstance(data.get("documents"), list) or not isinstance(data.get("questions"), list):
        raise ValueError("dataset must contain documents and questions lists")
    docs, questions = data["documents"], data["questions"]
    for label, entries, text_key in (("document", docs, "passage"), ("question", questions, "question")):
        if not entries:
            raise ValueError(f"{label} list must be nonempty")
        for entry in entries:
            if not isinstance(entry, dict) or any(not isinstance(entry.get(key), str) or not entry[key].strip()
                                                   for key in ("id", text_key)):
                raise ValueError(f"each {label} needs a nonempty string id and {text_key}")
        if len({entry["id"] for entry in entries}) != len(entries):
            raise ValueError(f"duplicate {label} ID")
    doc_ids = {doc["id"] for doc in docs}
    for q in questions:
        relevant = q.get("relevant_document_ids")
        if (not isinstance(relevant, list) or any(not isinstance(x, str) for x in relevant)
                or len(set(relevant)) != len(relevant) or not set(relevant) <= doc_ids):
            raise ValueError(f"invalid relevant IDs for {q['id']}")
        if q.get("answer_present") is not bool(relevant):
            raise ValueError(f"answer_present disagrees with relevance labels for {q['id']}")
    return doc_ids


def evaluate_method(data, scored_rankings, k):
    """Evaluate ranked (document ID, score) pairs for every question."""
    rows = []
    for q in data["questions"]:
        ranked = scored_rankings[q["id"]]
        result = evaluate_query([doc_id for doc_id, _ in ranked], q["relevant_document_ids"], k)
        present = q["answer_present"]
        if present:
            status = "answerable_hit" if result["hit_rate_at_k"] else "answerable_missed"
        else:
            status = "unanswerable_returned" if ranked else "unanswerable_abstained"
        rows.append({"question_id": q["id"], "question": q["question"], "answer_present": present,
                     "relevant_document_ids": q["relevant_document_ids"], "status": status,
                     "ranking": [{"document_id": doc_id, "score": score} for doc_id, score in ranked],
                     **result})
    answerable = [row for row in rows if row["answer_present"]]
    absent = [row for row in rows if not row["answer_present"]]
    means = {name: sum(row[key] for row in answerable) / len(answerable) if answerable else None
             for name, key in zip(METRIC_NAMES, ROW_METRICS)}
    return {"metrics": means, "answerable_count": len(answerable), "unanswerable_count": len(absent),
            "answerable_missed_at_k": sum(row["status"] == "answerable_missed" for row in rows),
            "unanswerable_returned": sum(row["status"] == "unanswerable_returned" for row in rows),
            "unanswerable_abstained": sum(row["status"] == "unanswerable_abstained" for row in rows),
            "queries": rows}


def build_report(data, methods, k=3, min_score=0.0, bm25_min_score=0.0):
    from rag_retrieval_comparison import bm25_ranker

    validate_dataset(data)
    if k < 1 or not 0 <= min_score <= 1 or not math.isfinite(bm25_min_score) or bm25_min_score < 0:
        raise ValueError("invalid k or score threshold")
    factories = {"tfidf": (tfidf_ranker, min_score), "bm25": (bm25_ranker, bm25_min_score)}
    report = {"dataset_type": "synthetic", "k": k, "methods": {}}
    for method in methods:
        factory, threshold = factories[method]
        rank = factory(data["documents"])
        rankings = {q["id"]: rank(q["question"], threshold) for q in data["questions"]}
        report["methods"][method] = {"minimum_score": threshold, **evaluate_method(data, rankings, k)}
    return report


def terminal_report(report):
    lines = [f"Synthetic retrieval evaluation | K={report['k']}", "Metric                  " + " ".join(f"{m:>10}" for m in report["methods"])]
    for metric in METRIC_NAMES:
        values = [result["metrics"][metric] for result in report["methods"].values()]
        lines.append(f"{metric:<24}" + " ".join(f"{v:>10.4f}" if v is not None else f"{'n/a':>10}" for v in values))
    for method, result in report["methods"].items():
        lines.append(f"\n{method} | missed answerable at K {result['answerable_missed_at_k']} | "
                     f"unanswerable returned {result['unanswerable_returned']}/{result['unanswerable_count']}")
        for row in result["queries"]:
            ranking = ", ".join(f"{r['document_id']}={r['score']:.3f}" if r["score"] is not None else r["document_id"]
                                for r in row["ranking"]) or "(empty)"
            lines.append(f"  {row['question_id']} {row['status']} | {ranking} | missing {row['missing_relevant_ids']}")
    return "\n".join(lines)


def write_reports(report, json_path=None, csv_path=None):
    if json_path:
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if csv_path:
        csv_path.parent.mkdir(parents=True, exist_ok=True)
        fields = ["row_type", "method", "question_id", "question", "answer_present", "status", *METRIC_NAMES,
                  "reciprocal_rank_at_k", "reciprocal_rank", "average_precision", "ranking",
                  "relevant_document_ids", "missing_relevant_ids", "irrelevant_top_k",
                  "answerable_count", "unanswerable_count", "answerable_missed_at_k",
                  "unanswerable_returned", "unanswerable_abstained", "minimum_score"]
        with csv_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            for method, result in report["methods"].items():
                summary = {key: result[key] for key in fields if key in result}
                writer.writerow({"row_type": "summary", "method": method, **result["metrics"], **summary})
                for row in result["queries"]:
                    record = {key: json.dumps(value) if isinstance(value, list) else value for key, value in row.items()}
                    writer.writerow({"row_type": "question", "method": method, **record})


def main(default_method="tfidf", default_format="json"):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=Path(__file__).with_name("rag_evaluation_dataset.json"))
    parser.add_argument("--method", choices=("tfidf", "bm25", "both"), default=default_method)
    parser.add_argument("--k", type=int, default=3)
    parser.add_argument("--min-score", type=float, default=0.0, help="Minimum TF-IDF cosine score, 0 to 1")
    parser.add_argument("--bm25-min-score", type=float, default=0.0, help="Minimum raw BM25 score")
    parser.add_argument("--rankings", type=Path, help="External question-to-document-ID lists")
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--csv-out", type=Path)
    parser.add_argument("--format", choices=("json", "terminal"), default=default_format)
    args = parser.parse_args()
    try:
        data = json.loads(args.dataset.read_text(encoding="utf-8"))
        if args.rankings:
            doc_ids = validate_dataset(data)
            rankings = json.loads(args.rankings.read_text(encoding="utf-8"))
            if not isinstance(rankings, dict) or set(rankings) != {q["id"] for q in data["questions"]}:
                raise ValueError("rankings must contain exactly the dataset question IDs")
            if any(not isinstance(ids, list) or any(not isinstance(x, str) or x not in doc_ids for x in ids)
                   for ids in rankings.values()):
                raise ValueError("rankings must contain lists of known document IDs")
            if args.k < 1:
                raise ValueError("k must be positive")
            scored = {q: [(doc_id, None) for doc_id in ids] for q, ids in rankings.items()}
            report = {"dataset_type": "synthetic", "k": args.k,
                      "methods": {"provided_rankings": {"minimum_score": None, **evaluate_method(data, scored, args.k)}}}
        else:
            methods = ["tfidf", "bm25"] if args.method == "both" else [args.method]
            report = build_report(data, methods, args.k, args.min_score, args.bm25_min_score)
        write_reports(report, args.json_out, args.csv_out)
        print(json.dumps(report, indent=2) if args.format == "json" else terminal_report(report))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
