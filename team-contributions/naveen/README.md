# Offline RAG evaluation

This supplementary package evaluates document retrieval on the original fictional dataset. It does not run Ollama, call services, or modify the Clarix application. All scripts use Python 3.10+ and the standard library, including the PNG renderer.

## Run from the project root

```powershell
python -B team-contributions/naveen/rag_evaluation.py --k 3
python -B team-contributions/naveen/rag_evaluation.py --method bm25 --format terminal
python -B team-contributions/naveen/rag_retrieval_comparison.py --k 3 --json-out team-contributions/naveen/outputs/evaluation_report.json --csv-out team-contributions/naveen/outputs/evaluation_report.csv
python -B team-contributions/naveen/rag_visualization.py
python -B -m unittest discover -s team-contributions/naveen -p test_rag_evaluation.py -v
```

The comparison command defaults to both methods and readable terminal output. Add `--format json` to print JSON instead. The evaluator defaults to TF-IDF and JSON. Both commands accept the same options. Use `--help` for the full CLI.

For a threshold experiment, use separate values for the two score scales.

```powershell
python -B team-contributions/naveen/rag_retrieval_comparison.py --k 3 --min-score 0.5 --bm25-min-score 5 --format terminal
```

Thresholds are inclusive, and zero-score results are always omitted. TF-IDF cosine is bounded by 0 and 1. BM25 scores are raw and unbounded, so the two thresholds are not interchangeable. The example thresholds are exploratory, not calibrated defaults.

To evaluate an independently produced offline ranking, use `--rankings rankings.json`. The file must map every dataset question ID to an ordered list of known document IDs. Duplicate IDs are collapsed before metrics are computed. This mode uses the supplied ordering and does not apply score thresholds.

## What is measured

Each passage is one document. The dataset includes answerable and unanswerable questions, multi-document relevance labels and illustrative classification labels. All passages participate in this standalone evaluation. Classification labels are descriptive and are not used to make access decisions.

- Precision@K divides the number of relevant results in the first K by K, including when fewer than K results are returned.
- Recall@K divides that count by the number of labeled relevant documents.
- Hit Rate@K is 1 if at least one relevant document appears in the first K and 0 otherwise.
- F1@K is the harmonic mean of Precision@K and Recall@K. The summary averages per-question F1 values.
- Reciprocal rank is the inverse rank of the first relevant document. MRR averages it across answerable questions. MRR@K limits the search to K.
- Average precision sums precision at each relevant rank and divides by the total number of labeled relevant documents, including any not retrieved. MAP averages this over answerable questions using the full returned ranking.
- NDCG@K discounts binary relevance by log2(rank + 1) and divides by the ideal discounted gain at K.

The rankers tokenize lowercase ASCII words and numbers. TF-IDF uses raw term counts, smoothed IDF and cosine similarity. BM25 uses positive IDF, k1 = 1.5 and b = 0.75, with unique query terms. Ties are ordered by document ID.

## Missing answers and relevance

Per-question results include scores, full rankings, the first K IDs, irrelevant IDs within K and relevant IDs missing from K. An answerable hit means at least one relevant document was retrieved within K. It does not guarantee that all required evidence was found.

An unanswerable question with any returned result is marked `unanswerable_returned`. An empty result is marked `unanswerable_abstained`. Answerable misses and both unanswerable counts are reported separately. Undefined metrics for unanswerable questions are null and excluded from macro averages. These labels describe retrieval behavior, not the correctness of a generated answer.

## Reports and charts

The comparison command writes a combined JSON report and a CSV containing summary and question rows. List-valued CSV cells contain JSON. The visualization script reads the JSON report and writes the following PNGs in `outputs/`.

- `precision_comparison.png` and `recall_comparison.png` compare the methods at K.
- `metric_summary.png` compares all aggregate metrics.
- `performance_comparison.png` compares reciprocal rank for answerable questions.
- `retrieval_diagnostics.png` shows misses and unanswerable retrieval outcomes.

Use `--report PATH` and `--output-dir PATH` with the visualization script to select other locations. Reports and charts can be regenerated using the commands above.

## Scope and limitations

The sample is small, synthetic and manually labeled. Results describe this dataset and these lexical rankers only. They do not establish production accuracy, semantic model performance, answer correctness or classification enforcement. The Clarix architecture is described separately in `rag_architecture_notes.md`.
