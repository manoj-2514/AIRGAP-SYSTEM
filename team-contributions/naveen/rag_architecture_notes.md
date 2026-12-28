# RAG architecture notes

## Scope and sources

These notes summarize the existing Clarix RAG design described in `learn/10-rag-ingestion.md`, `learn/11-rag-retrieval-and-commands.md`, and `clarix-backend/README.md`. The embedding behavior is also reflected in `clarix-backend/clarix/rag/embedder.py`. The adjacent dataset and evaluator are supplementary, standalone material. They do not change or invoke the backend.

## Existing ingestion and storage

An embedding is a numeric vector representing text. Comparing vectors can help rank passages by similarity to a question. Semantic embeddings can match related meanings even when wording differs, although similarity alone does not establish that a passage answers a question.

The project documentation identifies `nomic-embed-text` as the local Ollama embedding model to install. The embedder normalizes model vectors and uses the corresponding embedding model for queries. In `auto` mode, an Ollama embedding error can lead to the labeled `hash-lexical-v1` fallback. This 384-dimensional signed word and bigram representation measures lexical overlap and has limited semantic capability. Explicit Ollama mode instead reports the error.

The documented chunker targets 900 characters with 120 characters of overlap when splitting. It prefers paragraph boundaries and can use sentence boundaries for long paragraphs. Overlap repeats nearby text so a boundary is less likely to separate related information. These are character counts, not token counts, and actual chunk lengths can vary.

SQLite stores document metadata in `rag_documents` and passage text, location, packed vector data, dimensions and flags in `rag_chunks`. The documentation also describes retaining original uploaded files in the workspace. Document names and locations support source references.

## Existing retrieval and grounding

The documented search path embeds the query in the stored model's space, ranks chunks by similarity and applies relevance filtering. The documented command path uses a minimum score and a relative cutoff based on the best candidate. The documented defaults are 0.30 for neural embeddings, 0.10 for lexical embeddings and half of the best score for the relative cutoff. These are starting values and require calibration on representative data.

Classification checks concern whether a document may be used in a response. The project documentation describes classification-aware retrieval and approval-dependent availability for confidential and restricted material. Relevance and classification are separate considerations. A relevant document may be unavailable to a particular user.

Plain chat generates a response from the model's learned information and conversation context. Grounded RAG supplies retrieved passages as evidence and asks the model to cite sources. When evidence is insufficient, a grounded system should abstain. The documented citation checks include source-number validation and lexical overlap, which cannot prove factual support.

## Supplementary evaluation

The JSON file contains fictional passages, document IDs, illustrative classification labels, questions and document-level relevance judgments. Empty relevance lists mark questions whose answers are absent. Labels are descriptive in this evaluator. All passages are included in the standalone ranking and no access decisions are simulated.

Run from the project root with Python 3.10 or later.

```powershell
python team-contributions/naveen/rag_evaluation.py --k 3
python team-contributions/naveen/rag_evaluation.py --k 3 --min-score 0.2
```

The default ranker uses deterministic TF-IDF cosine similarity over the sample passages. It is separate from the backend's embedding models and is not a production accuracy estimate. Ties are sorted by document ID. Only positive scores meeting the optional minimum are returned.

For each answerable question, Precision@K is the number of relevant documents in the first K unique results divided by K. Recall@K divides that count by the number of labeled relevant documents. Reciprocal rank is 1 divided by the rank of the first relevant result, or zero if none appears in the returned list. MRR averages reciprocal rank across answerable questions. MRR@K limits that search to the first K results. The reported precision and recall are also macro averages over answerable questions. Duplicate document IDs are collapsed before taking K. If an external ranking is truncated, MRR reflects only the supplied results.

Absent-answer questions are excluded from these averages because they have no relevant IDs. The report separately counts absent questions that returned any result. This is a retrieval diagnostic, and it does not measure generated-answer abstention.

To score a separate offline run, supply `--rankings rankings.json` containing a JSON object mapping every question ID to an ordered list of document IDs from the dataset. Empty lists are valid. For example, an entry can be `"Q01": ["D01", "D02"]`. The supplied order is used directly and `--min-score` applies only to the baseline. No Ollama instance, network access or third-party packages are required.

The synthetic set is small and manually labeled. Scores characterize only these examples and the chosen ranking. They do not measure production accuracy, authorization correctness or answer quality.

## Extended supplementary evaluation

The standalone evaluator also supports BM25, Hit Rate@K, F1@K, MAP and NDCG@K. It reports document-level relevance and missing-answer retrieval diagnostics, and produces JSON, CSV and local PNG charts. TF-IDF and BM25 use different score scales with separately configurable thresholds. These features are evaluation utilities and are not part of the Clarix backend retrieval path. See `README.md` for commands, metric definitions and limitations.
