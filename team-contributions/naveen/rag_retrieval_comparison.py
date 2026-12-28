"""BM25 retrieval and offline TF-IDF versus BM25 comparison."""

import math
from collections import Counter

from rag_evaluation import main, tokens


def bm25_ranker(documents, k1=1.5, b=0.75):
    """Build a positive-IDF Okapi BM25 ranker. Scores are unbounded."""
    if not math.isfinite(k1) or k1 <= 0 or not 0 <= b <= 1:
        raise ValueError("BM25 requires k1 > 0 and 0 <= b <= 1")
    counts = {doc["id"]: Counter(tokens(doc["passage"])) for doc in documents}
    lengths = {doc_id: sum(count.values()) for doc_id, count in counts.items()}
    size = len(counts)
    average_length = sum(lengths.values()) / size if size else 0
    frequency = Counter(term for count in counts.values() for term in count)
    idf = {term: math.log1p((size - n + 0.5) / (n + 0.5)) for term, n in frequency.items()}

    def rank(question, minimum_score=0.0):
        terms = sorted(set(tokens(question)))
        results = []
        if not average_length:
            return results
        for doc_id, count in counts.items():
            length_factor = k1 * (1 - b + b * lengths[doc_id] / average_length)
            score = sum(idf.get(term, 0) * count[term] * (k1 + 1) / (count[term] + length_factor)
                        for term in terms if count[term])
            if score > 0 and score >= minimum_score:
                results.append((doc_id, score))
        return sorted(results, key=lambda item: (-item[1], item[0]))

    return rank


if __name__ == "__main__":
    main(default_method="both", default_format="terminal")
