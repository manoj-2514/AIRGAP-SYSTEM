# 11. RAG retrieval and commands

## 1. The idea in 3 lines

Retrieval finds document passages related to a question.
Clarix checks access and text safety before passing passages to the model.
The `/rag` commands provide search, grounded answers and source history.

## 2. How it is built

- `clarix-backend/clarix/rag/store.py`: `RagStore.search` embeds the query, scores chunks and returns ranked records.
- `clarix-backend/clarix/rag/embedder.py`: `Embedder.embed_query`, `hash_embed` and `cosine`.
- `clarix-backend/clarix/rag/gate.py`: `RagGate.retrieve` enforces policy and rescans retrieved text.
- `clarix-backend/clarix/rag/commands.py`: `parse`, `RagCommands.handle`, `_list`, `_search`, `_ask`, `_sources`, `_retrieve`, `verify_citations`.
- `clarix-backend/clarix/agent.py`: dispatches parsed RAG commands before the standard tool loop.
- `frontend/js/pages/chat.js`: chat UI sends commands through the same chat endpoint.

## 3. Step-by-step workflow

1. `parse` recognizes `/rag list`, `/rag search <query>`, `/rag ask <question>`, `/rag sources`, and `/rag help`. Paths such as `/etc/passwd` are not treated as slash commands. Query/ask arguments are limited to 600 characters.
2. Search and ask inputs go through the injection scan before retrieval. A blocked query returns before retrieval/model inference.
3. `RagStore.search` searches with up to `k=5` for `/rag search` or `/rag ask` (`SEARCH_K = ASK_K = 5`). It embeds the query in each stored embedding model's space, calculates cosine similarity, excludes flagged chunks, sorts descending and returns the top candidates.
4. `RagGate.retrieve` requests up to three times `k` candidates so policy-gated items do not hide all alternatives. It evaluates each document read. Confidential/restricted documents without a grant may be withheld and create an approval; an existing grant can allow them. Allowed text is scanned again as `RETRIEVED_DATA` and added to taint context.
5. `_retrieve` keeps candidates only if score is at least both the configured floor and half the best candidate (including withheld candidates in that best score): neural floor `CLARIX_RAG_MIN_SCORE_NEURAL = 0.30`; lexical floor `CLARIX_RAG_MIN_SCORE_LEXICAL = 0.10`; `RELATIVE_CUT = 0.5`.
6. `/rag search` returns passage snippets and source details without calling the model. `/rag ask` supplies numbered source passages as untrusted data to local Ollama; factual sentences are instructed to cite `[1]`, `[2]`, etc.
7. `verify_citations` removes invented citation numbers, counts cited/uncited sentences, and checks token overlap. If citations are absent/too sparse, `_ask` retries once and keeps the better citation count. If retrieval is empty/irrelevant or the model says `INSUFFICIENT_EVIDENCE`, it abstains instead of making up a document answer.
8. `/rag list` lists indexed documents and their access status. `/rag sources` retrieves the last stored sources for the same operator/session and rechecks current access before returning them. `/rag help` returns usage text.

## 4. Flow diagram

```text
/rag command -> parse + length check -> injection scan
                                      |
                                      v
                              vector search (top k)
                                      |
                            policy/classification gate
                              /                 \
                     withheld + approval       allowed
                                                  |
                                     second injection scan
                                                  |
                                score floor + relative cutoff
                                   /                    \
                           /rag search             /rag ask
                       show passages       local model + citations
```

## 5. Worked example

Question: `/rag search borrowing period`. Suppose the indexed passage says “Students may borrow two books for fourteen days.” `RagStore.search` embeds the query in the passage's embedding space and scores candidates. If the passage is unflagged, allowed by policy, and its score is at least `max(0.10, 0.5 * best)` when using the hash fallback, `_search` can return its document name, locator/page, classification, score and snippet. This example demonstrates the path; the actual score depends on index contents and embedding model.

## 6. Why this design

The minimum score filters weak matches; the half-of-best cutoff also rejects passages much weaker than the strongest candidate. Withheld passages are included in the best-score reference so a lower-scoring public passage is not treated as a strong substitute for a better restricted match. Citation number validation prevents fabricated source IDs, while lexical overlap is explicitly only a heuristic, not proof of entailment. **Alternative (not in our code):** use a separate reranker model to reorder candidates.

## 7. Limits and weak points

- Hash-lexical embedding is word overlap, not semantic understanding.
- Citation coverage and overlap checks cannot prove every statement is supported.
- `/rag sources` can return nothing if the session expires or access changes.
- A grant lasts one hour by default, but the user may need to repeat the question after approval; the grant does not guarantee the original chat automatically completes.
- Answers depend on extraction quality and the local model's behavior.

## 8. How it is tested

`clarix-backend/tests/test_rag_commands.py` covers parsing, citations, search, ask, abstention, retry, confidential withholding, poisoned document handling, source access rechecks, model/embedding outages and audit privacy. Examples include `test_search_returns_doc_and_locator_without_calling_the_model`, `test_ask_cites_and_lists_sources`, `test_confidential_documents_withheld_until_approved`, `test_irrelevant_passages_are_not_sent_to_the_model_when_the_relevant_one_is_withheld`, `test_ask_retries_once_when_the_model_forgets_to_cite`, and `test_sources_recheck_access_and_hide_passages_that_are_no_longer_allowed`.

## 9. Five viva questions

1. **What does cosine similarity measure here?** The direction similarity of normalized query and passage vectors.
2. **How many passages are requested by `/rag ask`?** Five before the gate requests extra candidates for filtering.
3. **What happens to confidential passages without a grant?** They are withheld and can create an approval request.
4. **What does `INSUFFICIENT_EVIDENCE` mean?** The sources do not support a reliable answer, so the system abstains.
5. **Does citation validation prove correctness?** No; it checks citation IDs and a lexical support heuristic.

### Check yourself

- What are the neural and lexical minimum score defaults?
- Why does the gate retrieve more candidates than it finally returns?
- How do `/rag search` and `/rag ask` differ?
