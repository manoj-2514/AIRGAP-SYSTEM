# 10. RAG document ingestion

## 1. The idea in 3 lines

Ingestion turns an uploaded file into searchable text passages.
Clarix checks the file, extracts and splits text, scans it, and stores an index.
Its classification is saved so later retrieval can enforce access rules.

## 2. How it is built

- `clarix-backend/clarix/web/routes.py`: multipart route accepts a file and classification.
- `clarix-backend/clarix/rag/loaders.py`: `extract_pages` supports TXT, Markdown, PDF and DOCX; `chunk_text` splits extracted text.
- `clarix-backend/clarix/rag/store.py`: `safe_name` validates names and `RagStore.ingest` orchestrates indexing.
- `clarix-backend/clarix/rag/embedder.py`: `Embedder.embed_documents` creates vectors.
- `clarix-backend/clarix/db.py`: `rag_documents` and `rag_chunks` table definitions.

## 3. Step-by-step workflow

1. `POST /api/rag/ingest` receives a multipart file and classification. Accepted extensions are `.txt`, `.md`, `.pdf`, `.docx`. `CLARIX_MAX_UPLOAD_MB` defaults to 20 MB; larger uploads return HTTP 413 (`too_large`).
2. `safe_name` uses the basename, trims it, limits it to 120 allowed characters, and rejects `..`. File bytes are not logged as text.
3. TXT/Markdown decode as UTF-8 with replacement for invalid bytes; form-feed separates pages. DOCX reads `word/document.xml` from the ZIP, with a 20 MiB XML limit. PDF uses `pypdf`, with a maximum of 500 pages; encrypted or unreadable PDFs are rejected. If pypdf is missing, the API returns HTTP 415 `pdf_support_missing`. If no text is extracted, it returns the clear “No text could be read…” message.
4. For each extracted page, `chunk_text` targets 900 characters. It separates on blank lines, combines paragraphs with a two-character newline separator, and flushes before the target is exceeded. A paragraph longer than 1260 characters is split: it prefers a sentence boundary after character 450 and before 900; otherwise it cuts at 900. The next chunk starts with 120 characters of overlap.
5. Empty/too-short chunks are removed (minimum 20 characters when multiple chunks exist). `RagStore.ingest` rejects more than 3000 resulting chunks (HTTP 413).
6. Each chunk is passed to `injection.scan(..., "RETRIEVED_DATA")`. Chunks whose decision is `BLOCK` are stored as flagged/quarantined and excluded from normal retrieval.
7. `Embedder.embed_documents` uses the configured Ollama embedding route when selected. In `auto` mode, an Ollama embedding failure falls back to `hash-lexical-v1`; explicit Ollama mode reports the failure instead. The hash fallback is 384 dimensions, signed hashing of lowercase word unigrams and adjacent-word bigrams with BLAKE2b.
8. In a database transaction the document row and chunk rows are stored. `rag_documents` includes name, size, chunk count, status, trust, classification, indexed time, embedding model, SHA-256 and flagged count. `rag_chunks` includes document name, page, text, packed embedding, dimension and flagged flag. Original file bytes are copied to the configured workspace. The ingest action and digest metadata are audited.

## 4. Flow diagram

```text
multipart file + classification
             |
 extension / size / filename checks
             |
      extract pages by type
             |
       split into chunks
             |
 injection scan -> flagged? -> save flagged marker
             |
       embed each chunk
             |
SQLite metadata/chunks + workspace file + audit event
```

## 5. Worked example

Consider a `.txt` file containing these three paragraphs:

```text
The library opens at nine each morning.

Students may borrow two books for fourteen days.

Return books at the front desk before closing.
```

The extractor returns one page with these paragraphs. Each is under 1260 characters, and their joined length with two newline separators is below 900. `chunk_text` therefore returns one chunk with the paragraphs joined by `\n\n`; the 120-character overlap rule is not used because no split occurs. The single chunk is scanned, embedded, stored with page number 1 and the chosen classification, and its source file is copied to the workspace.

## 6. Why this design

Page numbers are retained so search results can point back to the source. Chunk overlap helps keep nearby context when a long text is split. Flagging suspicious extracted text prevents it from being returned as an ordinary passage. The lexical fallback avoids requiring an Ollama embedding model in `auto` mode, but it matches words rather than meaning.

## 7. Limits and weak points

- Image-only PDFs need OCR; the loader does not perform OCR.
- TXT and Markdown are decoded with replacement, so malformed bytes may become replacement characters.
- DOCX extraction covers document XML text; coverage of embedded images, comments or other package parts is not verified.
- The browser's upload limit may differ from the backend's 20 MB default.
- Quarantined content remains represented in storage with a flag; it is not the same as deleting the source file.

## 8. How it is tested

`clarix-backend/tests/test_api.py` covers `DevMode.test_rag_multipart_upload_and_query`, `test_pdf_upload_returns_specific_safe_error_when_pypdf_is_missing`, and `test_upload_errors_have_safe_actionable_messages`. Loader/store unit tests are in `clarix-backend/tests/test_rag.py`; exact case names have not been checked for this guide.

## 9. Five viva questions

1. **What are the accepted file types?** TXT, Markdown, PDF and DOCX.
2. **What are the normal chunk target and overlap?** 900 characters and 120 characters.
3. **What happens if pypdf is missing?** PDF ingestion returns HTTP 415 with code `pdf_support_missing`.
4. **What does quarantine mean here?** A blocked chunk is flagged and not returned by normal search.
5. **Where are vectors stored?** Packed in `rag_chunks.embedding`, with their dimension in `rag_chunks.dim`.

### Check yourself

- Which checks happen before a document is embedded?
- What is the difference between the document metadata row and a chunk row?
- Why does the chunker overlap text between long chunks?
