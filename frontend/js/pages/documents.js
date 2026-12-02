import { getDocuments, searchDocuments, uploadDocument } from '../api.js';
import { USE_MOCKS } from '../config.js';
import { el, clear, stateCard, toast, tooltip } from '../ui.js';
import { getIdentity } from '../auth.js';
import { timeElement } from '../time.js';

const MAX_FILE_SIZE = 10 * 1024 * 1024;
const TYPES = new Set(['txt', 'md', 'pdf', 'docx']);
function fileExtension(name) { return String(name).split('.').pop().toLowerCase(); }
function documentCard(documentInfo) {
  const card = el('article', 'document-card'); const head = el('div', 'document-head'); head.append(el('h3', '', documentInfo.name || 'Unnamed document'), el('span', `badge ${documentInfo.status === 'INDEXED' ? 'badge-enabled' : 'badge-pending'}`, documentInfo.status || 'Status unavailable'));
  const details = el('dl', 'document-details'); [['Size', `${Number(documentInfo.sizeKb) || 0} KB`], ['Text sections', documentInfo.chunks ?? 'Not available'], ['Classification', documentInfo.classification || 'Not specified']].forEach(([k, v]) => details.append(el('dt', '', k), el('dd', '', v)));
  details.append(el('dt', '', 'Last added')); const added = el('dd'); added.append(timeElement(documentInfo.lastIndexed)); details.append(added);
  const classification = el('span', 'classification-chip', documentInfo.classification || 'Classification unavailable'); classification.prepend(tooltip('Classification', 'A label that tells the system how sensitive this document is.'));
  card.append(head, details, classification); if (Number(documentInfo.flaggedChunks) > 0) card.append(el('p', 'document-flag', `${documentInfo.flaggedChunks} section(s) were flagged for review.`)); return card;
}

export async function renderDocuments(root) {
  const identity = getIdentity(); const canUpload = !identity || ['admin', 'operator'].includes(identity.role);
  const header = el('header', 'page-heading'); const title = el('h1', '', 'Documents'); title.append(tooltip('Classification', 'A label that helps the system handle sensitive documents carefully.')); header.append(el('p', 'eyebrow', 'YOUR LOCAL DOCUMENT LIBRARY'), title, el('p', 'muted', 'Add a document for local search, or find relevant passages in documents already indexed.')); root.append(header);
  const upload = el('section', 'document-panel card'); upload.append(el('h2', 'section-title', 'Add a document'), el('p', 'muted', 'The browser checks the file type and size for convenience. The server performs the real validation.'));
  const form = el('form', 'upload-form'); const fileLabel = el('label', 'field-label', 'Choose a file (.txt, .md, .pdf, .docx)'); fileLabel.htmlFor = 'document-file'; const file = el('input', 'file-input'); file.type = 'file'; file.id = 'document-file'; file.accept = '.txt,.md,.pdf,.docx,text/plain,text/markdown,application/pdf,application/vnd.openxmlformats-officedocument.wordprocessingml.document'; file.required = true;
  const fileField = el('div', 'form-field'); fileField.append(fileLabel, file);
  const classLabel = el('label', 'field-label', 'How sensitive is this document?'); classLabel.htmlFor = 'document-classification'; const classification = el('select', 'filter-select'); classification.id = 'document-classification'; [['INTERNAL', 'Internal'], ['PUBLIC', 'Public'], ['CONFIDENTIAL', 'Confidential'], ['RESTRICTED', 'Restricted']].forEach(([value, text]) => classification.append(new Option(text, value)));
  const classField = el('div', 'form-field'); classField.append(classLabel, classification);
  const progress = el('progress', 'upload-progress'); progress.removeAttribute('value'); progress.hidden = true; progress.setAttribute('aria-label', 'Document upload in progress'); const progressText = el('p', 'upload-progress-text muted', ''); progressText.hidden = true;
  const submit = el('button', 'button button-primary', 'Upload document'); submit.type = 'submit'; form.append(fileField, classField, submit, progress, progressText); upload.append(form); root.append(upload);
  if (!canUpload) { file.disabled = true; classification.disabled = true; submit.disabled = true; upload.append(el('p', 'muted', 'Your viewer role can search documents but cannot upload them.')); }
  const listPanel = el('section', 'document-panel card'); listPanel.append(el('h2', 'section-title', 'Indexed documents')); const list = el('div', 'document-grid'); list.append(stateCard('Loading documents', 'Getting the current document list.', 'loading')); listPanel.append(list); root.append(listPanel);
  const searchPanel = el('section', 'document-panel card'); searchPanel.append(el('h2', 'section-title', 'Search documents'));
  const searchHelp = el('p', 'muted', 'Search finds passages related to your words. The score is a relevance estimate, not a guarantee.');
  if (USE_MOCKS) searchHelp.textContent = 'Demo search runs in this browser against uploaded text files and built-in sample passages only.';
  searchPanel.append(searchHelp);
  const searchForm = el('form', 'document-search-form'); const queryLabel = el('label', 'sr-only', 'Search your documents'); queryLabel.htmlFor = 'document-query'; const query = el('input', 'search-input'); query.id = 'document-query'; query.type = 'search'; query.maxLength = 2000; query.placeholder = 'Try “network isolation”'; query.setAttribute('aria-label', 'Search your documents'); const searchButton = el('button', 'button button-secondary', 'Search'); searchButton.type = 'submit'; searchForm.append(queryLabel, query, searchButton); const results = el('div', 'passage-list'); results.append(stateCard('Search your documents', 'Type a few words to find relevant passages.')); searchPanel.append(searchForm, results); root.append(searchPanel);
  const loadList = async () => { clear(list); list.append(stateCard('Loading documents', 'Getting the current document list.', 'loading')); try { const docs = await getDocuments(); clear(list); if (!Array.isArray(docs)) throw new Error('The backend returned an unexpected document list.'); if (!docs.length) { list.append(stateCard('No documents yet', 'Add a local document to get started.')); return; } docs.forEach((doc) => list.append(documentCard(doc))); } catch (error) { clear(list); list.append(stateCard('Could not load documents', error.message || 'Check the connection and try again.', 'error', 'Try again', () => loadList())); } };
  loadList();
  form.addEventListener('submit', async (event) => {
    event.preventDefault(); const chosen = file.files?.[0]; if (!chosen) { toast('Choose a document first.', 'warning'); return; }
    const ext = fileExtension(chosen.name); if (!TYPES.has(ext)) { toast('Choose a .txt, .md, .pdf, or .docx file.', 'error'); return; }
    if (chosen.size > MAX_FILE_SIZE) { toast('This file is larger than 10 MB.', 'error'); return; }
    submit.disabled = true; submit.textContent = 'Uploading…'; progress.hidden = false; progressText.hidden = false; progressText.textContent = USE_MOCKS ? 'Reading this file in your browser…' : 'Uploading and indexing. The server is checking the document.';
    try { const added = await uploadDocument(chosen, classification.value); progressText.textContent = ['pdf', 'docx'].includes(ext) && USE_MOCKS ? `${added.name || chosen.name} was added to the demo list. Text extraction is only available with the real backend.` : `${added.name || chosen.name} was added and indexed.`; toast('Document uploaded successfully.', 'success'); file.value = ''; await loadList(); }
    catch (error) { progressText.textContent = error.message || 'The document could not be added.'; toast(progressText.textContent, 'error'); }
    finally { submit.disabled = false; submit.textContent = 'Upload document'; progress.hidden = true; }
  });
  searchForm.addEventListener('submit', async (event) => {
    event.preventDefault(); const text = query.value.trim(); clear(results); if (!text) { results.append(stateCard('Enter a search phrase', 'Type a few words, then choose Search.')); return; }
    results.append(stateCard('Searching documents', 'Looking for relevant passages.', 'loading')); searchButton.disabled = true;
    try { const matches = await searchDocuments(text); clear(results); if (!Array.isArray(matches) || !matches.length) { results.append(stateCard(`No passages found for '${text}'`, 'Try a different search phrase.')); return; }
      matches.forEach((passage) => { const card = el('article', 'passage-card'); const top = el('div', 'passage-top'); top.append(el('b', '', passage.doc || 'Document unavailable'), el('span', 'classification-chip', passage.classification || 'Classification unavailable')); card.append(top, el('p', 'passage-location', `Page ${passage.page ?? 'not specified'} · Relevance score ${Number(passage.score ?? 0).toFixed(2)}`), el('p', 'passage-text', passage.text || 'Passage text unavailable.')); results.append(card); });
    } catch (error) { clear(results); results.append(stateCard('Search failed', error.message || 'Check the connection and try again.', 'error')); }
    finally { searchButton.disabled = false; }
  });
}
