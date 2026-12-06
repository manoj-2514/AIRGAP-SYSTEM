import { API_BASE_URL, USE_MOCKS } from './config.js';
let bearerToken = '';
let unauthorized = () => {};
export function setToken(value) { bearerToken = value || ''; }
export function setUnauthorizedHandler(handler) { unauthorized = handler; }

export class ApiError extends Error {
  constructor(message, status = 0) { super(message); this.name = 'ApiError'; this.status = status; }
}

export async function api(path, options = {}) {
  if (USE_MOCKS) throw new ApiError('This request has no mock implementation. Sign in to a live backend.');
  const headers = new Headers(options.headers || {});
  if (bearerToken && options.auth !== false) headers.set('Authorization', `Bearer ${bearerToken}`);
  if (options.body && !(options.body instanceof FormData) && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  let response;
  try { response = await fetch(`${API_BASE_URL}${path}`, { ...options, headers, credentials: 'same-origin' }); }
  catch { throw new ApiError('Could not reach the backend. Check that it is running on this origin.'); }
  if (response.status === 401) { unauthorized(); throw new ApiError('Your session was not accepted. Please sign in again.', 401); }
  if (response.status === 403) throw new ApiError('Your role cannot do this. Contact an administrator if you need access.', 403);
  if (response.status === 429) throw new ApiError('Too many requests. Wait a moment, then try again.', 429);
  if (!response.ok) {
    const message = response.status >= 500
      ? 'The backend could not complete that request. Try again shortly.'
      : response.status === 404
        ? 'This service or item is not available. Refresh the page and try again.'
        : 'The request could not be completed. Check the information and try again.';
    if ([400, 404, 409, 413, 415, 422].includes(response.status)) {
      try {
        const body = await response.clone().json();
        const serverMessage = body?.error?.message ?? body?.message;
        if (typeof serverMessage === 'string') {
          const safe = serverMessage.trim();
          const looksUnsafe = !safe || safe.length > 500 || /[<>]|Traceback \(most recent call last\)|\n\s*File ".*", line \d+/i.test(safe);
          if (!looksUnsafe) throw new ApiError(safe, response.status);
        }
      } catch (error) {
        if (error instanceof ApiError) throw error;
      }
    }
    throw new ApiError(message, response.status);
  }
  if (response.status === 204) return null;
  try { return await response.json(); }
  catch { throw new ApiError('The backend returned an unreadable response.', response.status); }
}

export async function getOverview() { return USE_MOCKS ? (await import('./mock/data.js')).overview() : api('/api/overview'); }
export async function getPolicies() { return USE_MOCKS ? (await import('./mock/data.js')).policies() : api('/api/policies'); }
export async function updatePolicy(id, enabled) { return USE_MOCKS ? (await import('./mock/data.js')).updatePolicy(id, enabled) : api(`/api/policies/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ enabled }) }); }
export async function getOllamaStatus() { return USE_MOCKS ? (await import('./mock/data.js')).ollamaStatus() : api('/api/ollama/status'); }
export async function sendChat(message, model, sessionId) { return USE_MOCKS ? (await import('./mock/data.js')).chat(message, model, sessionId) : api('/api/agent/chat', { method: 'POST', body: JSON.stringify({ message, model, sessionId }) }); }
export async function getApprovals() { return USE_MOCKS ? (await import('./mock/data.js')).approvals() : api('/api/approvals'); }
export async function resolveApproval(id, decision, note) { return USE_MOCKS ? (await import('./mock/data.js')).resolveApproval(id, decision, note) : api(`/api/approvals/${encodeURIComponent(id)}/resolve`, { method: 'POST', body: JSON.stringify({ decision, note }) }); }
export async function simulateApproval() { return USE_MOCKS ? (await import('./mock/data.js')).simulateApproval() : api('/api/approvals/simulate', { method: 'POST', body: '{}' }); }
export async function getAudit(limit = 500) { return USE_MOCKS ? (await import('./mock/data.js')).auditEvents() : api(`/api/audit?limit=${encodeURIComponent(limit)}`); }
export async function verifyAudit() { return USE_MOCKS ? (await import('./mock/data.js')).verifyDemoAudit() : api('/api/audit/verify'); }
export async function getAuditHead() { return USE_MOCKS ? (await import('./mock/data.js')).auditHead() : api('/api/audit/head'); }
export async function createAuditCheckpoint() { return api('/api/audit/checkpoint', { method: 'POST', body: '{}' }); }
export async function verifyAuditCheckpoint(rawJson) { return api('/api/audit/checkpoint/verify', { method: 'POST', body: rawJson, headers: { 'Content-Type': 'application/json' } }); }
export async function getDocuments() { return USE_MOCKS ? (await import('./mock/data.js')).documents() : api('/api/rag/documents'); }
export async function deleteDocument(name) { return USE_MOCKS ? (await import('./mock/data.js')).deleteDocument(name) : api(`/api/rag/documents/${encodeURIComponent(name)}`, { method: 'DELETE' }); }
export async function uploadDocument(file, classification) {
  if (USE_MOCKS) return (await import('./mock/data.js')).ingestDocument(file, classification);
  const form = new FormData(); form.append('classification', classification); form.append('file', file, file.name);
  return api('/api/rag/ingest', { method: 'POST', body: form });
}
export async function searchDocuments(q) { return USE_MOCKS ? (await import('./mock/data.js')).searchDocuments(q) : api('/api/rag/query', { method: 'POST', body: JSON.stringify({ q }) }); }
export async function getSecurityMonitor() { return USE_MOCKS ? (await import('./mock/data.js')).securityMonitor() : api('/api/security/monitor'); }
export async function getThreats() { return USE_MOCKS ? (await import('./mock/data.js')).threats() : api('/api/security/threats'); }
export async function analyzePrompt(input) { return USE_MOCKS ? (await import('./mock/demo-classifier.js')).demoClassify(input) : api('/api/security/analyze', { method: 'POST', body: JSON.stringify({ input }) }); }
export async function runTaintScenario() { return USE_MOCKS ? (await import('./mock/data.js')).taintScenario() : api('/api/taint/scenario', { method: 'POST', body: '{}' }); }
export async function getAirGap() { return USE_MOCKS ? (await import('./mock/data.js')).airGap() : api('/api/airgap'); }
export async function probeAirGap(host, port) { return USE_MOCKS ? (await import('./mock/data.js')).probeAirGap(host, port) : api('/api/airgap/probe', { method: 'POST', body: JSON.stringify({ host, port }) }); }
export async function getTools() { return USE_MOCKS ? (await import('./mock/data.js')).tools() : api('/api/tools'); }
export async function setToolPermission(id, level) { return USE_MOCKS ? (await import('./mock/data.js')).setToolPermission(id, level) : api(`/api/tools/${encodeURIComponent(id)}/permission`, { method: 'PUT', body: JSON.stringify({ level }) }); }
export async function executeTool(id, input) { return USE_MOCKS ? (await import('./mock/data.js')).executeTool(id, input) : api(`/api/tools/${encodeURIComponent(id)}/execute`, { method: 'POST', body: JSON.stringify({ input }) }); }
export async function benchmarkModel(model, temperature, topP) { return USE_MOCKS ? (await import('./mock/data.js')).benchmarkModel(model, temperature, topP) : api('/api/ollama/benchmark', { method: 'POST', body: JSON.stringify({ model, temperature, topP }) }); }
export async function getHealth() { return USE_MOCKS ? (await import('./mock/data.js')).health() : api('/api/health'); }
export async function getPublicHealth() { return USE_MOCKS ? (await import('./mock/data.js')).publicHealth() : api('/health', { auth: false }); }
export async function getSession() { return api('/api/session'); }
export async function getSlackStatus() { return USE_MOCKS ? (await import('./mock/data.js')).slackStatus() : api('/api/integrations/slack'); }
export async function sendSlackTest() { return USE_MOCKS ? (await import('./mock/data.js')).slackTest() : api('/api/integrations/slack/test', { method: 'POST', body: '{}' }); }
