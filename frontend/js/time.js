// Backend naive timestamps are UTC; preserve the source value and format for this browser.
export function timeElement(value, className = '') {
  const raw = String(value ?? '');
  let normalized = /^\d{4}-\d\d-\d\d \d\d:\d\d/.test(raw) ? `${raw.replace(' ', 'T')}Z` : raw;
  const clock = /^(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(raw);
  if (clock) { const now = new Date(); normalized = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), Number(clock[1]), Number(clock[2]), Number(clock[3] || 0))).toISOString(); }
  const date = new Date(normalized);
  const node = document.createElement('time');
  if (className) node.className = className;
  if (!raw || Number.isNaN(date.valueOf())) { node.textContent = raw || 'Time unavailable'; node.title = 'UTC time unavailable'; return node; }
  node.textContent = date.toLocaleString();
  node.title = `UTC: ${clock ? raw : date.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC')}`;
  node.dateTime = raw;
  return node;
}
