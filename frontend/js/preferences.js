const KEY = 'clarix.frontend.preferences.v1';
const DEFAULTS = { reducedMotion: false, notifications: true, presentationDemoButtons: true, simulatedHeartbeat: true };
export function getPreferences() {
  try { return { ...DEFAULTS, ...JSON.parse(localStorage.getItem(KEY) || '{}') }; }
  catch { return { ...DEFAULTS }; }
}
export function savePreferences(next) {
  const current = getPreferences(); const merged = { ...current, ...next };
  try { localStorage.setItem(KEY, JSON.stringify(merged)); } catch { /* settings remain active for this page */ }
  applyPreferences(merged); return merged;
}
export function applyPreferences(preferences = getPreferences()) {
  document.documentElement.classList.toggle('motion-reduced', Boolean(preferences.reducedMotion));
}
applyPreferences();
