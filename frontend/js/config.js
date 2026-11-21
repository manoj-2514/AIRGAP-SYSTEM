// Same-origin API. For a separately served local demo, edit this file to the backend origin.
export let USE_MOCKS = sessionStorage.getItem('clarix-mode') !== 'live';
export const API_BASE_URL = '';
export function enableDemoMode() { USE_MOCKS = true; sessionStorage.setItem('clarix-mode', 'demo'); }
export function enableLiveMode() { USE_MOCKS = false; sessionStorage.setItem('clarix-mode', 'live'); }
