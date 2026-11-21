import { enableDemoMode, enableLiveMode, USE_MOCKS } from './config.js';
import { setToken, setUnauthorizedHandler, getSession } from './api.js';

let token = '';
let identity = null;
export function getToken() { return token; }
export function getIdentity() { return identity; }
export function logout() { token = ''; identity = null; setToken(''); sessionStorage.removeItem('clarix-live-session'); window.location.replace('login.html'); }

if (document.body.classList.contains('login-page')) {
  const form = document.querySelector('#login-form');
  const field = document.querySelector('#token');
  const error = document.querySelector('#login-error');
  const demoButton = document.querySelector('#demo-button');
  const showError = (message) => { error.textContent = message; error.hidden = !message; };
  async function enterConsole(user) {
    const response = await fetch('console.html', { credentials: 'same-origin' });
    if (!response.ok) throw new Error('Could not open the console shell.');
    const markup = await response.text();
    const parsed = new DOMParser().parseFromString(markup, 'text/html');
    document.body.className = 'console-body';
    const shell = parsed.querySelector('.app-shell'); const region = parsed.querySelector('#toast-region');
    if (!shell || !region) throw new Error('The console shell is incomplete.');
    document.body.replaceChildren(...Array.from(parsed.body.children).filter((node) => node.classList.contains('ambient')), shell, region);
    history.pushState({}, '', 'console.html#/overview');
    identity = user;
    const operator = document.querySelector('#operator-name');
    const mode = document.querySelector('#mode-label');
    if (operator) operator.textContent = user.name || 'Operator';
    if (mode) mode.textContent = `${user.role || 'operator'} · ${USE_MOCKS ? 'Demo' : 'Live'}`;
    if (!USE_MOCKS) sessionStorage.setItem('clarix-live-session', '1');
    await import('./router.js');
  }
  form.addEventListener('submit', async (event) => {
    event.preventDefault(); showError('');
    const value = field.value.trim();
    enableLiveMode(); token = value; setToken(value);
    try {
      const user = await getSession();
      await enterConsole(user);
    } catch (e) {
      showError(e.status === 401 ? 'That token was not accepted. Check it and try again.' : e.status === 403 ? 'This account is not allowed to sign in here.' : (e.message || 'Sign-in failed.'));
    }
  });
  demoButton.addEventListener('click', async () => { token = ''; setToken(''); enableDemoMode(); try { await enterConsole({ name: 'Demo operator', role: 'admin' }); } catch (e) { showError(e.message); } });
}

setUnauthorizedHandler(() => {
  token = ''; setToken('');
  if (!location.pathname.endsWith('login.html')) window.location.replace('login.html');
});
