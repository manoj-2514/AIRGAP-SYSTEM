import { loadTools } from './tool-shared.js';
import { shell } from './phase3-shared.js';

export async function renderLocalTools(host){const root=shell('Local Tools','Run an available helper and review its decision, output, timing, and policy checks.','These tools run through the backend policy and sandbox controls.');host.append(root);await loadTools(root,'execute');}
