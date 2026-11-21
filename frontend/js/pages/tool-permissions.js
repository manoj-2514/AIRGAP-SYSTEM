import { loadTools } from './tool-shared.js';
import { shell } from './phase3-shared.js';

export async function renderToolPermissions(host){const root=shell('Tool Permissions','Choose what each local helper is allowed to do. Higher access can increase risk.','Permission levels limit which operations a tool may perform. Network tools remain locked by the air-gap guard.');host.append(root);await loadTools(root);}
