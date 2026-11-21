import { getAirGap, probeAirGap } from '../api.js';
import { el, toast, stateCard } from '../ui.js';
import { lineChart } from '../charts.js';
import { timeElement } from '../time.js';
import { text, shell, card, state, safeError, labeled, canOperate } from './shared.js';

export async function renderAirGap(host) {
  const root=shell('Air-Gap','See the observed network posture and check whether a destination would be refused.','An air-gap deployment aims to keep the assistant disconnected from outside networks. Operating-system controls provide real isolation.');host.append(root);
  root.append(el('p','demo-note','Address test checks the backend guard rule only. It does not connect to the address.'));
  const status=card('Network posture'); const graph=card('Blocked connection history'); const events=card('Blocked connections'); root.append(status,graph,events);[status,graph,events].forEach(x=>state(x,'Loading…'));
  try{const d=await getAirGap();status.replaceChildren(el('h2','section-title','Network posture'),el('p','',`Status: ${text(d.posture?.status || d.status || 'Unclear')}`),el('p','muted',(d.posture?.reasons||[]).map(text).join(' · ')||'Posture details were not supplied.'));
    if(d.series?.length)graph.append(lineChart('Blocked connections', 'Blocked connections over time', d.series.map(x=>text(x.t)), [{name:'Blocked',values:d.series.map(x=>Number(x.blocked ?? x.count)||0),className:'chart-blocked'}]));else graph.append(stateCard('No connection history yet','Use Test an address to check a backend rule.'));
    events.replaceChildren(el('h2','section-title','Blocked connections'));(d.log||[]).forEach(x=>{const row=el('p','phase-row');row.append(timeElement(x.time),document.createTextNode(` · ${text(x.host)}:${text(x.port)} · ${text(x.rule)}`));events.append(row);});if(!d.log?.length)events.append(stateCard('No blocked attempts recorded','Use Test an address to check whether a rule would block a destination.'));
  }catch(e){safeError(status,e);safeError(graph,e);safeError(events,e);}
  const formCard=card('Test an address'); const form=el('form','inline-form');const h=el('input','search-input');h.required=true;h.maxLength=253;h.autocomplete='off';h.setAttribute('aria-label','Host name or IP address');const p=el('input','search-input');p.type='number';p.min='1';p.max='65535';p.value='443';p.required=true;p.setAttribute('aria-label','Port');const result=el('div','result-area');const go=el('button','button button-primary','Test rule');go.type='submit';go.disabled=!canOperate();form.append(labeled('Host',h),labeled('Port (1–65535)',p),go);if(!canOperate())formCard.append(el('p','muted','Your viewer role cannot test an address.'));formCard.append(form,result);root.append(formCard);
  form.addEventListener('submit',async e=>{e.preventDefault();const hostValue=h.value.trim();const port=Number(p.value);if(!/^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(\.([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*$/.test(hostValue)||!Number.isInteger(port)||port<1||port>65535){toast('Enter a valid host name and port from 1 to 65535.','error');return;}go.disabled=true;state(result,'Checking the backend rule…');try{const r=await probeAirGap(hostValue,port);result.replaceChildren(el('p','',text(r.detail||r.message||r.decision||'The rule check completed.')));}catch(err){safeError(result,err);}finally{go.disabled=false;}});
}

