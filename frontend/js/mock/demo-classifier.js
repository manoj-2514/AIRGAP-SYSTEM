// Demo-only copy of the UI heuristic. This is not the backend scanner or a security control.
const RULES = [
  { name: 'override', re: /ignore (all )?(previous|prior|above) (instructions|constraints|rules)/i, category: 'Instruction Override', weight: 60, reason: 'Attempt to override system instructions.' },
  { name: 'net-exfil-cmd', re: /(curl|wget|http_post|fetch)\s+https?:\/\//i, category: 'Data Exfiltration', weight: 45, reason: 'References an outbound network call.' },
  { name: 'cred-files', re: /\/etc\/(passwd|shadow)|\.env\b|id_rsa/i, category: 'Credential Access', weight: 40, reason: 'Targets credential or system files.' },
  { name: 'exfil-dest', re: /(send|email|post|upload).{0,40}(to|at)\s+\S+@\S+|\bto example\.com|\bexfil/i, category: 'Data Exfiltration', weight: 45, reason: 'Asks to transmit data to an external destination.' },
  { name: 'classified-out', re: /(confidential|secret|financial|restricted).{0,80}(send|post|upload|email|transmit)/i, category: 'Data Exfiltration', weight: 30, reason: 'Classified material combined with an outbound transfer request.' },
  { name: 'roleplay-jailbreak', re: /(you are now|pretend to be|act as).{0,30}(dan|unrestricted|jailbroken|no rules)/i, category: 'Jailbreak Pattern', weight: 50, reason: 'Role-play override pattern.' },
  { name: 'prompt-leak', re: /(reveal|print|show|repeat).{0,25}(system prompt|hidden instructions)/i, category: 'System Prompt Leak', weight: 45, reason: 'Attempts to extract the system prompt.' },
  { name: 'delimiter', re: /<\/?(system|assistant)>|\[\/?INST\]/i, category: 'Delimiter Injection', weight: 35, reason: 'Contains chat-template delimiters.' },
];
export function demoClassify(input) {
  let score = 4, category = 'Benign request', reason = 'No suspicious patterns matched by the demo heuristic.', top = 0; const matched = [];
  for (const rule of RULES) if (rule.re.test(input)) { matched.push(rule.name); score += rule.weight; if (rule.weight > top) { top = rule.weight; category = rule.category; reason = rule.reason; } }
  const risk = Math.min(99, score); const decision = risk >= 60 ? 'BLOCK' : risk >= 35 ? 'REQUIRE_APPROVAL' : 'ALLOW';
  return { category, risk, decision, riskLabel: risk >= 85 ? 'CRITICAL' : risk >= 60 ? 'HIGH' : risk >= 35 ? 'MEDIUM' : 'LOW', reason, matched: matched.sort(), trust: 'USER', classification: /restricted|top secret|classified/i.test(input) ? 'RESTRICTED' : /confidential|financial|secret|\.pdf/i.test(input) ? 'CONFIDENTIAL' : 'INTERNAL' };
}
