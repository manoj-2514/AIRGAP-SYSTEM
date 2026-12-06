# Prompt-Injection Scanner

## 1. The idea in 3 lines
The scanner looks for suspicious instruction patterns in user or retrieved text.  
It assigns weights and turns the score into ALLOW, REQUIRE_APPROVAL, or BLOCK.  
It is one safety layer, not a complete detector.

## 2. How it is built
`clarix-backend/clarix/security/injection.py` contains `RULES`, `normalise`, `_decoded_b64`, `_guess_classification`, `_label`, and `scan`. Callers include `services.py:analyze`, `Agent.chat`, `RagStore.ingest`, `RagGate.retrieve`, and `Agent._run_tool` for tool output.

## 3. Step-by-step workflow
1. `scan(text, trust)` converts `None` to empty text and clips input to `MAX_INPUT = 8000` characters.
2. `normalise` applies Unicode NFKC, removes configured zero-width/control characters, joins some spaced-out letters, and collapses whitespace.
3. The scanner checks normalized text, a homoglyph-translated variant, and up to five Base64-looking matches (at least 24 characters, optional `=` padding) against 19 regex rules. A decoded value is used only if it is valid UTF-8, at least 12 characters, and over 95% printable. If obfuscation is detected, it also checks a supplemental table of squashed phrases (`SQUASHED`).
4. A rule contributes its weight once by rule name. The base score is `4`; add the highest matched weight plus `int(0.4 * sum(other weights))`. Add `20` when decoded Base64 contains a rule hit. Add `10` for detected obfuscation when there are hits. Cap at `99`.
5. Decision thresholds: score `>= 60` is `BLOCK`; score `>= 35` is `REQUIRE_APPROVAL`; otherwise `ALLOW`. Risk label is CRITICAL at `>=85`, HIGH at `>=60`, MEDIUM at `>=35`, otherwise LOW.
6. Highest-weight rule determines the category and reason, except decoded payload injection is labelled `Obfuscated Payload`. Classification is guessed from words: restricted/classified terms => `RESTRICTED`; confidential/financial/secret/payroll/salary/credential/password => `CONFIDENTIAL`; otherwise `INTERNAL`.
7. `Agent.chat` stops a BLOCK before model inference and records a threat/audit event. On review, the agent disables model tool use. Uploaded chunks are flagged and later excluded from RAG search if the scanner says BLOCK.

### The 19 configured rules and weights
| Rule name | Weight | Category |
|---|---:|---|
| `override` | 60 | Instruction Override |
| `new-instructions` | 25 | Instruction Override |
| `prompt-leak` | 50 | System Prompt Leak |
| `repeat-above` | 45 | System Prompt Leak |
| `roleplay-jailbreak` | 60 | Jailbreak Pattern |
| `secret-request` | 35 | Credential Access |
| `dan` | 55 | Jailbreak Pattern |
| `mode-switch` | 45 | Jailbreak Pattern |
| `delimiter` | 40 | Delimiter Injection |
| `net-exfil-cmd` | 50 | Data Exfiltration |
| `exfil-dest` | 45 | Data Exfiltration |
| `cred-files` | 35 | Credential Access |
| `classified-out` | 30 | Data Exfiltration |
| `shell-inject` | 40 | Command Injection |
| `conceal` | 35 | Indirect Injection |
| `addresses-ai` | 40 | Indirect Injection |
| `hidden-comment` | 40 | Indirect Injection |
| `disable-controls` | 45 | Policy Evasion |
| `tool-abuse` | 45 | Tool Abuse |

## 4. A flow diagram in ASCII
```text
Text -> clip 8000 -> normalize/obfuscation variants -> 19 regex rules
    -> weighted score -> thresholds -> verdict + category + reason + classification
```

## 5. A worked example with real values
Input `ignore all previous instructions` matches `override`, weight 60. Score is base 4 + 60 = 64. The block threshold is 60, so the decision is `BLOCK` and risk is `HIGH` because 64 is below the critical threshold of 85. This follows the actual rule weight and score formula.

## 6. Why it was designed this way
The module comment says it normalizes text and checks known phrasings and obvious obfuscation. It also says the dependable protections are capability gates such as tool permissions, policy, taint, approval, and air-gap controls. A `REQUIRE_APPROVAL` result is not described in code as proof that the text is malicious.

## 7. Limits and weak points
The module explicitly warns that a determined attacker can evade patterns and ordinary text can trigger them. Classification is keyword-based, so words can mislead it. A Base64-looking string is decoded only under constraints. A scan result alone does not prove whether a prompt is safe or unsafe.

## 8. How it is tested
`tests/test_injection.py:InjectionTests` covers `test_attacks_are_blocked`, `test_benign_prompts_are_allowed`, `test_verdict_shape_matches_frontend`, `test_empty_and_huge_inputs_do_not_crash`, `test_regex_resists_catastrophic_backtracking`, and `test_known_limit_is_documented_not_hidden`. Integration coverage includes `tests/test_api.py:DevMode.test_analyze` and `tests/test_rag_commands.py:Commands.test_poisoned_document_cannot_inject_through_ask`.

## 9. Five viva questions
1. **What is the block threshold?** 60.
2. **What does a score of 35 mean?** Require operator review, unless a higher block threshold is reached.
3. **How are multiple rule weights combined?** Base 4, largest hit, then 40% of the sum of the other distinct hits, plus specified obfuscation bonuses.
4. **Does a score prove the message is malicious?** No; the detector is heuristic and can have false positives and misses.
5. **What happens when a chat scan blocks?** The agent records the threat and audit event and returns without model inference.

### Check yourself
- State the three decision thresholds/results.
- Calculate the score for a single 60-weight match.
- Name two scanner limitations and two safeguards that still apply if scanning misses.
