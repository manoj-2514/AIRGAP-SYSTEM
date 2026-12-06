"""Policy-gated retrieval used by both the agent and the rag_search tool."""
from __future__ import annotations

from ..security import injection
from ..security.policy import ActionContext
from ..security.taint import TaintContext
from .relevance import filter_relevant


class RagGate:
    def __init__(self, ctx):
        self.ctx = ctx

    def authorize_document_read(self, name: str, classification: str, taint: TaintContext, actor: str) -> dict:
        """Apply the same policy and pending rag_read approval path used by retrieval."""
        ctx = self.ctx
        action = ActionContext(kind="rag_read", verb="READ", resource=name, resource_class=classification, user=actor, taint=taint,
                               extra={"risk": "MEDIUM" if classification in ("CONFIDENTIAL", "RESTRICTED") else "LOW"})
        policy = ctx.policy.evaluate(action)
        approval_id = None
        if policy.decision != "ALLOW":
            pending = ctx.db.one("SELECT id FROM approvals WHERE status='PENDING' AND tool='Local RAG' AND resource=?", (name,))
            approval_id = pending["id"] if pending else None
            if policy.decision == "REQUIRE_APPROVAL" and not approval_id:
                approval_id = ctx.approvals.create(action=f"Read {classification} document {name} for retrieval", tool="Local RAG", resource=name,
                                                    risk="HIGH", classification=classification, requester=f"Agent Reasoning Core ({actor})",
                                                    pending={"kind": "rag_read", "doc": name}, policy_id=policy.primary,
                                                    reason="; ".join(policy.reasons))["id"]
        return {"decision": policy.decision, "approval_id": approval_id, "policy": policy, "reasons": list(policy.reasons)}

    def retrieve(self, query: str, taint: TaintContext, actor: str, k: int = 4) -> dict:
        ctx = self.ctx
        allowed, withheld, approval_ids, quarantined = [], {}, [], 0
        cands = ctx.rag.search(query, k=k * 3)
        relevant, best, irrelevant = filter_relevant(cands, ctx.settings)
        relevant_ids = {id(chunk) for chunk in relevant}
        ignored = [chunk for chunk in cands if id(chunk) not in relevant_ids]
        for ch in relevant:
            if len(allowed) >= k:
                break
            access = self.authorize_document_read(ch["doc"], ch["classification"], taint, actor)
            pol = access["policy"]
            if access["decision"] != "ALLOW":
                if ch["doc"] not in withheld:
                    ap_id = access["approval_id"]
                    withheld[ch["doc"]] = ap_id
                    if ap_id:
                        approval_ids.append(ap_id)
                continue
            if injection.scan(ch["text"], "RETRIEVED_DATA").decision == "BLOCK":
                quarantined += 1
                continue
            taint.absorb("RETRIEVED_DATA", f"{ch['doc']} p.{ch['page']}", ch["classification"])
            allowed.append(ch)
        result = {"chunks": allowed, "withheld": withheld, "approvals": approval_ids,
                  "quarantined": quarantined, "best": best, "irrelevant": irrelevant}
        if ctx.settings.rag_debug:
            debug_reasons = [f"{doc}: score {max(ch['score'] for ch in relevant if ch['doc'] == doc):.2f}"
                             for doc in withheld]
            if ignored:
                top_ignored = max(ignored, key=lambda chunk: chunk["score"])
                debug_reasons.append(f"Best ignored passage: {top_ignored['doc']} score {top_ignored['score']:.2f}")
            result["debug_reasons"] = debug_reasons
        return result

    def search_for_tool(self, query: str, taint: TaintContext, actor: str, include_sources: bool = False) -> str | tuple[str, list[dict]]:
        r = self.retrieve(query, taint, actor, k=3)
        lines = [f"[{c['doc']} p.{c['page']} | {c['classification']} | score {c['score']:.2f}] {c['text'][:400]}" for c in r["chunks"]]
        if r["withheld"]:
            lines.append("Withheld (operator approval required): " + ", ".join(f"{d} ({a or 'blocked'})" for d, a in r["withheld"].items()))
        text = "\n".join(lines) or "No matching chunks."
        return (text, r["chunks"]) if include_sources else text
