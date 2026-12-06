"""Build the source-checked Clarix Slack integration guide as an A4 PDF."""
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate, Frame, PageBreak, PageTemplate, Paragraph, Spacer, Table,
    TableStyle, Flowable, KeepTogether,
)
from reportlab.graphics.shapes import Drawing, Rect, String, Line, Polygon


OUT = Path(__file__).resolve().parent / "Clarix-Slack-Integration.pdf"
PAGE_W, PAGE_H = A4
INK = colors.HexColor("#1E2A43")
BLUE = colors.HexColor("#496BE0")
PALE = colors.HexColor("#F2F5FC")
MUTED = colors.HexColor("#5D6D88")
GREEN = colors.HexColor("#19825A")
AMBER = colors.HexColor("#A56800")

styles = getSampleStyleSheet()
styles.add(ParagraphStyle(name="TitleClarix", parent=styles["Title"], fontName="Helvetica-Bold",
                          fontSize=25, leading=30, textColor=INK, alignment=TA_LEFT, spaceAfter=7))
styles.add(ParagraphStyle(name="SubtitleClarix", parent=styles["Normal"], fontName="Helvetica",
                          fontSize=11, leading=16, textColor=MUTED, spaceAfter=12))
styles.add(ParagraphStyle(name="SectionClarix", parent=styles["Heading1"], fontName="Helvetica-Bold",
                          fontSize=15, leading=19, textColor=INK, spaceBefore=2, spaceAfter=9, keepWithNext=True))
styles.add(ParagraphStyle(name="SubClarix", parent=styles["Heading2"], fontName="Helvetica-Bold",
                          fontSize=10, leading=13, textColor=BLUE, spaceBefore=7, spaceAfter=4, keepWithNext=True))
styles.add(ParagraphStyle(name="BodyClarix", parent=styles["BodyText"], fontName="Helvetica",
                          fontSize=8.7, leading=12.2, textColor=INK, spaceAfter=6))
styles.add(ParagraphStyle(name="SmallClarix", parent=styles["BodyText"], fontName="Helvetica",
                          fontSize=7.3, leading=9.5, textColor=MUTED, spaceAfter=4))
styles.add(ParagraphStyle(name="TableHeadClarix", parent=styles["BodyText"], fontName="Helvetica-Bold",
                          fontSize=7.6, leading=9, textColor=colors.white))
styles.add(ParagraphStyle(name="TableClarix", parent=styles["BodyText"], fontName="Helvetica",
                          fontSize=7.1, leading=9.1, textColor=INK))
styles.add(ParagraphStyle(name="VivaClarix", parent=styles["BodyText"], fontName="Helvetica",
                          fontSize=8.2, leading=11, textColor=INK, spaceAfter=5))
styles.add(ParagraphStyle(name="CalloutClarix", parent=styles["BodyText"], fontName="Helvetica-Bold",
                          fontSize=9, leading=13, textColor=INK, backColor=PALE,
                          borderColor=colors.HexColor("#D9E2F6"), borderWidth=0.6,
                          borderPadding=8, spaceBefore=5, spaceAfter=7))


def p(text, style="BodyClarix"):
    return Paragraph(text, styles[style])


def code(name):
    return f'<font name="Courier">{escape(name)}</font>'


def bullets(items):
    return [p("- " + item) for item in items]


class FlowDiagram(Flowable):
    """ReportLab vector diagram. No external image or internet asset is used."""
    def __init__(self):
        super().__init__()
        self.width, self.height = 470, 286

    def draw(self):
        d = Drawing(self.width, self.height)
        labels = [
            ("Security policy decides REQUIRE_APPROVAL", "Normal action is paused"),
            ("Approvals.create", "Saves PENDING approval and audit event"),
            ("Approvals.on_create -> SlackNotifier.emit", "Queues generic event without HTTP"),
            ("Slack notifier worker", "Validates payload; performs HTTPS POST"),
            ("Slack Incoming Webhook", "Operator sees alert in configured channel"),
            ("Operator -> Clarix Human Approval page", "Decision is made and recorded inside Clarix"),
        ]
        box_w, box_h = 394, 34
        x = (self.width - box_w) / 2
        top = self.height - box_h
        for idx, (title, subtitle) in enumerate(labels):
            y = top - idx * 47
            fill = PALE if idx not in (3, 4) else colors.HexColor("#EAF7F1")
            d.add(Rect(x, y, box_w, box_h, rx=7, ry=7, fillColor=fill,
                       strokeColor=BLUE if idx not in (3, 4) else GREEN, strokeWidth=1))
            d.add(String(x + 12, y + 21, title, fontName="Helvetica-Bold", fontSize=8.2, fillColor=INK))
            d.add(String(x + 12, y + 8, subtitle, fontName="Helvetica", fontSize=7.2, fillColor=MUTED))
            if idx < len(labels) - 1:
                cx = self.width / 2
                y1, y2 = y - 1, y - 12
                d.add(Line(cx, y1, cx, y2, strokeColor=BLUE, strokeWidth=1.2))
                d.add(Polygon([cx - 3, y2 + 4, cx + 3, y2 + 4, cx, y2],
                              fillColor=BLUE, strokeColor=BLUE))
        d.drawOn(self.canv, 0, 0)


def footer(canvas, doc):
    canvas.saveState()
    canvas.setStrokeColor(colors.HexColor("#DDE4F2"))
    canvas.line(18 * mm, 14 * mm, PAGE_W - 18 * mm, 14 * mm)
    canvas.setFont("Helvetica", 7.4)
    canvas.setFillColor(MUTED)
    canvas.drawString(18 * mm, 9 * mm, "Clarix Slack integration - code-verified guide")
    canvas.drawRightString(PAGE_W - 18 * mm, 9 * mm, f"Page {doc.page}")
    canvas.restoreState()


doc = BaseDocTemplate(str(OUT), pagesize=A4, leftMargin=19 * mm, rightMargin=19 * mm,
                      topMargin=17 * mm, bottomMargin=20 * mm,
                      title="Clarix Slack Integration", author="Clarix project guide")
frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="main",
              leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
doc.addPageTemplates([PageTemplate(id="numbered", frames=frame, onPage=footer)])
story = []

# Page 1
story += [p("Clarix Slack Integration", "TitleClarix"),
          p("What it does, why it exists, how it works, and how to explain it", "SubtitleClarix"),
          p("1. Summary", "SectionClarix"),
          p("Clarix can send short Slack alerts when selected security events happen. The feature is optional and off when no valid webhook is configured. It sends only generic event details and approved identifiers. It does not let anyone approve an action in Slack; the operator must return to Clarix to decide."),
          p("2. Why it was added", "SectionClarix"),
          p("An operator may not be watching the Clarix page when a high-risk event or approval request appears. An alert can help the operator notice and open Clarix sooner. The alert is outbound-only: Clarix posts to a Slack Incoming Webhook and does not receive Slack commands."),
          p("There is an honest design tension. Clarix blocks internet access to protect local data, while Slack itself needs internet access. Therefore Slack is a deliberate, opt-in exception for one notifier worker. With alerts enabled, the app reports NOT_ISOLATED. A deployment that must have no internet access should leave Slack disabled."),
          p("3. Where it fits in the architecture", "SectionClarix"),
          FlowDiagram(),
          p("An approval is saved and audited by Clarix before its notification hook runs. The alert is a notice, not an approval channel. The approval route in <font name='Courier'>clarix/web/routes.py</font> is still the way an admin or operator resolves it.", "SmallClarix"),
          PageBreak()]

# Page 2
story += [p("4. One notification, step by step", "SectionClarix"),
          p("Example: a policy requires review before a confidential document can be read."),
          p("1. The agent or a tool reaches a policy decision that requires approval. The policy engine itself does not send Slack messages."),
          p(f"2. {code('Approvals.create')} in {code('clarix/approvals.py')} inserts a PENDING approval and writes an audit event."),
          p(f"3. After saving it, {code('Approvals.create')} calls the registered {code('on_create')} callback with {code('approval_pending')}, a severity and IDs."),
          p(f"4. {code('Context.__init__')} in {code('clarix/context.py')} connects that callback to {code('SlackNotifier.emit')} in {code('clarix/slack.py')}.") ,
          p(f"5. {code('SlackNotifier.emit')} filters the ID allowlist, applies duplicate and rate limits, then uses {code('put_nowait')} on a queue. It does not perform the HTTP call in the approval request."),
          p(f"6. The notifier worker builds the generic message and invokes {code('_post')}. The worker runs in a background thread named {code('clarix-slack-notifier')}.") ,
          p(f"7. {code('_post')} validates the URL again and sends HTTPS through Python {code('urllib')} with a three-second timeout, TLS certificate verification, no redirects and no system proxy."),
          p("8. The operator sees the alert, opens Clarix, reviews the pending request, then approves or denies it on the Human Approval page. The normal approval logic records the decision."),
          p("Where to verify this: " + ", ".join(code(x) for x in ("clarix/approvals.py", "clarix/context.py", "clarix/slack.py", "clarix/web/routes.py")) + "."),
          p("Important boundary", "SubClarix"),
          p("Slack contains no button or handler that resolves an approval. The approved action still uses Clarix's existing policy re-check and approval-resume path."),
          PageBreak()]

# Page 3
story += [p("5. Configuration", "SectionClarix"),
          p("Slack has two environment variables and two corresponding Settings fields. The webhook value is read from the process environment only; the dotenv loader explicitly skips it."),
          ]
rows = [
    [p("Name", "TableHeadClarix"), p("Default / behavior", "TableHeadClarix"), p("What it controls", "TableHeadClarix")],
    [p(code("CLARIX_SLACK_WEBHOOK_URL"), "TableClarix"), p("Unset or blank", "TableClarix"), p("Required. With no URL, Slack is off. Must be HTTPS, host exactly hooks.slack.com, path beginning /services/, no user information, explicit custom port, query or fragment. It is not loaded from .env.", "TableClarix")],
    [p(code("CLARIX_SLACK_ENABLED"), "TableClarix"), p("If URL is valid, defaults to enabled; false disables it", "TableClarix"), p("Explicit on/off switch. If the URL is missing, setting this alone does not turn Slack on.", "TableClarix")],
    [p(code("Settings.slack_webhook_url"), "TableClarix"), p("Empty string; repr hidden", "TableClarix"), p("Stores the environment value in backend memory. It is never returned by the Slack status API.", "TableClarix")],
    [p(code("Settings.slack_enabled"), "TableClarix"), p("False for direct Settings construction", "TableClarix"), p("The effective enabled flag from environment loading also requires a non-empty webhook URL.", "TableClarix")],
]
table = Table(rows, colWidths=[48 * mm, 48 * mm, 69 * mm], repeatRows=1)
table.setStyle(TableStyle([
    ("BACKGROUND", (0, 0), (-1, 0), BLUE), ("BACKGROUND", (0, 1), (-1, -1), PALE),
    ("GRID", (0, 0), (-1, -1), 0.45, colors.HexColor("#D8E0EF")),
    ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 5),
    ("RIGHTPADDING", (0, 0), (-1, -1), 5), ("TOPPADDING", (0, 0), (-1, -1), 5),
    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
]))
story += [table, Spacer(1, 7),
          p("Other controls are code-level, not environment settings: the admin-only test endpoint is limited to one test request every 30 seconds; normal alerts have their own queue and rate controls."),
          p("6. What is sent, and what is not", "SectionClarix"),
          p("For normal events, <font name='Courier'>SlackNotifier._payload</font> creates top-level JSON fields <font name='Courier'>text</font> and <font name='Courier'>metadata</font>. The metadata fields are exactly <font name='Courier'>eventType</font>, <font name='Courier'>severity</font>, <font name='Courier'>ids</font>, <font name='Courier'>time</font>, and <font name='Courier'>hint</font>. The IDs object accepts only <font name='Courier'>approvalId</font> and <font name='Courier'>policyId</font>. Failed-login alerts add a <font name='Courier'>count</font> field. The test alert instead sends only the fixed top-level <font name='Courier'>text</font> field."),
          p("The Slack text is built from Event, Severity, allowed IDs, an optional count, Time, and the fixed hint Open the Clarix console. Approval classification is not included. A LOW approval severity is raised to MEDIUM."),
          p("Never sent: prompt text, document names or text, tool arguments or output, usernames, IP addresses, webhook URL, reasons, or file contents. The test message is a fixed generic text. The code tests its allowlist against sensitive sample strings.", "CalloutClarix"),
          PageBreak()]

# Page 4
story += [p("7. Air-gap guard and firewall interaction", "SectionClarix"),
          p(f"{code('clarix/airgap/guard.py')} patches Python socket connection and DNS functions. The temporary exception is a thread-local flag used by the notifier while {code('_post')} is sending. The exception accepts DNS lookup only for {code('hooks.slack.com')} on port 443, remembers the resulting IP addresses in thread-local state, and allows a TCP connection only to one of those addresses on port 443. It does not permit arbitrary hosts or ports."),
          p(f"The guard also patches the {code('getaddrinfo')} global captured by {code('socket.create_connection')}. It is not enough to patch only {code('socket.getaddrinfo')}, because {code('create_connection')} may resolve through its module-level reference. Tests cover both DNS lookup and the actual create_connection path, including IPv6 address handling and non-notifier threads."),
          p("The notifier uses a standard TLS context, so certificate verification remains on. It disables proxy environment settings with an empty ProxyHandler and rejects redirects. A guard denial is recorded locally as a blocked connection. The notifier's own guard event is excluded from Slack emission to avoid an alert loop."),
          p("Firewall files", "SubClarix"),
          p(f"The supplied examples are {code('clarix-backend/deploy/nftables-airgap.conf')}, {code('clarix-backend/deploy/iptables-airgap.sh')}, {code('clarix-backend/deploy/pf-airgap.conf')}, and {code('clarix-backend/deploy/clarix.service')}. As written, their egress rules allow loopback and drop/deny other outbound traffic. They contain no Slack host exception. If these rules are active, a real webhook call is blocked at the operating-system layer, even though the in-process guard has a notifier exception."),
          p("The in-process guard is defence in depth, not a firewall. It cannot control other processes, native code that bypasses Python sockets, or a privileged user. The README calls the OS examples untested in the build environment. Enabling Slack means accepting internet egress and designing any necessary OS rule separately; the current firewall examples do not implement that exception.", "CalloutClarix"),
          PageBreak()]

# Page 5
story += [p("8. Failure handling", "SectionClarix"),
          p("The worker catches send exceptions. It records a short stable code in the status and warning log, never the exception message, response body, URL or payload. It writes a Slack Notifier audit event on success and failure. Queue-full and rate-limited attempts are also recorded. The audit helper catches its own errors so an audit failure does not crash the worker."),
          p("Safe failure codes", "SubClarix"),
          p("The implementation recognizes <font name='Courier'>dns_blocked</font>, <font name='Courier'>dns_failed</font>, <font name='Courier'>connect_timeout</font>, <font name='Courier'>connect_refused</font>, <font name='Courier'>tls_error</font>, <font name='Courier'>http_&lt;status&gt;</font>, <font name='Courier'>url_invalid</font>, <font name='Courier'>queue_full</font>, <font name='Courier'>rate_limited</font>, <font name='Courier'>guard_blocked</font>, and <font name='Courier'>unknown</font>. The UI exposes the last result code through the admin-only status response."),
          p("A Slack failure does not undo or resolve an approval. Approval creation is committed before the notifier callback, and sending is queued. The send has a three-second timeout. Invalid configuration disables the notifier and exposes only the safe code."),
          p("Rate controls", "SubClarix"),
          p("Normal events are deduplicated by event and IDs for 30 seconds, limited to 10 queued sends in 60 seconds, and placed on a queue with capacity 100. Repeated failed logins become one count per minute after three failures. The fixed test alert has a 30-second notifier cooldown and the route is rate-limited too."),
          p("9. Live-testing finding and history", "SectionClarix"),
          p("The Slack code and guard code share a comment describing a concrete resolver bug: Python's socket.create_connection can use a module-level getaddrinfo reference captured before the guard patches socket.getaddrinfo. If only the socket attribute were patched, the Slack worker's lookup could bypass the intended wrapper, and the connect stage would not have the DNS-resolved IP needed for its narrow allow rule."),
          p("The current fix stores and patches that captured reference during guard installation, restores it on uninstall, and stores resolved addresses in thread-local state. The worker's connect permission then checks both the resolved IP and port 443. Tests named test_only_worker_thread_scope_can_resolve_slack_and_other_hosts_stay_blocked and test_create_connection_uses_guarded_resolver_and_worker_scope_only exercise these cases."),
          p("History check: the only Slack-related log entry is commit 72e399a, titled feat(backend): harness, policies, approvals, audit, Slack alerts, tests. That commit contains the guard fix and its tests. There is no separate commit or checked-in incident note proving when the live failure happened or that a real Slack send was used to validate the fix. Current code and mocked tests confirm the intended path; live delivery remains environment-dependent.", "CalloutClarix"),
          p("Status: the specific getaddrinfo/create_connection gap is fixed in current code and covered by tests. Whether the user's machine can deliver to Slack also depends on DNS, internet access, webhook validity, and OS firewall rules.", "SmallClarix"),
          PageBreak()]

# Page 6
story += [p("10. Slack tests", "SectionClarix"),
          p("All Slack-specific tests are in <font name='Courier'>clarix-backend/tests/test_slack.py</font>. They inject a sender function or mock network behavior; they do not send to Slack."),
          ]
test_rows = [
    ("test_disabled_by_default_and_url_validation", "Feature default, environment behavior, dotenv exclusion, URL constraints"),
    ("test_payload_allowlist_omits_sensitive_strings", "Payload excludes prompt-like text, usernames, and IP values"),
    ("test_low_risk_pending_approval_alert_is_medium", "LOW approval severity is changed to MEDIUM"),
    ("test_approval_and_blocked_injection_emit_generic_alerts", "Approval and high-risk injection events use generic content"),
    ("test_prompt_injection_page_analyzer_emits_alert", "Analyzer path can queue a generic injection alert"),
    ("test_send_failure_does_not_loop_or_log_url", "Notifier failure avoids recursive alerts and URL logging"),
    ("test_rate_limit_dedup_and_aggregate_failed_logins", "Dedupe, limits, count aggregation, test cooldown"),
    ("test_admin_only_status_and_test_routes", "Admin route roles and HTTP rate limiting"),
    ("test_only_worker_thread_scope_can_resolve_slack_and_other_hosts_stay_blocked", "DNS exception is thread-local and host-specific"),
    ("test_create_connection_uses_guarded_resolver_and_worker_scope_only", "The real create_connection resolver path and 443 IP check"),
    ("test_all_safe_failure_codes", "Stable failure reasons and safe log text"),
    ("test_settings_repr_and_captured_logs_do_not_contain_webhook", "Webhook secrecy in repr and logs"),
    ("test_audit_append_from_two_threads_preserves_hash_chain", "Concurrent audit appends preserve verification"),
]
test_data = [[p("Test", "TableHeadClarix"), p("What it proves", "TableHeadClarix")]]
for name, purpose in test_rows:
    test_data.append([p(code(name), "TableClarix"), p(escape(purpose), "TableClarix")])
test_table = Table(test_data, colWidths=[91 * mm, 74 * mm], repeatRows=1)
test_table.setStyle(TableStyle([
    ("BACKGROUND", (0, 0), (-1, 0), BLUE), ("BACKGROUND", (0, 1), (-1, -1), PALE),
    ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#D8E0EF")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
]))
story += [test_table, Spacer(1, 6),
          p("11. Two-minute teacher demo", "SectionClarix"),
          p("1. Start Clarix with Slack disabled. Open Settings and show that alerts are off. Explain that the system has no internet exception in this state."),
          p("2. To show delivery, configure a valid Incoming Webhook in the backend process environment, start or restart Clarix, sign in as admin, open Settings, and click Send test message. Show the generic message in the configured channel. Do not display or copy the webhook value."),
          p("3. In Tool Permissions, set Calculator to RESTRICTED. In Local Tools, run 12 + 30. Show the approval ID in Clarix and the generic approval alert in Slack."),
          p("4. Return to Clarix Approvals and approve or deny there. Explain that Slack only notifies; it cannot resolve the request."),
          p("No real Slack option: from clarix-backend, run <font name='Courier'>.\\.venv\\Scripts\\python.exe -m unittest tests.test_slack</font>. The tests inject a local sender callback and record payloads, but the application has no local mock HTTP receiver or UI setting for another webhook host. The Settings test button needs internet access and a valid Slack Incoming Webhook for a live delivery demo. Firewall examples as supplied block that egress.", "CalloutClarix"),
          PageBreak()]

# Page 7
story += [p("12. Limitations and future work", "SectionClarix"),
          *bullets([
              "Slack is an optional internet dependency. It conflicts with a strict air-gap requirement; disabling it is the only built-in way to avoid this outbound exception.",
              "The code sends alerts to Slack Incoming Webhooks only. It has no Slack command listener, interactive approval, delivery receipt workflow, or retry/backoff queue shown in the implementation.",
              "The queue is in memory. A process stop can lose queued alerts; persistence is not implemented.",
              "A successful HTTP response means the webhook accepted the post; the application does not verify that a human read it.",
              "The worker allows only hooks.slack.com on resolved IPs and TCP 443 at the Python socket layer. OS firewall examples have no Slack allowance and are documented as untested.",
              "Tests mock the send path. A real delivery check requires a configured webhook and network access.",
              "Status reports only the last result, time and enabled event names; it is not a delivery history dashboard.",
          ]),
          p("Future work could add a deliberate OS firewall allowlist design, durable queueing, retry policy, delivery monitoring, and a controlled local test receiver. These are suggestions, not current features.", "SmallClarix"),
          p("13. Viva questions - part 1", "SectionClarix"),
          p("Q1. What is an Incoming Webhook? <b>A.</b> A secret URL that accepts an HTTP POST and places the message in a configured Slack channel." , "VivaClarix"),
          p("Q2. Why is Slack optional? <b>A.</b> It needs internet access, which conflicts with a fully air-gapped deployment." , "VivaClarix"),
          p("Q3. Does Slack approve a request? <b>A.</b> No. An admin or operator resolves it inside Clarix." , "VivaClarix"),
          p("Q4. What alerts are available? <b>A.</b> Pending approval, high-risk injection block, failed audit verification, guard-blocked outbound attempt, and aggregated failed logins." , "VivaClarix"),
          p("Q5. What can an approval alert identify? <b>A.</b> Its event type and severity, plus approved approval and policy IDs, time and a fixed hint. It does not include the document or reason." , "VivaClarix"),
          PageBreak()]

# Page 8
story += [p("13. Viva questions - part 2", "SectionClarix"),
          p("Q6. How does the notifier avoid blocking a chat request? <b>A.</b> The callback places the event on a bounded queue; a background worker performs the HTTP request." , "VivaClarix"),
          p("Q7. How is the webhook URL protected? <b>A.</b> It is process-environment-only, omitted from Settings repr, API status, log messages and exception text." , "VivaClarix"),
          p("Q8. What exactly can the air-gap exception reach? <b>A.</b> In the notifier thread only, DNS for hooks.slack.com and TCP 443 to an IP resolved in that same thread-local scope." , "VivaClarix"),
          p("Q9. What happens if Slack is down? <b>A.</b> Clarix records a safe failure code and audit event. The approval remains pending until an operator acts in Clarix or it expires." , "VivaClarix"),
          p("Q10. Why is the OS firewall still important? <b>A.</b> The Python guard controls sockets in this process only. The operating system must control other processes and enforce real host-level isolation." , "VivaClarix"),
          p("14. What to tell my guide", "SectionClarix"),
          p("Clarix Slack alerts are optional notifications for events that may need an operator's attention. The backend sends a small, fixed message from a background worker and filters the payload so prompts, document contents, tool data, usernames and secrets are not sent. A Slack alert does not approve an action; the human decision is still made in Clarix and recorded by its approval and audit flow. Because Slack requires internet access, enabling it means the host is no longer fully isolated. The code narrows its own exception to the Slack webhook host on port 443, but the supplied firewall examples block outbound traffic and do not add a Slack exception. For a strict air-gap demonstration, I keep Slack disabled; for a live alert demonstration, I enable it knowingly and show the generic alert without exposing the webhook secret.", "CalloutClarix"),
          p("Statements marked unclear", "SubClarix"),
          p("- Git history has one Slack feature commit containing the resolver fix; it does not independently document the timing or live reproduction of the reported problem.\n- The tests prove mocked transport and guard behavior, not successful delivery to a real Slack workspace.\n- No local mock HTTP receiver is implemented.\n- The firewall examples are described as untested in the repository README.", "SmallClarix"),
          p("Files checked", "SubClarix"),
          p("clarix-backend/clarix/slack.py; clarix-backend/clarix/approvals.py; clarix-backend/clarix/context.py; clarix-backend/clarix/config.py; clarix-backend/clarix/services.py; clarix-backend/clarix/web/routes.py; clarix-backend/clarix/web/core.py; clarix-backend/clarix/airgap/guard.py; clarix-backend/clarix/airgap/monitor.py; clarix-backend/clarix/netutil.py; clarix-backend/tests/test_slack.py; frontend/js/pages/settings.js; frontend/js/api.js; clarix-backend/README.md; README.md; scripts/demo/DEMO-SCRIPT.md; clarix-backend/deploy/nftables-airgap.conf; clarix-backend/deploy/iptables-airgap.sh; clarix-backend/deploy/pf-airgap.conf; clarix-backend/deploy/clarix.service; Slack-related git history.", "SmallClarix"),
          ]

doc.build(story)
print(OUT)
