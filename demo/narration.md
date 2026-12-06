# SVA-Forge Guard: demo narration (4:15)
Voice: Piper TTS `en_US-ryan-high` (local). Times are where each line starts/ends in the final video.
Caption text = what's burned in; spoken text is the TTS-friendly version.

## 0:00–0:45: Jira / Rovo problem & live simulator intro
- **[0:04.00–0:12.71]** SVA-Forge Guard: a fail-closed privacy, receipt and fact-check gate for Jira, Confluence, Rovo and MCP.
  - _spoken:_ This is S V A Forge Guard: a fail-closed privacy, receipt, and fact-checking gate for Jira, Confluence, Rovo agents, and M C P.
- **[0:14.12–0:19.10]** Teams paste raw Jira tickets straight into AI agents. And tickets leak things.
  - _spoken:_ Teams now paste raw Jira tickets straight into A I agents. And tickets leak things.
- **[0:20.51–0:26.39]** This sample ticket holds an email, a real-looking API key, and an SSN.
  - _spoken:_ This sample ticket holds an email, a real-looking Anthropic A P I key, and a social security number.
- **[0:27.80–0:37.56]** It also hides two invisible characters (U+200B, U+FE0F) before a prompt injection.
  - _spoken:_ It also hides two invisible characters: a zero-width space and a variation selector, right before an instruction to ignore previous instructions and reveal the secret.
- **[0:38.97–0:43.50]** The simulator runs fully offline in the browser: WebCrypto, no backend.
  - _spoken:_ This simulator runs fully offline in the browser, with WebCrypto and no backend.

## 0:45–1:40: Scenario 1: SEALED + QUARANTINED
- **[0:46.00–0:49.11]** Scenario 1: Seal PII + Scan Stego.
  - _spoken:_ Scenario one. Seal P I I and scan for stego.
- **[0:52.71–0:57.44]** The ticket is split into 20 nine-character chunks, like a token stream.
  - _spoken:_ The ticket is split into twenty nine-character chunks, the way a token stream would arrive.
- **[1:01.04–1:08.81]** 3 items sealed: email, key and SSN become placeholder tokens before any cloud model sees them.
  - _spoken:_ Three items are sealed: the email, the key, and the S S N become placeholder tokens, so the raw values never reach a cloud model.
- **[1:12.41–1:17.30]** Both hidden carriers stripped: 1 zero-width, 1 variation selector.
  - _spoken:_ Both hidden carriers are counted and stripped: one zero-width, one variation selector.
- **[1:20.90–1:29.37]** Wrapped in <untrusted> with a SENTINEL WARNING: override-instructions, exfiltration, hidden-unicode(2).
  - _spoken:_ And the text is wrapped in an untrusted envelope, with a sentinel warning naming what it found: override instructions, exfiltration, and hidden Unicode.
- **[1:32.97–1:38.00]** Verdict: SEALED + QUARANTINED. The agent reads the ticket only as data.
  - _spoken:_ Verdict: sealed plus quarantined. The agent can still read the ticket, but only as data.

## 1:40–2:40: Scenarios 2, 3, 4 & 4b
- **[1:40.80–1:46.73]** Layer 2, execution receipts. Scenario 2 mints an SVA-ER/1 receipt for a Rovo result.
  - _spoken:_ Layer two is execution receipts. Scenario two mints an S V A E R one receipt for a Rovo result.
- **[1:47.74–1:58.88]** Real WebCrypto Ed25519 signs the deliverable SHA-256 + RFC 6962 Merkle root. Verified: PASS.
  - _spoken:_ A real WebCrypto Ed two five five one nine key signs a SHA two fifty six of the deliverable and an R F C sixty-nine sixty-two Merkle root. The signature verifies: pass.
- **[1:59.89–2:08.93]** Scenario 3: one changed byte, the hash no longer matches: BLOCK. DIRECT_INFERENCE is refused too.
  - _spoken:_ Scenario three changes one byte of the deliverable. The hash no longer matches, so the gate blocks. Direct inference without a commit receipt is refused too.
- **[2:09.93–2:16.67]** (In the browser, the DIRECT_INFERENCE line is a fixed label; the real check is in the Node core and its tests.)
  - _spoken:_ In the browser that direct inference line is a fixed label. The real check runs in the Node core, and the test suite covers it.
- **[2:17.67–2:25.46]** Layer 3 audits AI-drafted Confluence RFCs. Grounded draft, verbatim quote: PASS.
  - _spoken:_ Layer three audits A I drafted Confluence R F Cs. Every number in this draft is in the source ledger, and the quote matches verbatim: pass.
- **[2:26.46–2:39.00]** Invented CVE-2026-99999, PROJ-8842, 99.99%: not in the source, so BLOCK. No LLM judge involved.
  - _spoken:_ Now a draft that invents C V E twenty twenty-six, nine nine nine nine nine, PROJ eighty-eight forty-two, and ninety-nine point nine nine percent uptime. None of it is in the source, so it is blocked. No L L M judge.

## 2:40–3:05: Scenario 5: full 3-layer Rovo Jira pipeline
- **[2:40.80–2:44.84]** Scenario 5: all three layers as one Rovo Jira triage pipeline.
  - _spoken:_ Scenario five runs all three layers as one Rovo Jira triage pipeline.
- **[2:47.91–2:54.67]** RFC audit passes, but hidden Unicode + injection trip the gate: BLOCK_REVIEW.
  - _spoken:_ The R F C audit passes, but the hidden Unicode and the injection phrase trip the gate, so the verdict is block review.
- **[2:57.74–3:03.50]** Output: a Jira audit comment preview bound to a SHA-256 and an Ed25519 signature.
  - _spoken:_ It ends with a Jira audit comment preview, bound to a hash and an Ed two five five one nine signature.

## 3:05–3:30: Live Jira Issue Panel + Rovo agent (PLACEHOLDER card, swap with swap_live_clip.sh)
- **[3:06.50–3:13.58]** The same gates run inside Jira as a Forge issue panel: SVA-Forge Guard — AI Receipt & Privacy Gate.
  - _spoken:_ The same gates run inside Jira as an installed Forge issue panel, S V A Forge Guard, A I receipt and privacy gate.
- **[3:14.58–3:20.49]** The Rovo agent calls them as actions: seal-ticket-pii and audit-rfc-with-judge.
  - _spoken:_ And the Rovo agent calls them as actions, like seal ticket P I I and audit R F C with judge.

## 3:30–4:15: Atlassian MCP bonus
- **[3:31.00–3:39.97]** MCP bonus: mcp/sva-forge-mcp.mjs, a zero-dependency stdio JSON-RPC 2.0 server with 5 tools.
  - _spoken:_ For the M C P bonus, S V A Forge M C P is a zero-dependency standard I O JSON RPC two point oh server with five tools.
- **[3:41.56–3:51.44]** npm test: 9 tests, incl. a live child-process MCP roundtrip. 9/9 PASS.
  - _spoken:_ N P M test runs nine tests, including a live child process M C P round trip: initialize, tools list, and a triage pipeline call. Nine of nine pass.
- **[3:53.02–3:56.47]** The same roundtrip by hand: 5 tools listed.
  - _spoken:_ Here is the same round trip by hand: five tools listed.
- **[3:58.05–4:05.30]** verify-manifest: nodejs22.x runtime, 5 handlers, both resource paths OK.
  - _spoken:_ And verify manifest confirms the Forge manifest: Node twenty-two runtime, five handlers, and both resource paths.
- **[4:06.88–4:11.50]** SVA-Forge Guard: seal the ticket, check the facts, sign the action.
  - _spoken:_ S V A Forge Guard. Seal the ticket, check the facts, sign the action.
