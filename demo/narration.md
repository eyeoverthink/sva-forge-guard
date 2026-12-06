# SVA-Forge Guard: demo narration (4:15)
Voice: Vaughn Scott's own cloned voice (VoiceStudio 0.5.8, OmniVoice, profile vaughn-one, id 76d0e991); see ai_tools_log.txt. Times are where each line starts/ends in the final video.
Caption text = what's burned in; spoken text is the TTS input (phonetic respellings for clarity).

## 0:00–0:45: Jira / Rovo problem & live simulator intro
- **[0:04.00–0:12.24]** SVA-Forge Guard: a fail-closed privacy, receipt and fact-check gate for Jira, Confluence, Rovo and MCP.
  - _spoken:_ This is S.V.A. Forge Guard: a fail-closed privacy, receipt, and fact-checking gate for Jira, Confluence, Rovo agents, and M.C.P.
- **[0:12.69–0:18.66]** Teams paste raw Jira tickets straight into AI agents. And tickets leak things.
  - _spoken:_ Teams now paste raw Jira tickets straight into A.I. agents. And tickets leak things.
- **[0:19.11–0:25.68]** This sample ticket holds an email, a real-looking API key, and an SSN.
  - _spoken:_ This sample ticket holds an email, a real-looking Anthropic A.P.I. key, and a social security number.
- **[0:26.13–0:37.83]** It also hides two invisible characters (U+200B, U+FE0F) before a prompt injection.
  - _spoken:_ It also hides two invisible characters: a zero-width space and a variation selector, right before an instruction to ignore previous instructions and reveal the secret.
- **[0:38.28–0:43.50]** The simulator runs fully offline in the browser: WebCrypto, no backend.
  - _spoken:_ This simulator runs fully offline in the browser, with Web Crypto and no backend.

## 0:45–1:40: Scenario 1: SEALED + QUARANTINED
- **[0:46.00–0:49.08]** Scenario 1: Seal PII + Scan Stego.
  - _spoken:_ Scenario one: seal P.I.I., and scan for stego.
- **[0:51.20–0:58.18]** The ticket is split into 20 nine-character chunks, like a token stream.
  - _spoken:_ The ticket is split into twenty chunks of nine characters each, the way a token stream would arrive.
- **[1:00.30–1:09.07]** 3 items sealed: email, key and SSN become placeholder tokens before any cloud model sees them.
  - _spoken:_ Three items are sealed: the email, the key, and the S.S.N. become placeholder tokens, so the raw values never reach a cloud model.
- **[1:11.19–1:16.16]** Both hidden carriers stripped: 1 zero-width, 1 variation selector.
  - _spoken:_ Both hidden carriers are counted and stripped: one zero-width, one variation selector.
- **[1:18.28–1:29.49]** Wrapped in <untrusted> with a SENTINEL WARNING: override-instructions, exfiltration, hidden-unicode(2).
  - _spoken:_ And the text is wrapped in an untrusted envelope, with a sentinel warning naming what it found: override instructions, exfiltration, and hidden Unicode.
- **[1:31.61–1:38.00]** Verdict: SEALED + QUARANTINED. The agent reads the ticket only as data.
  - _spoken:_ Verdict: sealed plus quarantined. The agent can still read the ticket, but only as data.

## 1:40–2:40: Scenarios 2, 3, 4 & 4b
- **[1:40.60–1:46.82]** Layer 2, execution receipts. Scenario 2 mints an SVA-ER/1 receipt for a Rovo result.
  - _spoken:_ Layer two is execution receipts. Scenario two mints an S.V.A. E.R. one receipt for a Roe-voh result.
- **[1:47.27–1:58.89]** Real WebCrypto Ed25519 signs the deliverable SHA-256 + RFC 6962 Merkle root. Verified: PASS.
  - _spoken:_ A real Web Crypto Ed two-five-five-one-nine key signs a S.H.A. two fifty-six of the deliverable and an R.F.C. sixty-nine sixty-two Merkle root. The signature verifies: pass.
- **[1:59.35–2:09.41]** Scenario 3: one changed byte, the hash no longer matches: BLOCK. DIRECT_INFERENCE is refused too.
  - _spoken:_ Scenario three changes one byte of the deliverable. The hash no longer matches, so the gate blocks. Direct inference without a commit receipt is refused too.
- **[2:09.86–2:15.30]** (In the browser, the DIRECT_INFERENCE line is a fixed label; the real check is in the Node core and its tests.)
  - _spoken:_ In the browser, that line is a fixed label. The real check runs in the Node core and its tests.
- **[2:15.75–2:24.67]** Layer 3 audits AI-drafted Confluence RFCs. Grounded draft, verbatim quote: PASS.
  - _spoken:_ Layer three audits A.I. drafted Confluence R.F.C.'s. Every number in this draft is in the source ledger, and the quote matches verbatim: pass.
- **[2:25.13–2:39.20]** Invented CVE-2026-99999, PROJ-8842, 99.99%: not in the source, so BLOCK. No LLM judge involved.
  - _spoken:_ Now a draft that invents C.V.E. twenty twenty-six, nine nine nine nine nine, Proj eighty-eight forty-two, and ninety-nine point nine nine percent uptime. None of it is in the source, so it is blocked. No L.L.M. judge.

## 2:40–3:05: Scenario 5: full 3-layer Rovo Jira pipeline
- **[2:40.80–2:45.98]** Scenario 5: all three layers as one Rovo Jira triage pipeline.
  - _spoken:_ Scenario five runs all three layers as one Jira triage pipeline for Roe-voh.
- **[2:47.30–2:55.32]** RFC audit passes, but hidden Unicode + injection trip the gate: BLOCK_REVIEW.
  - _spoken:_ The R.F.C. audit passes, but the hidden Unicode and the injection phrase trip the gate, so the verdict is block review.
- **[2:56.65–3:03.50]** Output: a Jira audit comment preview bound to a SHA-256 and an Ed25519 signature.
  - _spoken:_ It ends with a Jira audit comment preview, bound to a hash and an Ed two-five-five-one-nine signature.

## 3:05–3:30: Live Jira Issue Panel + Rovo agent (PLACEHOLDER card, swap with swap_live_clip.sh)
- **[3:06.50–3:14.25]** The same gates run inside Jira as a Forge issue panel: SVA-Forge Guard — AI Receipt & Privacy Gate.
  - _spoken:_ The same gates run inside Jira as an installed Forge issue panel, S.V.A. Forge Guard, A.I. receipt and privacy gate.
- **[3:15.25–3:21.72]** The Rovo agent calls them as actions: seal-ticket-pii and audit-rfc-with-judge.
  - _spoken:_ And the Roe-voh agent calls them as actions, like seal ticket P.I.I. and audit R.F.C. with judge.

## 3:30–4:15: Atlassian MCP bonus
- **[3:31.00–3:39.15]** MCP bonus: mcp/sva-forge-mcp.mjs, a zero-dependency stdio JSON-RPC 2.0 server with 5 tools.
  - _spoken:_ For the M.C.P. bonus, S.V.A. Forge M.C.P. is a zero-dependency standard I.O. JSON R.P.C. two point oh server with five tools.
- **[3:40.34–3:50.86]** npm test: 9 tests, incl. a live child-process MCP roundtrip. 9/9 PASS.
  - _spoken:_ N.P.M. test runs nine tests, including a live child process M.C.P. round trip: initialize, tools list, and a triage pipeline call. Nine of nine pass.
- **[3:52.06–3:55.87]** The same roundtrip by hand: 5 tools listed.
  - _spoken:_ Here is the same round trip by hand: five tools listed.
- **[3:57.06–4:05.39]** verify-manifest: nodejs22.x runtime, 5 handlers, both resource paths OK.
  - _spoken:_ And verify manifest confirms the Forge manifest: Node twenty-two runtime, five handlers, and both resource paths.
- **[4:06.59–4:11.50]** SVA-Forge Guard: seal the ticket, check the facts, sign the action.
  - _spoken:_ S.V.A. Forge Guard. Seal the ticket, check the facts, sign the action.
