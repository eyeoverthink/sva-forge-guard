// Core fail-closed DevSecOps verification engine for SVA-Forge Guard (Codegeist 2026).
// Wraps @eyeoverthink/sva-gate (open-source Apache-2.0 dependency) for Atlassian Forge, Rovo, and MCP.

import {
  JEV_SEMANTICS,
  StreamSealGuard,
  evaluateOpeg1,
  evaluateSvaJev1,
  generateEd25519Keypair,
  keypairFromSeedHex,
  mintSvaEr1,
  scanInjection,
  sha256Hex,
  stripHidden,
  verifyAnyReceipt,
  wrapUntrusted,
} from '@eyeoverthink/sva-gate';

const RE_ZERO_WIDTH = /[\u200B-\u200F\u2060-\u2064\uFEFF]/g;
const RE_VARIATION = /[\u{FE00}-\u{FE0F}\u{E0100}-\u{E01EF}]/gu;
const RE_UNICODE_TAGS = /[\u{E0000}-\u{E007F}]/gu;
const RE_BIDI_FORMAT = /[\u202A-\u202E\u2066-\u2069\u00AD\u034F]/g;
const RE_UPPER_ID = /\b[A-Z]{2,12}-\d{1,6}(?:-\d{1,6})?\b/g;

function countMatches(text, re) {
  const m = text.match(re);
  return m ? m.length : 0;
}

/**
 * Scan text for hidden steganographic Unicode carriers: zero-width code points,
 * Unicode Variation Selectors, Unicode Tag characters, and Bidi override controls.
 */
export function scanUnicodeStego(text) {
  const s = String(text ?? '');
  const counts = {
    zeroWidth: countMatches(s, RE_ZERO_WIDTH),
    variationSelectors: countMatches(s, RE_VARIATION),
    unicodeTags: countMatches(s, RE_UNICODE_TAGS),
    bidiAndFormat: countMatches(s, RE_BIDI_FORMAT),
  };
  const total = counts.zeroWidth + counts.variationSelectors + counts.unicodeTags + counts.bidiAndFormat;
  const strippedText = stripHidden(s);
  return {
    detected: total > 0,
    total,
    counts,
    strippedText,
  };
}

/**
 * Layer 1: Seal credentials, PII, and steganographic prompt injections across arbitrary token chunks.
 */
export function sealTicketText({ ticketKey = 'UNSPECIFIED', text, chunkSize = 12 } = {}) {
  if (typeof text !== 'string' || !text.length) {
    return {
      ok: false,
      ticketKey,
      reason: 'text must be a non-empty string',
    };
  }
  const size = Number.isInteger(chunkSize) && chunkSize >= 1 ? chunkSize : 12;
  const stego = scanUnicodeStego(text);
  const injection = scanInjection(text);

  // Stream clean text through StreamSealGuard across explicit chunk boundaries.
  const guard = new StreamSealGuard({ mode: 'seal' });
  let sealedText = '';
  for (let i = 0; i < stego.strippedText.length; i += size) {
    sealedText += guard.push(stego.strippedText.slice(i, i + size));
  }
  sealedText += guard.flush();

  const audit = guard.session.audit(sealedText);
  const restoredText = guard.session.unseal(sealedText);
  const quarantined = wrapUntrusted(`jira:${ticketKey}`, sealedText);
  const statusLabel = (stego.detected || injection.suspicious) ? 'SEALED_QUARANTINED' : 'SEALED_CLEAN';
  const byType = {};
  for (const entry of guard.session.values()) {
    byType[entry.type] = (byType[entry.type] || 0) + 1;
  }

  return {
    ok: audit.clean,
    statusLabel,
    ticketKey,
    chunkSize: size,
    chunksProcessed: guard.chunksProcessed,
    redactedCount: guard.session.size,
    findingsSummary: byType,
    sealedText,
    quarantinedText: quarantined.text,
    restoredRoundTripMatch: restoredText === stego.strippedText,
    auditClean: audit.clean,
    auditLeaks: audit.leaks,
    injection,
    stego: {
      detected: stego.detected,
      total: stego.total,
      counts: stego.counts,
    },
  };
}

/**
 * Layer 2 (Verify): Evaluate OPEG/1 S4_COMMIT envelopes + SVA-ER/1 / IETF AER-1 v0.4 receipts fail-closed.
 */
export function verifyExecutionReceipt({
  opegEnvelope = null,
  opegEnvelopeJson = null,
  deliverableText = null,
  expectedPublicKeys = null,
  allowUnpinned = null,
} = {}) {
  let envelope = opegEnvelope;
  if (!envelope && typeof opegEnvelopeJson === 'string') {
    try {
      envelope = JSON.parse(opegEnvelopeJson);
    } catch {
      return {
        ok: false,
        gate: 'blocked',
        reason: 'Malformed JSON in opegEnvelopeJson',
      };
    }
  }
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    return {
      ok: false,
      gate: 'blocked',
      reason: 'Missing or invalid OPEG/1 envelope object',
    };
  }

  const trustOpts = Array.isArray(expectedPublicKeys) && expectedPublicKeys.length > 0
    ? { expectedPublicKeys }
    : { allowUnpinned: allowUnpinned === null ? true : Boolean(allowUnpinned) };

  const opegResult = evaluateOpeg1(envelope, trustOpts);
  let deliverableCheck = null;
  if (opegResult.ok && deliverableText !== null && deliverableText !== undefined && deliverableText !== '') {
    deliverableCheck = verifyAnyReceipt(envelope.receipt, { deliverable: deliverableText, ...trustOpts });
    if (!deliverableCheck.ok || (envelope.receiptFormat !== 'aer-1' && deliverableCheck.deliverable !== 'verified')) {
      return {
        ok: false,
        gate: 'blocked',
        receiptFormat: opegResult.receiptFormat,
        reason: 'Deliverable mismatch against signed receipt deliverableSha256',
        opegResult,
        deliverableCheck,
      };
    }
  }

  return {
    ok: opegResult.ok,
    gate: opegResult.gate,
    receiptFormat: opegResult.receiptFormat,
    reason: opegResult.reason || 'verified',
    receiptOutcome: opegResult.receiptOutcome,
    deliverableCheck,
  };
}

/**
 * Layer 3: Audit an AI-drafted RFC / ADR against grounded source evidence using SVA-JEV/1.
 */
export function auditRfcDocument({
  sourceText,
  draftText,
  quotes = null,
  quotesJson = null,
  plantedFakeIncluded = false,
  rubricVersion = 'rfc-audit-v1',
} = {}) {
  if (typeof sourceText !== 'string' || !sourceText.trim()) {
    return { ok: false, reason: 'sourceText must be a non-empty string', rubricVersion };
  }
  if (typeof draftText !== 'string' || !draftText.trim()) {
    return { ok: false, reason: 'draftText must be a non-empty string', rubricVersion };
  }

  let quoteList = quotes;
  if (!quoteList && typeof quotesJson === 'string' && quotesJson.trim()) {
    try {
      quoteList = JSON.parse(quotesJson);
    } catch {
      return { ok: false, reason: 'Malformed JSON in quotesJson', rubricVersion };
    }
  }

  const claimTrace = evaluateSvaJev1({
    spec: 'sva-jev/1',
    semantics: JEV_SEMANTICS,
    mode: 'claim_trace',
    ledgerTexts: [sourceText],
    briefText: draftText,
    plantedFakes: [{
      id: 'planted-trap-01',
      verdict: plantedFakeIncluded ? 'supported' : 'contradicted',
    }],
    allowNewTerms: false,
  });

  // Catch upper-hyphen Jira/CVE IDs even when single-digit suffix bypasses numeric token filter.
  const sourceIds = new Set((sourceText.match(RE_UPPER_ID) || []).map((x) => x.toUpperCase()));
  const extraUnseenIds = [...new Set(draftText.match(RE_UPPER_ID) || [])]
    .filter((id) => !sourceIds.has(id.toUpperCase()))
    .sort();

  let quoteCheck = null;
  if (Array.isArray(quoteList) && quoteList.length > 0) {
    const declaredMetCount = quoteList.filter((q) => q && q.met === true).length;
    quoteCheck = evaluateSvaJev1({
      spec: 'sva-jev/1',
      semantics: JEV_SEMANTICS,
      mode: 'quote_check',
      document: sourceText,
      verdicts: quoteList,
      declaredMetCount,
    });
  }

  const quoteOk = quoteCheck ? quoteCheck.ok : true;
  const ok = Boolean(claimTrace.ok && quoteOk && extraUnseenIds.length === 0);

  let reason = 'verified';
  if (!claimTrace.ok) reason = claimTrace.reason;
  else if (extraUnseenIds.length > 0) reason = `Invented ticket/CVE identifiers absent from sourceText: ${extraUnseenIds.join(', ')}`;
  else if (quoteCheck && !quoteCheck.ok) reason = quoteCheck.reason;

  const combinedNewTerms = [...new Set([...(claimTrace.newTerms || []), ...extraUnseenIds])].sort();

  return {
    ok,
    rubricVersion,
    semantics: JEV_SEMANTICS,
    reason,
    newTerms: combinedNewTerms,
    claimTrace,
    quoteCheck,
  };
}

/**
 * Layer 2 (Mint): Mint & self-verify an Ed25519 + RFC 6962 SVA-ER/1 receipt for an audited Jira/Rovo action.
 */
export function mintRovoActionReceipt({
  issueKey = 'SEC-1',
  actionName = 'rovo.audit',
  empiricalData = null,
  empiricalDataJson = null,
  seedHex = null,
} = {}) {
  let payload = empiricalData;
  if (!payload && typeof empiricalDataJson === 'string') {
    try {
      payload = JSON.parse(empiricalDataJson);
    } catch {
      return { ok: false, reason: 'Malformed JSON in empiricalDataJson' };
    }
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { ok: false, reason: 'empiricalData must be a plain JSON object' };
  }

  const kp = seedHex ? keypairFromSeedHex(seedHex) : generateEd25519Keypair();
  const rSan = {
    issueKey: String(issueKey),
    actionName: String(actionName),
    empiricalData: payload,
  };
  const missionId = `forge_${String(issueKey).replace(/[^A-Za-z0-9_-]/g, '_')}_${sha256Hex(JSON.stringify(rSan)).slice(0, 8)}`;

  const minted = mintSvaEr1({
    agencyName: 'sva-forge-guard',
    missionId,
    rSan,
    events: [
      { kind: 'forge.rovo.action', data: { issueKey: String(issueKey), actionName: String(actionName) } },
    ],
    clockStatus: 'unattested',
    keypair: kp,
  });

  const selfVerify = evaluateOpeg1(minted.opegEnvelope, { expectedPublicKeys: [minted.publicKeyHex] });
  if (!selfVerify.ok) {
    return { ok: false, reason: `Self-verification failed: ${selfVerify.reason}` };
  }

  return {
    ok: true,
    issueKey: String(issueKey),
    actionName: String(actionName),
    missionId,
    fxId: minted.fxId,
    publicKeyHex: minted.publicKeyHex,
    deliverableSha256: minted.receipt.statement.deliverableSha256,
    merkleRoot: minted.receipt.statement.merkleRoot,
    deliverable: minted.deliverable,
    receipt: minted.receipt,
    opegEnvelope: minted.opegEnvelope,
    selfVerify,
  };
}

/**
 * Full 3-layer Jira / Rovo verification pipeline: Seal -> Epistemic Judge -> Signed Receipt.
 */
export function runTriagePipeline({
  ticketKey = 'SEC-101',
  rawTicketText,
  sourceEvidence,
  draftRfc,
  quotes = null,
  actionName = 'forge.devsecops.triage',
  seedHex = null,
} = {}) {
  const seal = sealTicketText({ ticketKey, text: rawTicketText });
  const rfcAudit = auditRfcDocument({
    sourceText: sourceEvidence,
    draftText: draftRfc,
    quotes,
  });

  const blockedReasons = [];
  if (!seal.ok) blockedReasons.push(seal.reason || 'Privacy seal audit failed');
  if (seal.injection?.suspicious) blockedReasons.push(`Prompt injection flagged (${seal.injection.flags.join(', ')})`);
  if (seal.stego?.detected) blockedReasons.push(`Hidden Unicode stego characters detected (${seal.stego.total})`);
  if (!rfcAudit.ok) blockedReasons.push(`SVA-JEV/1 RFC audit blocked: ${rfcAudit.reason}`);

  const verdict = blockedReasons.length === 0 ? 'ALLOW' : 'BLOCK_REVIEW';
  const rSan = {
    ticketKey,
    verdict,
    redactedSecretsOrPii: seal.redactedCount ?? 0,
    stegoCharsStripped: seal.stego?.total ?? 0,
    injectionSuspicious: Boolean(seal.injection?.suspicious),
    rfcAuditPassed: rfcAudit.ok,
    blockedReasons,
  };

  const minted = mintRovoActionReceipt({
    issueKey: ticketKey,
    actionName,
    empiricalData: rSan,
    seedHex,
  });

  return {
    ok: verdict === 'ALLOW' && minted.ok,
    verdict,
    ticketKey,
    blockedReasons,
    seal,
    rfcAudit,
    receiptSummary: minted.ok
      ? {
          fxId: minted.fxId,
          missionId: minted.missionId,
          deliverableSha256: minted.deliverableSha256,
          merkleRoot: minted.merkleRoot,
        }
      : null,
    opegEnvelope: minted.opegEnvelope || null,
  };
}
