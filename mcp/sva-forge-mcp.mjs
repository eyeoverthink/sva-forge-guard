#!/usr/bin/env node
// Standalone zero-dependency stdio JSON-RPC 2.0 MCP Server for SVA-Forge Guard (Codegeist 2026).
// Pairs alongside the Atlassian Remote MCP Server for verified Jira/Confluence DevSecOps workflows.

import readline from 'node:readline';
import {
  auditRfcDocument,
  mintRovoActionReceipt,
  runTriagePipeline,
  sealTicketText,
  verifyExecutionReceipt,
} from '../src/core/sva-guard-core.js';

export const FORGE_MCP_SERVER_INFO = {
  name: 'sva-forge-guard',
  version: '1.1.0',
};

export const FORGE_MCP_TOOLS = [
  {
    name: 'forge_seal_jira_issue',
    title: 'Seal Jira Secrets, PII, and Unicode Stego-Injection (EMA/1)',
    description: 'Redact API keys, credentials, SSNs, and emails across streaming token boundaries while scanning and stripping hidden Unicode stego-injections from Jira issues before cloud AI egress. Call this on raw Jira descriptions or comments before passing them to an LLM or Rovo agent; do not use for verifying signed execution receipts (use forge_verify_receipt), auditing Confluence RFC drafts (use forge_audit_rfc), or running the full 3-layer pipeline in one call (use forge_triage_pipeline). Runs deterministically in memory with zero network calls and fails closed on unsealed egress leaks.',
    annotations: {
      title: 'Seal Jira Issue PII & Stego-Injection',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['text'],
      properties: {
        ticketKey: { type: 'string', description: 'Jira ticket key used to tag the quarantined envelope (e.g., SEC-402).' },
        text: { type: 'string', minLength: 1, description: 'Raw Jira issue description or comment text to seal and scan for steganographic prompt injection.' },
        chunkSize: { type: 'integer', minimum: 1, description: 'Token chunk width to simulate and enforce streaming boundary hold (default 12).' },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['ok', 'ticketKey'],
      properties: {
        ok: { type: 'boolean', description: 'True when streaming sealing completed with zero unsealed egress leaks.' },
        statusLabel: { type: 'string', enum: ['SEALED_CLEAN', 'SEALED_QUARANTINED'], description: 'Quarantine classification based on stego or prompt-injection detection.' },
        ticketKey: { type: 'string', description: 'Jira ticket key associated with the sealed payload.' },
        chunkSize: { type: 'integer', minimum: 1, description: 'Chunk width applied during StreamSealGuard processing.' },
        chunksProcessed: { type: 'integer', minimum: 0, description: 'Total streaming chunks processed.' },
        redactedCount: { type: 'integer', minimum: 0, description: 'Total distinct PII and secret spans redacted.' },
        findingsSummary: { type: 'object', description: 'Count of redacted spans grouped by entity type.' },
        sealedText: { type: 'string', description: 'Sanitized Jira text with secrets replaced by typed placeholders.' },
        quarantinedText: { type: 'string', description: 'Untrusted-boundary wrapped version of sealedText.' },
        restoredRoundTripMatch: { type: 'boolean', description: 'True when strict local unsealing reproduces the stripped source text.' },
        auditClean: { type: 'boolean', description: 'True when egress audit found zero residual raw secrets.' },
        auditLeaks: { type: 'array', items: { type: 'string', description: 'Leaked pattern identifier if audit failed.' }, description: 'List of residual leak diagnostics (empty when clean).' },
        injection: { type: 'object', description: 'Prompt-injection scan result ({ score, flags, suspicious }).' },
        stego: { type: 'object', description: 'Hidden Unicode steganography counts ({ detected, total, counts }).' },
        reason: { type: 'string', description: 'Error reason when input validation fails.' },
      },
    },
  },
  {
    name: 'forge_verify_receipt',
    title: 'Verify OPEG/1 S4_COMMIT & SVA-ER/1 / AER-1 Receipt',
    description: 'Verify an OPEG/1 S4_COMMIT execution envelope carrying an SVA-ER/1 or IETF AER-1 v0.4 receipt fail-closed, rejecting ungrounded DIRECT_INFERENCE claims and tampered deliverables. Call this when checking an existing cryptographic receipt attached to a Jira or Rovo action; do not use to mint a new receipt (use forge_mint_rovo_receipt) or to audit Confluence prose claims (use forge_audit_rfc). Executes offline in memory with zero external network calls.',
    annotations: {
      title: 'Verify OPEG/1 & Cryptographic Receipt',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['opegEnvelope'],
      properties: {
        opegEnvelope: { type: 'object', description: 'OPEG/1 execution envelope JSON object containing mode, sanitized payload, and attached receipt.' },
        deliverableText: { type: 'string', description: 'Optional canonical deliverable string to verify against the signed receipt deliverableSha256.' },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['ok', 'gate', 'reason'],
      properties: {
        ok: { type: 'boolean', description: 'True only when the OPEG/1 gate, cryptographic receipt, and optional deliverable check all pass.' },
        gate: { type: 'string', enum: ['pass', 'blocked', 'integrity_only'], description: 'Fail-closed OPEG/1 gate decision.' },
        receiptFormat: { type: 'string', description: 'Detected embedded receipt format (sva-er/1, aer-1, or none).' },
        reason: { type: 'string', description: 'Exact pass or fail-closed rejection reason.' },
        receiptOutcome: { type: ['object', 'null'], description: 'Underlying receipt verification result object or null.' },
        deliverableCheck: { type: ['object', 'null'], description: 'Deliverable hash check result object or null.' },
      },
    },
  },
  {
    name: 'forge_audit_rfc',
    title: 'Audit Confluence RFC Against Grounded Evidence (SVA-JEV/1)',
    description: 'Audit an AI-drafted Confluence RFC or acceptance-criteria summary against authoritative Jira/telemetry source evidence using SVA-JEV/1 verbatim >=12-char quote verification, planted-fake trap checks, and zero-LLM invented-identifier scanning. Call this before publishing AI-generated specs to Confluence; do not use to redact PII from raw Jira tickets (use forge_seal_jira_issue) or to verify cryptographic receipts (use forge_verify_receipt). Executes deterministically with zero LLM calls and stamps verdicts as stability-signal-not-correctness.',
    annotations: {
      title: 'Audit Confluence RFC Draft (SVA-JEV/1)',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['sourceText', 'draftText'],
      properties: {
        sourceText: { type: 'string', minLength: 1, description: 'Authoritative Jira or telemetry source evidence text.' },
        draftText: { type: 'string', minLength: 1, description: 'AI-drafted Confluence RFC or acceptance-criteria summary to audit.' },
        quotes: {
          type: 'array',
          description: 'Optional list of { id, met, quote } claim verdicts checked verbatim against sourceText.',
          items: {
            type: 'object',
            description: 'Single claim verdict entry with id, boolean met flag, and verbatim >=12-char quote.',
          },
        },
        plantedFakeIncluded: { type: 'boolean', description: 'Fail-closed control flag: set true only when testing rejection of a supported planted-fake claim.' },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['ok', 'rubricVersion', 'reason'],
      properties: {
        ok: { type: 'boolean', description: 'True only when all SVA-JEV/1 claim-trace, quote, and invented-ID checks pass.' },
        rubricVersion: { type: 'string', description: 'Identifier of the RFC audit rubric applied.' },
        semantics: { type: 'string', description: 'Epistemic semantics stamp (stability-signal-not-correctness).' },
        reason: { type: 'string', description: 'Verified status or exact rejection reason.' },
        newTerms: { type: 'array', items: { type: 'string', description: 'Unseen identifier or term absent from sourceText.' }, description: 'Sorted list of invented terms or ticket/CVE IDs found in draftText.' },
        claimTrace: { type: 'object', description: 'Underlying SVA-JEV/1 claim_trace evaluation result.' },
        quoteCheck: { type: ['object', 'null'], description: 'Optional SVA-JEV/1 verbatim quote_check result object or null.' },
      },
    },
  },
  {
    name: 'forge_mint_rovo_receipt',
    title: 'Mint Signed SVA-ER/1 Receipt for Rovo / Jira Action',
    description: 'Mint and self-verify an Ed25519-signed, RFC 6962 Merkle-proven SVA-ER/1 execution receipt and matching OPEG/1 S4_COMMIT envelope for an audited Rovo or Jira action. Call this after empirical verification produces a sanitized payload (R_san) to bind into an audit trail; do not use to validate an existing receipt (use forge_verify_receipt) or to seal raw ticket PII (use forge_seal_jira_issue). Runs offline in memory with zero network calls; ephemeral Ed25519 keys are generated when seedHex is omitted.',
    annotations: {
      title: 'Mint Rovo Action SVA-ER/1 Receipt',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['issueKey', 'actionName', 'empiricalData'],
      properties: {
        issueKey: { type: 'string', minLength: 1, description: 'Jira issue key bound into the receipt mission identifier (e.g., SEC-402).' },
        actionName: { type: 'string', minLength: 1, description: 'Rovo or Forge action identifier recorded in the Merkle event log.' },
        empiricalData: { type: 'object', description: 'Verified sanitized empirical payload (R_san) committed into the signed receipt.' },
        seedHex: { type: 'string', description: 'Optional 64-hex-char Ed25519 signing seed; an ephemeral keypair is generated when omitted.' },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['ok'],
      properties: {
        ok: { type: 'boolean', description: 'True when the receipt was minted and passed OPEG/1 self-verification.' },
        issueKey: { type: 'string', description: 'Jira issue key stamped into the receipt.' },
        actionName: { type: 'string', description: 'Action identifier stamped into the receipt.' },
        missionId: { type: 'string', description: 'Deterministic mission identifier derived from issueKey and R_san hash.' },
        fxId: { type: 'string', description: 'Short deterministic signer key fingerprint.' },
        publicKeyHex: { type: 'string', description: '64-hex Ed25519 public key used to sign the receipt.' },
        deliverableSha256: { type: 'string', description: 'SHA-256 hex digest of the canonicalized deliverable.' },
        merkleRoot: { type: 'string', description: 'RFC 6962 Merkle root committing the execution event log.' },
        deliverable: { type: 'string', description: 'Canonicalized deliverable JSON string.' },
        receipt: { type: 'object', description: 'Signed SVA-ER/1 cryptographic receipt object.' },
        opegEnvelope: { type: 'object', description: 'Ready-to-verify OPEG/1 S4_COMMIT envelope.' },
        selfVerify: { type: 'object', description: 'Immediate OPEG/1 self-verification result.' },
        reason: { type: 'string', description: 'Error reason when minting or self-verification fails.' },
      },
    },
  },
  {
    name: 'forge_triage_pipeline',
    title: 'Run Full 3-Layer Jira & Confluence DevSecOps Triage Pipeline',
    description: 'Execute all three SVA verification layers end-to-end on a Jira ticket and Confluence RFC draft: Layer 1 streaming PII/stego sealing, Layer 3 SVA-JEV/1 epistemic RFC audit, and Layer 2 signed SVA-ER/1 Rovo action receipt minting. Call this for single-step fail-closed DevSecOps gating; when you only need one stage in isolation, call forge_seal_jira_issue, forge_audit_rfc, forge_mint_rovo_receipt, or forge_verify_receipt instead. Runs offline in memory with zero LLM or network calls and returns ALLOW or BLOCK_REVIEW with a signed audit receipt.',
    annotations: {
      title: 'Run 3-Layer Forge DevSecOps Triage Pipeline',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['rawTicketText', 'sourceEvidence', 'draftRfc'],
      properties: {
        ticketKey: { type: 'string', description: 'Jira ticket key (default SEC-101).' },
        rawTicketText: { type: 'string', minLength: 1, description: 'Raw untrusted Jira ticket description or comment to seal and scan.' },
        sourceEvidence: { type: 'string', minLength: 1, description: 'Authoritative Jira or telemetry evidence text for SVA-JEV/1 grounding.' },
        draftRfc: { type: 'string', minLength: 1, description: 'AI-drafted Confluence RFC or summary text to audit against sourceEvidence.' },
        quotes: {
          type: 'array',
          description: 'Optional list of { id, met, quote } claim verdicts checked verbatim against sourceEvidence.',
          items: {
            type: 'object',
            description: 'Single claim verdict entry with id, boolean met flag, and verbatim >=12-char quote.',
          },
        },
        actionName: { type: 'string', description: 'Rovo action identifier recorded in the minted receipt (default forge.devsecops.triage).' },
        seedHex: { type: 'string', description: 'Optional 64-hex-char Ed25519 signing seed; an ephemeral keypair is generated when omitted.' },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['ok', 'verdict', 'ticketKey', 'blockedReasons', 'seal', 'rfcAudit'],
      properties: {
        ok: { type: 'boolean', description: 'True only when verdict is ALLOW and the audit receipt minted cleanly.' },
        verdict: { type: 'string', enum: ['ALLOW', 'BLOCK_REVIEW'], description: 'Fail-closed 3-layer pipeline decision.' },
        ticketKey: { type: 'string', description: 'Jira ticket key processed by the pipeline.' },
        blockedReasons: { type: 'array', items: { type: 'string', description: 'Single blocking finding message.' }, description: 'List of all security or epistemic reasons that triggered BLOCK_REVIEW.' },
        seal: { type: 'object', description: 'Layer 1 streaming PII and stego-injection seal result.' },
        rfcAudit: { type: 'object', description: 'Layer 3 SVA-JEV/1 epistemic RFC audit result.' },
        receiptSummary: { type: ['object', 'null'], description: 'Summary of the signed SVA-ER/1 receipt ({ fxId, missionId, deliverableSha256, merkleRoot }) or null.' },
        opegEnvelope: { type: ['object', 'null'], description: 'Signed OPEG/1 S4_COMMIT envelope for downstream verification or null.' },
      },
    },
  },
];

function executeForgeTool(name, args = {}) {
  switch (name) {
    case 'forge_seal_jira_issue':
      return sealTicketText(args);
    case 'forge_verify_receipt':
      return verifyExecutionReceipt(args);
    case 'forge_audit_rfc':
      return auditRfcDocument(args);
    case 'forge_mint_rovo_receipt':
      return mintRovoActionReceipt(args);
    case 'forge_triage_pipeline':
      return runTriagePipeline(args);
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

export function createForgeMcpHandler() {
  return function handleRequest(msg) {
    if (!msg || typeof msg !== 'object') {
      return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
    }
    const { id, method, params } = msg;
    if (method === 'notifications/initialized' || id === undefined) return null;

    const ok = (result) => ({ jsonrpc: '2.0', id, result });
    const err = (code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });

    switch (method) {
      case 'initialize':
        return ok({
          protocolVersion: '2025-11-25',
          capabilities: { tools: {} },
          serverInfo: FORGE_MCP_SERVER_INFO,
        });
      case 'ping':
        return ok({});
      case 'tools/list':
        return ok({ tools: FORGE_MCP_TOOLS });
      case 'tools/call': {
        const name = params?.name;
        if (!name || typeof name !== 'string') return err(-32602, 'Missing tool name');
        try {
          const out = executeForgeTool(name, params?.arguments || {});
          const isError = out && out.ok === false && out.verdict !== 'BLOCK_REVIEW' ? false : false;
          return ok({
            content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
            structuredContent: out,
            isError,
          });
        } catch (e) {
          return err(-32602, e?.message || String(e));
        }
      }
      default:
        return err(-32601, `Method not found: ${method}`);
    }
  };
}

export function startForgeMcpServer() {
  const handle = createForgeMcpHandler();
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n');
      return;
    }
    const resp = handle(parsed);
    if (resp) process.stdout.write(JSON.stringify(resp) + '\n');
  });
}

const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop());
if (isMain) startForgeMcpServer();
