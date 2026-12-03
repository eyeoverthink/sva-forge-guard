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
  version: '1.0.0',
};

export const FORGE_MCP_TOOLS = [
  {
    name: 'forge_seal_jira_issue',
    description: 'Seal API keys, credentials, SSNs, and emails across token boundaries while scanning and stripping hidden Unicode stego-injections before cloud AI egress.',
    inputSchema: {
      type: 'object',
      required: ['text'],
      properties: {
        ticketKey: { type: 'string', description: 'Jira ticket key (e.g., SEC-402).' },
        text: { type: 'string', description: 'Raw Jira description or comment.' },
        chunkSize: { type: 'integer', description: 'Token chunk width to simulate/enforce streaming boundary hold (default 12).' },
      },
    },
  },
  {
    name: 'forge_verify_receipt',
    description: 'Verify an OPEG/1 S4_COMMIT envelope carrying an SVA-ER/1 or IETF AER-1 v0.4 receipt fail-closed. Rejects DIRECT_INFERENCE and tampered deliverables.',
    inputSchema: {
      type: 'object',
      required: ['opegEnvelope'],
      properties: {
        opegEnvelope: { type: 'object', description: 'OPEG/1 execution envelope JSON object.' },
        deliverableText: { type: 'string', description: 'Optional canonical deliverable string to verify.' },
      },
    },
  },
  {
    name: 'forge_audit_rfc',
    description: 'Audit an AI-drafted Confluence RFC or acceptance-criteria summary against grounded source evidence using SVA-JEV/1 (verbatim >=12-char quotes, planted-fake trap, deterministic new_terms scan).',
    inputSchema: {
      type: 'object',
      required: ['sourceText', 'draftText'],
      properties: {
        sourceText: { type: 'string', description: 'Authoritative Jira/telemetry evidence text.' },
        draftText: { type: 'string', description: 'Generated RFC or summary text to check.' },
        quotes: {
          type: 'array',
          description: 'Optional [{ id, met, quote }] verdicts checked verbatim against sourceText.',
          items: { type: 'object' },
        },
        plantedFakeIncluded: { type: 'boolean', description: 'Test fail-closed control: true if a planted fake claim was marked supported.' },
      },
    },
  },
  {
    name: 'forge_mint_rovo_receipt',
    description: 'Mint an Ed25519-signed, RFC 6962 Merkle-proven SVA-ER/1 execution receipt and OPEG/1 envelope for an audited Rovo / Jira action.',
    inputSchema: {
      type: 'object',
      required: ['issueKey', 'actionName', 'empiricalData'],
      properties: {
        issueKey: { type: 'string', description: 'Jira issue key.' },
        actionName: { type: 'string', description: 'Action identifier.' },
        empiricalData: { type: 'object', description: 'Verified sanitized empirical payload (R_san).' },
        seedHex: { type: 'string', description: 'Optional 64-hex Ed25519 seed (ephemeral key generated if omitted).' },
      },
    },
  },
  {
    name: 'forge_triage_pipeline',
    description: 'Execute all 3 SVA layers end-to-end on a Jira ticket + Confluence RFC: Privacy/Stego Seal -> SVA-JEV/1 Epistemic Audit -> Signed SVA-ER/1 Action Receipt.',
    inputSchema: {
      type: 'object',
      required: ['rawTicketText', 'sourceEvidence', 'draftRfc'],
      properties: {
        ticketKey: { type: 'string' },
        rawTicketText: { type: 'string' },
        sourceEvidence: { type: 'string' },
        draftRfc: { type: 'string' },
        quotes: { type: 'array', items: { type: 'object' } },
        actionName: { type: 'string' },
        seedHex: { type: 'string' },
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
          protocolVersion: '2024-11-05',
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
