// Atlassian Forge runtime entry point for SVA-Forge Guard (Codegeist 2026).
// Maps manifest.yml module functions to fail-closed @eyeoverthink/sva-gate verifiers.

import {
  auditRfcDocument,
  mintRovoActionReceipt,
  runTriagePipeline,
  sealTicketText,
  verifyExecutionReceipt,
} from './core/sva-guard-core.js';

function unwrapInputs(payload) {
  if (!payload || typeof payload !== 'object') return {};
  return payload.payload && typeof payload.payload === 'object' ? payload.payload : payload;
}

export async function sealTicketPii(payload) {
  return sealTicketText(unwrapInputs(payload));
}

export async function verifyExecutionReceiptHandler(payload) {
  return verifyExecutionReceipt(unwrapInputs(payload));
}

export { verifyExecutionReceiptHandler as verifyExecutionReceipt };

export async function auditRfcWithJudge(payload) {
  return auditRfcDocument(unwrapInputs(payload));
}

export async function mintActionReceipt(payload) {
  return mintRovoActionReceipt(unwrapInputs(payload));
}

export async function panelResolver(req) {
  const fnKey = req?.call?.functionKey || req?.functionKey;
  const payload = req?.call?.payload ?? req?.payload ?? {};
  switch (fnKey) {
    case 'sealTicket':
      return sealTicketText(payload);
    case 'verifyReceipt':
      return verifyExecutionReceipt(payload);
    case 'auditRfc':
      return auditRfcDocument(payload);
    case 'mintReceipt':
      return mintRovoActionReceipt(payload);
    case 'runPipeline':
      return runTriagePipeline(payload);
    default:
      return {
        ok: false,
        gate: 'blocked',
        reason: `Unknown Forge panel resolver functionKey: ${String(fnKey ?? '')}`,
      };
  }
}
