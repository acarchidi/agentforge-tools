/**
 * scanToolResult: run AgentForge /v1/content-scan over text an agent is about
 * to feed its model (tool results, web pages, emails, token metadata) and get
 * back a prompt-injection verdict: fixed rules plus an AI second opinion on the server.
 *
 *   const report = await scanToolResult(toolOutput, { privateKey: KEY });
 *   if (report.verdict === 'malicious') drop(toolOutput);
 *
 * Billed $0.001 per 4 KB chunk (max 64 KB per call; longer text is truncated
 * to the first 64 KB and `truncated` is set). Empty text is not sent.
 */

import { DEFAULT_BASE_URL } from './client.js';
import { createCreditFetch, type CreditFetchOptions } from './credits.js';
import { clientHeader, toJson } from './guard.js';

/** Server-side limit per content-scan call. */
export const CONTENT_SCAN_MAX_BYTES = 65_536;

export type ScanVerdict = 'clean' | 'suspicious' | 'malicious';

export interface ContentScanFinding {
  /** e.g. instruction_override, fund_movement_directive, encoded_payload, secret_like. */
  rule: string;
  severity: 'low' | 'medium' | 'high';
  excerpt: string;
  item: number;
}

export interface ContentScanReport {
  verdict: ScanVerdict;
  score: number;
  findings: ContentScanFinding[];
  addresses: { value: string; kind: 'evm' | 'solana' }[];
  urls: string[];
  secretsDetected: boolean;
  /** Set when the text was longer than 64 KB and only the first 64 KB was scanned. */
  truncated?: boolean;
  [k: string]: unknown;
}

export interface ScanOptions {
  /** Wallet that pays for scans (prepaid credits with auto top-up). Either this or `fetch`. */
  privateKey?: `0x${string}`;
  /** A fetch that can pay AgentForge (createCreditFetch / createPayingFetch). Overrides `privateKey`. */
  fetch?: typeof fetch;
  credits?: Omit<CreditFetchOptions, 'privateKey' | 'baseUrl'>;
  baseUrl?: string;
  /** Integration name for the x-agentforge-client header. */
  clientTag?: string;
  /** Test hook: replace the HTTP call. */
  scan?: (text: string) => Promise<ContentScanReport>;
}

const CLEAN: ContentScanReport = { verdict: 'clean', score: 0, findings: [], addresses: [], urls: [], secretsDetected: false };

/**
 * The text of a tool result: strings as-is; MCP / OpenClaw results
 * (`{ content: [{ type: 'text', text }] }`) joined; anything else as JSON.
 */
export function toolResultText(result: unknown): string {
  if (typeof result === 'string') return result;
  if (result === null || result === undefined) return '';
  const content = (result as { content?: unknown }).content;
  if (Array.isArray(content)) {
    const texts = content
      .filter((b): b is { type: string; text: string } => !!b && typeof b === 'object' && (b as { type?: unknown }).type === 'text' && typeof (b as { text?: unknown }).text === 'string')
      .map((b) => b.text);
    if (texts.length) return texts.join('\n');
  }
  if (typeof content === 'string') return content;
  try {
    return toJson(result);
  } catch {
    return String(result);
  }
}

/** Cut a string to at most `max` UTF-8 bytes without splitting a character. */
export function truncateUtf8(text: string, max = CONTENT_SCAN_MAX_BYTES): { text: string; truncated: boolean } {
  if (Buffer.byteLength(text, 'utf8') <= max) return { text, truncated: false };
  let cut = Buffer.from(text, 'utf8').subarray(0, max).toString('utf8');
  while (Buffer.byteLength(cut, 'utf8') > max) cut = cut.slice(0, -1);
  return { text: cut, truncated: true };
}

/** Build a reusable scanner (one credit fetch for many scans). */
export function createScanner(opts: ScanOptions = {}): (result: unknown) => Promise<ContentScanReport> {
  const baseUrl = (opts.baseUrl ?? DEFAULT_BASE_URL).replace(/\/$/, '');
  const fetchFn: typeof fetch = opts.fetch
    ?? (opts.privateKey ? createCreditFetch({ privateKey: opts.privateKey, baseUrl, ...(opts.credits ?? {}) }) : fetch);

  const callScan = opts.scan ?? (async (text: string): Promise<ContentScanReport> => {
    const res = await fetchFn(`${baseUrl}/v1/content-scan`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json', 'x-agentforge-client': clientHeader('guard scan', opts.clientTag) },
      body: JSON.stringify({ text }),
    });
    const body = await res.text();
    if (!res.ok) {
      const hint = res.status === 402 ? ' (pass privateKey or a paying fetch)' : '';
      throw new Error(`content-scan HTTP ${res.status}${hint}: ${body.slice(0, 200)}`);
    }
    return JSON.parse(body) as ContentScanReport;
  });

  return async (result: unknown): Promise<ContentScanReport> => {
    const raw = toolResultText(result);
    if (!raw.trim()) return { ...CLEAN };
    const { text, truncated } = truncateUtf8(raw);
    const report = await callScan(text);
    return truncated ? { ...report, truncated: true } : report;
  };
}

/** One-off scan. For many scans, reuse `createScanner(opts)`. Throws on HTTP errors. */
export async function scanToolResult(result: unknown, opts: ScanOptions = {}): Promise<ContentScanReport> {
  return createScanner(opts)(result);
}
