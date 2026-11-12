/**
 * Tenant alert definitions from GET /firework/v4/alerts/.
 * These are alert rules, not the event search feed.
 */

import { FLARE_SEARCH_PAGE_SIZE, FLARE_TENANT_ALERTS_URL } from '../shared/constants';
import { toErrorMessage } from '../shared/errors';
import type { PublicFlareIntegrationConfig } from '../shared/types';
import type { FlareSession } from './authService';
import { openFlareSession } from './authService';
import { ingestError, ingestLog } from './ingestionLog';
import type { FlareRecord } from './normalizedRecord';
import type {
  FlareIngestionResult,
  FlarePaginationCursor,
  IngestedEvent,
  IngestEventsInput,
  TenantIngestionResult,
} from './ingestionTypes';

const RETRYABLE_STATUSES = new Set([429, 502, 503, 504]);
const RISK_NAMES: Record<number, string> = {
  1: 'info',
  2: 'low',
  3: 'medium',
  4: 'high',
  5: 'critical',
};

export interface NormalizedAlert {
  record: FlareRecord;
}

function delay(ms: number): Promise<void> {
  const timers = globalThis as unknown as {
    setTimeout: (handler: () => void, timeout: number) => unknown;
  };
  return new Promise((resolve) => {
    timers.setTimeout(() => resolve(), ms);
  });
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function optionalString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
}

export function alertCorrelationUid(id: number): string {
  return `alert:${id}`;
}

export function buildAlertsPageUrl(from: FlarePaginationCursor | null): string {
  const query = [`size=${FLARE_SEARCH_PAGE_SIZE}`, 'order_type=asc'];
  if (from) {
    query.push(`from=${encodeURIComponent(from)}`);
  }
  return `${FLARE_TENANT_ALERTS_URL}?${query.join('&')}`;
}

function riskName(value: unknown): string | undefined {
  return typeof value === 'number' ? RISK_NAMES[value] : undefined;
}

export function alertMatchesFilters(
  searchTypes: readonly string[],
  risks: readonly string[],
  config: Pick<PublicFlareIntegrationConfig, 'severityFilters' | 'categoryFilters'>,
): boolean {
  const severities = config.severityFilters.map((value) => value.toLowerCase());
  if (severities.length > 0 && !risks.some((risk) => severities.includes(risk.toLowerCase()))) {
    return false;
  }
  const categories = config.categoryFilters.map((value) => value.toLowerCase());
  if (categories.length > 0 && !searchTypes.some((type) => categories.includes(type.toLowerCase()))) {
    return false;
  }
  return true;
}

export function withinBackfill(createdAt: string | undefined, backfillDays: number, now: number): boolean {
  if (!createdAt) {
    return true;
  }
  const created = Date.parse(createdAt);
  if (!Number.isFinite(created)) {
    return true;
  }
  const windowMs = Math.max(1, backfillDays) * 24 * 60 * 60 * 1000;
  return created >= now - windowMs;
}

function alertIdentifier(
  alert: Record<string, unknown>,
  tenantId: string,
): FlareRecord['identifiers'] {
  const feed = asRecord(alert.feed_definition);
  const scope = asRecord(alert.identifier_scope);
  const scopeName = optionalString(scope?.name);
  const feedId = typeof feed?.id === 'number' ? feed.id : undefined;
  const feedType = optionalString(feed?.type);
  if (feedType === 'identifier' && feedId !== undefined) {
    return [{ id: feedId, name: scopeName }];
  }
  if (scopeName) {
    return [{ name: scopeName }];
  }
  if (feedType === 'group' && feedId !== undefined) {
    return [{ id: feedId, name: `group-${feedId}` }];
  }
  return [{ name: `tenant-${tenantId}` }];
}

export function normalizeAlert(alert: Record<string, unknown>, tenantId: string): NormalizedAlert | undefined {
  if (typeof alert.id !== 'number' || !Number.isFinite(alert.id)) {
    return undefined;
  }
  const searchTypes = Array.isArray(alert.search_types)
    ? alert.search_types.filter((entry): entry is string => typeof entry === 'string' && entry.trim().length > 0)
    : [];
  const risks = Array.isArray(alert.risks)
    ? alert.risks.flatMap((entry) => {
        const name = riskName(entry);
        return name ? [name] : [];
      })
    : [];
  const channel = asRecord(alert.alert_channel);
  const name = optionalString(alert.name) ?? `Alert ${alert.id}`;
  const uid = alertCorrelationUid(alert.id);
  const severity = risks[risks.length - 1];
  const category = searchTypes[0];
  const createdAt = optionalString(alert.created_at);
  const description = [
    `Flare alert definition ${alert.id}.`,
    `Name: ${name}`,
    `Type: ${optionalString(alert.type) ?? 'Unknown'}`,
    `Channel: ${optionalString(channel?.type) ?? 'Unknown'}${optionalString(channel?.name) ? ` (${optionalString(channel?.name)})` : ''}`,
    `Search types: ${searchTypes.join(', ') || 'Unknown'}`,
    `Risks: ${risks.join(', ') || 'Unknown'}`,
    `Frequency: ${typeof alert.frequency === 'number' ? String(alert.frequency) : 'Unknown'}`,
    `Starts: ${optionalString(alert.start_at) ?? 'Unknown'}`,
  ].join('\n');
  const record: FlareRecord = {
    uid,
    kind: 'alert',
    tenantId,
    identifiers: alertIdentifier(alert, tenantId),
    severity,
    category,
    title: name,
    description,
    tags: searchTypes,
    createdAt,
    listMetadata: {
      uid,
      type: category,
      severity,
      estimated_created_at: createdAt,
    },
  };
  return { record };
}

async function readAlertsPage(
  session: FlareSession,
  from: FlarePaginationCursor | null,
): Promise<{ ok: true; items: Record<string, unknown>[]; next: FlarePaginationCursor | null; httpStatus: number } | { ok: false; message: string; httpStatus?: number }> {
  let lastStatus = 0;
  for (let attempt = 0; attempt < 4; attempt += 1) {
    let response: Awaited<ReturnType<FlareSession['get']>>;
    try {
      response = await session.get(buildAlertsPageUrl(from));
    } catch (error) {
      return { ok: false, message: toErrorMessage(error, 'Alert request failed.') };
    }
    lastStatus = response.status;
    if (RETRYABLE_STATUSES.has(response.status) && attempt < 3) {
      await delay(response.status === 429 ? Math.min(2000 * 2 ** attempt, 8000) : Math.min(1000 * 2 ** attempt, 8000));
      continue;
    }
    if (!response.ok) {
      const detail = response.status === 401 || response.status === 403
        ? 'Flare authentication was rejected.'
        : response.status === 404
          ? 'Flare alerts endpoint was not found.'
          : `Flare alerts request failed with HTTP ${response.status}.`;
      return { ok: false, message: detail, httpStatus: response.status };
    }
    let payload: unknown;
    try {
      payload = await response.json();
    } catch {
      return { ok: false, message: 'Flare alerts response was not JSON.', httpStatus: response.status };
    }
    const body = asRecord(payload);
    if (!body || !Array.isArray(body.items) || !('next' in body)) {
      return { ok: false, message: 'Flare alerts response did not include items and next.', httpStatus: response.status };
    }
    const next = body.next === null ? null : optionalString(body.next);
    if (body.next !== null && !next) {
      return { ok: false, message: 'Flare alerts response has an unreadable next cursor.', httpStatus: response.status };
    }
    const items = body.items.flatMap((entry) => {
      const record = asRecord(entry);
      return record ? [record] : [];
    });
    return { ok: true, items, next: next ?? null, httpStatus: response.status };
  }
  return { ok: false, message: `Flare alerts request failed with HTTP ${lastStatus}.`, httpStatus: lastStatus };
}

function toIngested(record: FlareRecord): IngestedEvent {
  return {
    metadata: { metadata: { uid: record.uid, type: record.category, severity: record.severity, estimated_created_at: record.createdAt } },
    event: {},
    record,
  };
}

async function ingestTenantAlerts(
  session: FlareSession,
  tenantId: string,
  config: PublicFlareIntegrationConfig,
  from: FlarePaginationCursor | null,
  maxPages: number,
  omitOptionalFilters: boolean,
): Promise<TenantIngestionResult> {
  const records: IngestedEvent[] = [];
  const diagnostics = [];
  let cursor = from;
  let pagesFetched = 0;
  let next: FlarePaginationCursor | null = null;
  const now = Date.now();

  while (pagesFetched < maxPages) {
    const page = await readAlertsPage(session, cursor);
    if (!page.ok) {
      ingestError('alert-ingestion-error', { tenantId, message: page.message, httpStatus: page.httpStatus });
      return { ok: false, tenantId, message: page.message, httpStatus: page.httpStatus };
    }
    pagesFetched += 1;
    next = page.next;
    let kept = 0;
    for (const item of page.items) {
      const normalized = normalizeAlert(item, tenantId);
      if (!normalized) {
        continue;
      }
      const alertTenant = typeof item.tenant_id === 'number' ? String(item.tenant_id) : undefined;
      if (alertTenant && alertTenant !== tenantId) {
        continue;
      }
      if (cursor === null && !omitOptionalFilters && !withinBackfill(normalized.record.createdAt, config.initialBackfillDays, now)) {
        continue;
      }
      const risks = Array.isArray(item.risks) ? item.risks.flatMap((entry) => { const name = riskName(entry); return name ? [name] : []; }) : [];
      const searchTypes = normalized.record.tags;
      if (!omitOptionalFilters && !alertMatchesFilters(searchTypes, risks, config)) {
        continue;
      }
      records.push(toIngested(normalized.record));
      kept += 1;
    }
    ingestLog('alert-ingestion-page', {
      tenantId,
      httpStatus: page.httpStatus,
      rawItemCount: page.items.length,
      kept,
      hasNext: next !== null,
    });
    diagnostics.push({
      httpStatus: page.httpStatus,
      responseKeys: ['items', 'next'],
      rawItemCount: page.items.length,
      parsedUidCount: kept,
      firstItemKeys: [],
    });
    cursor = next;
    if (next === null) {
      break;
    }
  }

  return {
    ok: true,
    tenantId,
    records,
    next,
    pagesFetched,
    hydrationErrors: [],
    normalizationErrors: [],
    stoppedEarly: next !== null,
    diagnostics,
  };
}

export async function ingestConfiguredAlerts(
  input: IngestEventsInput,
  config: PublicFlareIntegrationConfig,
): Promise<FlareIngestionResult> {
  ingestLog('alert-ingestion-start', {
    tenantCount: config.flareTenantIds.length,
    severityFilterCount: config.severityFilters.length,
    categoryFilterCount: config.categoryFilters.length,
    initialBackfillDays: config.initialBackfillDays,
  });
  const tenantIds = input.tenantIds
    ? config.flareTenantIds.filter((tenantId) => input.tenantIds?.includes(tenantId))
    : config.flareTenantIds;
  const tenants: TenantIngestionResult[] = [];
  const maxPages = input.maxPages ?? 1;
  for (const tenantId of tenantIds) {
    const opened = await openFlareSession({ tenantId, requireToken: true });
    if (!opened.ok) {
      ingestError('alert-ingestion-error', { tenantId, message: opened.message });
      tenants.push({ ok: false, tenantId, message: opened.message });
      continue;
    }
    const from = input.fromByTenant?.[tenantId] ?? input.from ?? null;
    tenants.push(
      await ingestTenantAlerts(
        opened.session,
        tenantId,
        config,
        from,
        maxPages,
        Boolean(input.omitOptionalFilters),
      ),
    );
  }
  const failed = tenants.filter((tenant) => !tenant.ok).length;
  ingestLog('alert-ingestion-finished', {
    tenantCount: tenants.length,
    failed,
    records: tenants.reduce((total, tenant) => total + (tenant.ok ? tenant.records.length : 0), 0),
  });
  if (tenants.length > 0 && failed === tenants.length) {
    return { ok: false, message: tenants.find((tenant) => !tenant.ok && 'message' in tenant)?.message ?? 'Alert ingestion failed.' };
  }
  return { ok: true, skipped: false, tenants };
}