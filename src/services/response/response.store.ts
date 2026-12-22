/**
 * Campaign response persistence (migration 006, applied manually).
 *
 * Three tables: `campaign_incidents`, `response_actions` and the append-only
 * `response_action_audit`. Every statement is parameterized. A missing table
 * or column (42P01 / 42703: the migration has not been applied) raises
 * `ResponseStoreUnavailableError` after one instructive log line, and the
 * caller falls back to the campaign alert's behaviour without campaign
 * response.
 *
 * Approval is a single conditional UPDATE (`WHERE status = 'proposed' AND
 * expires_at > NOW()`), so two approvals of one action, in one Lambda or in
 * two at once, approve it once.
 */

import { createLogger } from '../../utils/logger';
import {
  ActionAuthorization,
  ActionResult,
  ActionScope,
  AuditEntry,
  CampaignIncident,
  IncidentReach,
  IncidentStatus,
  IncidentSummary,
  IncidentTrigger,
  RemovalAnchor,
  ResponseAction,
  ResponseActionStatus,
  ResponseActionType,
} from './response.types';
import { emptyReach } from './scope';

const logger = createLogger('campaign-response-store');

export const RESPONSE_MIGRATION = '006_campaign_response.sql';
export const WAVE_MIGRATION = '007_sender_waves.sql';

/** Most anchors one incident keeps */
export const MAX_INCIDENT_ANCHORS = 25;

/** One campaign of a sender wave (migration 007). Hostile strings, compared as data. */
export interface WaveMember {
  campaignSignature: string;
  senderAddress: string;
  incidentId?: string;
  subject?: string;
  reportCount: number;
  reporters: string[];
  /** Confirmed reported copies of this campaign's reports */
  anchors: RemovalAnchor[];
  firstReportAt: Date;
  lastReportAt: Date;
}

export interface WaveSighting {
  campaignSignature: string;
  /** Lower case */
  senderAddress: string;
  subject?: string;
  /** 1 for a report; 0 for a sighting that is not a report (the fan-out scan) */
  reports: 0 | 1;
  /** This report's reporter, lower case */
  reporter?: string;
  /** This report's confirmed reported copy, when it has one */
  anchor?: RemovalAnchor;
  /**
   * The start of the link window: a row last reported before it is a past
   * wave, and its count, reporters and anchors start again with this one
   */
  windowStart: Date;
}

/** How long a wave claim holds when its invocation never finishes */
const WAVE_CLAIM_SECONDS = 120;

/** Anything that runs one parameterized statement */
export interface Queryable {
  query(text: string, params: unknown[]): Promise<{ rows: Record<string, unknown>[] }>;
}

export class ResponseStoreUnavailableError extends Error {
  constructor() {
    super(
      `campaign response tables are missing — apply migrations/${RESPONSE_MIGRATION} to enable campaign response`
    );
    this.name = 'ResponseStoreUnavailableError';
  }
}

let warnedMissing = false;
let warnedWaveMissing = false;

function asDate(value: unknown): Date | undefined {
  if (value instanceof Date) {
    return value;
  }
  if (typeof value === 'string' && Number.isFinite(Date.parse(value))) {
    return new Date(value);
  }
  return undefined;
}

function asJson<T>(value: unknown, fallback: T): T {
  if (value === null || value === undefined) {
    return fallback;
  }
  if (typeof value === 'string') {
    try {
      return JSON.parse(value) as T;
    } catch {
      return fallback;
    }
  }
  return value as T;
}

function mapIncident(row: Record<string, unknown>): CampaignIncident {
  return {
    id: row.id as string,
    campaignId: (row.campaign_id as string | null) ?? undefined,
    campaignSignature: row.campaign_signature as string,
    reference: row.reference as string,
    trigger: row.trigger_source as IncidentTrigger,
    status: row.status as IncidentStatus,
    summary: asJson<IncidentSummary>(row.summary, {
      verdict: 'unknown',
      riskScore: 0,
      riskLevel: 'unknown',
      reasons: [],
      detectedBy: 'unknown',
    }),
    reach: asJson<IncidentReach>(row.reach, emptyReach('unavailable')),
    reportCount: Number(row.report_count ?? 0),
    threadMessageId: (row.thread_message_id as string | null) ?? undefined,
    lastUpdateSentAt: asDate(row.last_update_sent_at),
    notifiedReportCount: Number(row.notified_report_count ?? 0),
    notifiedRecipientCount: Number(row.notified_recipient_count ?? 0),
    createdAt: asDate(row.created_at) ?? new Date(0),
  };
}

function mapMember(row: Record<string, unknown>): WaveMember {
  return {
    campaignSignature: row.campaign_signature as string,
    senderAddress: row.sender_address as string,
    incidentId: (row.incident_id as string | null) ?? undefined,
    subject: (row.subject as string | null) ?? undefined,
    reportCount: Number(row.report_count ?? 0),
    reporters: Array.isArray(row.reporters) ? (row.reporters as string[]) : [],
    anchors: asJson<RemovalAnchor[]>(row.anchors, []).slice(0, MAX_INCIDENT_ANCHORS),
    firstReportAt: asDate(row.first_report_at) ?? new Date(0),
    lastReportAt: asDate(row.last_report_at) ?? new Date(0),
  };
}

function mapAction(row: Record<string, unknown>): ResponseAction {
  return {
    id: row.id as string,
    incidentId: row.incident_id as string,
    reference: row.reference as string,
    type: row.action_type as ResponseActionType,
    status: row.status as ResponseActionStatus,
    authorization: row.authorization_mode as ActionAuthorization,
    scope: asJson<ActionScope>(row.scope, {
      kind: 'remove_messages',
      mailboxes: [],
      messageCount: 0,
      limits: { maxMailboxes: 0, maxMessages: 0 },
      skipped: { noIdentifiers: 0, alreadyPurged: 0, overMailboxCap: 0, overMessageCap: 0 },
    }),
    scopeHash: row.scope_hash as string,
    proposedAt: asDate(row.proposed_at) ?? new Date(0),
    expiresAt: asDate(row.expires_at) ?? new Date(0),
    approvedBy: (row.approved_by as string | null) ?? undefined,
    approvedAt: asDate(row.approved_at),
    executedAt: asDate(row.executed_at),
    executor: (row.executor as string | null) ?? undefined,
    result: row.result ? asJson<ActionResult | undefined>(row.result, undefined) : undefined,
  };
}

export interface NewIncident {
  campaignId?: string;
  campaignSignature: string;
  reference: string;
  trigger: IncidentTrigger;
  summary: IncidentSummary;
  reach: IncidentReach;
  reportCount: number;
}

export interface IncidentPatch {
  status?: IncidentStatus;
  summary?: IncidentSummary;
  reach?: IncidentReach;
  reportCount?: number;
  threadMessageId?: string;
  lastUpdateSentAt?: Date;
  notifiedReportCount?: number;
  notifiedRecipientCount?: number;
}

export interface NewAction {
  incidentId: string;
  reference: string;
  type: ResponseActionType;
  authorization: ActionAuthorization;
  scope: ActionScope;
  scopeHash: string;
  expiresAt: Date;
}

const INCIDENT_COLUMNS: Record<keyof IncidentPatch, string> = {
  status: 'status',
  summary: 'summary',
  reach: 'reach',
  reportCount: 'report_count',
  threadMessageId: 'thread_message_id',
  lastUpdateSentAt: 'last_update_sent_at',
  notifiedReportCount: 'notified_report_count',
  notifiedRecipientCount: 'notified_recipient_count',
};

export class ResponseStore {
  constructor(private readonly db: Queryable) {}

  private async run(text: string, params: unknown[]): Promise<Record<string, unknown>[]> {
    try {
      return (await this.db.query(text, params)).rows;
    } catch (error) {
      const code = (error as { code?: string }).code;
      if (code === '42P01' || code === '42703') {
        if (!warnedMissing) {
          warnedMissing = true;
          logger.warn(
            `Campaign response tables are missing — apply migrations/${RESPONSE_MIGRATION}. Falling back to the campaign alert without campaign response.`
          );
        }
        throw new ResponseStoreUnavailableError();
      }
      throw error;
    }
  }

  async getIncidentBySignature(signature: string): Promise<CampaignIncident | undefined> {
    const rows = await this.run('SELECT * FROM campaign_incidents WHERE campaign_signature = $1', [
      signature,
    ]);
    return rows[0] ? mapIncident(rows[0]) : undefined;
  }

  async getIncident(id: string): Promise<CampaignIncident | undefined> {
    const rows = await this.run('SELECT * FROM campaign_incidents WHERE id = $1', [id]);
    return rows[0] ? mapIncident(rows[0]) : undefined;
  }

  /**
   * Create the incident for a campaign, or return the one that already
   * exists (two reports crossing the threshold at once open one incident).
   * `created` says which.
   */
  async createIncident(
    incident: NewIncident
  ): Promise<{ incident: CampaignIncident; created: boolean }> {
    const rows = await this.run(
      `INSERT INTO campaign_incidents
         (campaign_id, campaign_signature, reference, trigger_source, status, summary, reach, report_count)
       VALUES ($1, $2, $3, $4, 'open', $5, $6, $7)
       ON CONFLICT (campaign_signature) DO NOTHING
       RETURNING *`,
      [
        incident.campaignId ?? null,
        incident.campaignSignature,
        incident.reference,
        incident.trigger,
        JSON.stringify(incident.summary),
        JSON.stringify(incident.reach),
        incident.reportCount,
      ]
    );
    if (rows[0]) {
      return { incident: mapIncident(rows[0]), created: true };
    }
    const existing = await this.getIncidentBySignature(incident.campaignSignature);
    if (!existing) {
      throw new Error('Incident insert conflicted but no incident was found');
    }
    return { incident: existing, created: false };
  }

  async updateIncident(id: string, patch: IncidentPatch): Promise<void> {
    const sets: string[] = [];
    const params: unknown[] = [];
    for (const [key, column] of Object.entries(INCIDENT_COLUMNS) as [
      keyof IncidentPatch,
      string,
    ][]) {
      const value = patch[key];
      if (value === undefined) {
        continue;
      }
      params.push(
        typeof value === 'object' && !(value instanceof Date) ? JSON.stringify(value) : value
      );
      if (key === 'summary') {
        // The live-removal anchor and the security team's confirmation are
        // write-once: a stored value always survives (a report that read the
        // incident before it was written cannot replace or drop it), and the
        // incoming one is kept only when none is stored. One statement, so a
        // concurrent update re-evaluates it on the new row
        // The list of anchors only grows: the stored ones and the incoming
        // ones, one per reported copy (mailbox and Graph ID)
        sets.push(
          `summary = $${params.length}::jsonb || jsonb_strip_nulls(jsonb_build_object('removalAnchor', summary->'removalAnchor', 'teamConfirmedBy', summary->'teamConfirmedBy', 'removalAnchors', (SELECT jsonb_agg(anchor) FROM (SELECT DISTINCT ON (anchor->>'mailboxId', anchor->>'messageId') anchor FROM jsonb_array_elements(COALESCE(summary->'removalAnchors', '[]'::jsonb) || COALESCE($${params.length}::jsonb->'removalAnchors', '[]'::jsonb)) AS anchor ORDER BY anchor->>'mailboxId', anchor->>'messageId', anchor->>'receivedAt') AS anchors)))`
        );
        continue;
      }
      sets.push(`${column} = $${params.length}`);
    }
    if (sets.length === 0) {
      return;
    }
    params.push(id);
    await this.run(
      `UPDATE campaign_incidents SET ${sets.join(', ')}, updated_at = NOW() WHERE id = $${params.length}`,
      params
    );
  }

  // -------------------------------------------------------------------------
  // Sender waves (migration 007). Each method degrades on its own: without
  // the table it logs one line and answers as if there were no wave, so
  // campaign response runs exactly as with linkBySender off.
  // -------------------------------------------------------------------------

  private async runWave(
    text: string,
    params: unknown[]
  ): Promise<Record<string, unknown>[] | undefined> {
    try {
      return (await this.db.query(text, params)).rows;
    } catch (error) {
      const code = (error as { code?: string }).code;
      if (code === '42P01' || code === '42703') {
        if (!warnedWaveMissing) {
          warnedWaveMissing = true;
          logger.warn(
            `Sender-wave table is missing — apply migrations/${WAVE_MIGRATION}. Reports are not linked by sender until then.`
          );
        }
        return undefined;
      }
      throw error;
    }
  }

  /**
   * Record a malicious report's campaign under its sender address: the
   * report count only rises, reporters accumulate, the first subject stays.
   * False when the table is missing.
   */
  async recordWaveSighting(sighting: WaveSighting): Promise<boolean> {
    const rows = await this.runWave(
      `INSERT INTO campaign_wave_members
         (campaign_signature, sender_address, subject, report_count, reporters, anchors)
       VALUES ($1, $2, $3, $4, $5, $6::jsonb)
       ON CONFLICT (campaign_signature, sender_address) DO UPDATE SET
         report_count = CASE WHEN campaign_wave_members.last_report_at < $7
           THEN EXCLUDED.report_count
           ELSE campaign_wave_members.report_count + EXCLUDED.report_count END,
         reporters = CASE WHEN campaign_wave_members.last_report_at < $7
           THEN EXCLUDED.reporters
           ELSE ARRAY(SELECT DISTINCT r FROM unnest(campaign_wave_members.reporters || EXCLUDED.reporters) AS r ORDER BY r) END,
         subject = COALESCE(campaign_wave_members.subject, EXCLUDED.subject),
         anchors = CASE
           WHEN campaign_wave_members.last_report_at < $7 THEN EXCLUDED.anchors
           WHEN jsonb_array_length(campaign_wave_members.anchors) >= ${MAX_INCIDENT_ANCHORS}
             OR campaign_wave_members.anchors @> EXCLUDED.anchors
             THEN campaign_wave_members.anchors
           ELSE campaign_wave_members.anchors || EXCLUDED.anchors
         END,
         first_report_at = CASE WHEN campaign_wave_members.last_report_at < $7
           THEN NOW() ELSE campaign_wave_members.first_report_at END,
         last_report_at = NOW()
       RETURNING campaign_signature`,
      [
        sighting.campaignSignature,
        sighting.senderAddress,
        sighting.subject?.slice(0, 300) ?? null,
        sighting.reports,
        sighting.reporter ? [sighting.reporter] : [],
        JSON.stringify(sighting.anchor ? [sighting.anchor] : []),
        sighting.windowStart,
      ]
    );
    return rows !== undefined;
  }

  /** The incident a campaign was linked to as part of a wave, if any */
  async getIncidentByWaveMember(signature: string): Promise<CampaignIncident | undefined> {
    const rows = await this.runWave(
      `SELECT ci.* FROM campaign_wave_members m
         JOIN campaign_incidents ci ON ci.id = m.incident_id
        WHERE m.campaign_signature = $1
        ORDER BY m.linked_at DESC NULLS LAST
        LIMIT 1`,
      [signature]
    );
    return rows?.[0] ? mapIncident(rows[0]) : undefined;
  }

  /**
   * The open incident a campaign of this sender, reported since `since`, is
   * linked to: the most recently reported one when there are several.
   */
  async findOpenWaveIncident(
    senderAddress: string,
    since: Date
  ): Promise<CampaignIncident | undefined> {
    const rows = await this.runWave(
      `SELECT ci.* FROM campaign_wave_members m
         JOIN campaign_incidents ci ON ci.id = m.incident_id
        WHERE m.sender_address = $1 AND ci.status = 'open' AND m.last_report_at > $2
        ORDER BY m.last_report_at DESC
        LIMIT 1`,
      [senderAddress, since]
    );
    return rows?.[0] ? mapIncident(rows[0]) : undefined;
  }

  /** This sender's campaigns reported since `since` that no incident has yet */
  async unlinkedWave(senderAddress: string, since: Date): Promise<WaveMember[]> {
    const rows = await this.runWave(
      `SELECT * FROM campaign_wave_members
        WHERE sender_address = $1 AND incident_id IS NULL AND last_report_at > $2
        ORDER BY first_report_at
        LIMIT 100`,
      [senderAddress, since]
    );
    return (rows ?? []).map(mapMember);
  }

  /**
   * Claim this sender's unlinked campaigns reported since `since` for
   * opening one incident: one conditional UPDATE, so when two reports of the
   * wave arrive at once only one gets the rows (the other gets those it was
   * not beaten to, often none). A claim lapses after two minutes if its
   * invocation never links them. Returns the rows claimed.
   */
  async claimWave(senderAddress: string, since: Date, token: string): Promise<WaveMember[]> {
    const rows = await this.runWave(
      `UPDATE campaign_wave_members
          SET claim_token = $3, claimed_until = NOW() + make_interval(secs => ${WAVE_CLAIM_SECONDS})
        WHERE sender_address = $1 AND incident_id IS NULL AND last_report_at > $2
          AND (claim_token IS NULL OR claimed_until < NOW())
        RETURNING *`,
      [senderAddress, since, token]
    );
    return (rows ?? []).map(mapMember);
  }

  /** Give up a claim that opened nothing */
  async releaseWaveClaim(token: string): Promise<void> {
    await this.runWave(
      `UPDATE campaign_wave_members SET claim_token = NULL, claimed_until = NULL
        WHERE claim_token = $1 AND incident_id IS NULL`,
      [token]
    );
  }

  /**
   * Link these campaigns of the sender to the incident. A campaign already
   * linked to an incident is left where it is. Returns how many were linked.
   */
  async linkWaveMembers(
    incidentId: string,
    senderAddress: string,
    signatures: string[]
  ): Promise<number> {
    if (signatures.length === 0) {
      return 0;
    }
    const rows = await this.runWave(
      `UPDATE campaign_wave_members
          SET incident_id = $1, linked_at = NOW(), claim_token = NULL, claimed_until = NULL
        WHERE sender_address = $2 AND campaign_signature = ANY($3) AND incident_id IS NULL
        RETURNING campaign_signature`,
      [incidentId, senderAddress, signatures]
    );
    return rows?.length ?? 0;
  }

  /** Every campaign linked to the incident, first reported first */
  async waveOf(incidentId: string): Promise<WaveMember[]> {
    const rows = await this.runWave(
      `SELECT * FROM campaign_wave_members WHERE incident_id = $1 ORDER BY first_report_at LIMIT 100`,
      [incidentId]
    );
    return (rows ?? []).map(mapMember);
  }

  /** Find the incident for the campaign an analysis belongs to (needs migration 003) */
  async getIncidentForAnalysis(analysisId: string): Promise<CampaignIncident | undefined> {
    const rows = await this.run(
      `SELECT ci.* FROM campaign_incidents ci
         JOIN email_analyses ea ON ea.campaign_signature = ci.campaign_signature
        WHERE ea.id = $1
        LIMIT 1`,
      [analysisId]
    );
    if (rows[0]) {
      return mapIncident(rows[0]);
    }
    // An analysis of a campaign linked to a wave's incident (migration 007;
    // without it, as before: no incident)
    const linked = await this.runWave(
      `SELECT ci.* FROM email_analyses ea
         JOIN campaign_wave_members m ON m.campaign_signature = ea.campaign_signature
         JOIN campaign_incidents ci ON ci.id = m.incident_id
        WHERE ea.id = $1
        ORDER BY m.linked_at DESC NULLS LAST
        LIMIT 1`,
      [analysisId]
    );
    return linked?.[0] ? mapIncident(linked[0]) : undefined;
  }

  async createAction(action: NewAction): Promise<ResponseAction> {
    const rows = await this.run(
      `INSERT INTO response_actions
         (incident_id, reference, action_type, status, authorization_mode, scope, scope_hash, expires_at)
       VALUES ($1, $2, $3, 'proposed', $4, $5, $6, $7)
       RETURNING *`,
      [
        action.incidentId,
        action.reference,
        action.type,
        action.authorization,
        JSON.stringify(action.scope),
        action.scopeHash,
        action.expiresAt,
      ]
    );
    return mapAction(rows[0]);
  }

  async getActionByReference(reference: string): Promise<ResponseAction | undefined> {
    const rows = await this.run('SELECT * FROM response_actions WHERE reference = $1', [reference]);
    return rows[0] ? mapAction(rows[0]) : undefined;
  }

  async listActions(incidentId: string): Promise<ResponseAction[]> {
    const rows = await this.run(
      'SELECT * FROM response_actions WHERE incident_id = $1 ORDER BY proposed_at ASC',
      [incidentId]
    );
    return rows.map(mapAction);
  }

  /**
   * Approve a proposed, unexpired action. Returns the approved action, or
   * undefined when it was not in that state (already approved, expired,
   * cancelled): the conditional UPDATE is what makes approval idempotent.
   */
  async approveAction(id: string, approver: string): Promise<ResponseAction | undefined> {
    const rows = await this.run(
      `UPDATE response_actions
          SET status = 'approved', approved_by = $2, approved_at = NOW()
        WHERE id = $1 AND status = 'proposed' AND expires_at > NOW()
        RETURNING *`,
      [id, approver]
    );
    return rows[0] ? mapAction(rows[0]) : undefined;
  }

  /** Record an `auto` action's authorization: no human approver */
  async markAutoApproved(id: string): Promise<ResponseAction | undefined> {
    const rows = await this.run(
      `UPDATE response_actions
          SET status = 'approved', approved_by = 'auto', approved_at = NOW()
        WHERE id = $1 AND status = 'proposed'
        RETURNING *`,
      [id]
    );
    return rows[0] ? mapAction(rows[0]) : undefined;
  }

  async finishAction(
    id: string,
    status: Extract<ResponseActionStatus, 'completed' | 'dry_run_completed' | 'failed'>,
    result: ActionResult
  ): Promise<void> {
    await this.run(
      `UPDATE response_actions
          SET status = $2, result = $3, executor = $4, executed_at = NOW()
        WHERE id = $1 AND status = 'approved'`,
      [id, status, JSON.stringify(result), result.executor]
    );
  }

  /** Expire every proposed action past its window; returns what was expired */
  async expireDue(incidentId?: string): Promise<ResponseAction[]> {
    const rows = await this.run(
      `UPDATE response_actions
          SET status = 'expired'
        WHERE status = 'proposed' AND expires_at <= NOW()
          AND ($1::uuid IS NULL OR incident_id = $1::uuid)
        RETURNING *`,
      [incidentId ?? null]
    );
    return rows.map(mapAction);
  }

  /** Cancel proposed actions (superseded, or the incident was ruled a false positive) */
  async cancelProposed(incidentId: string, type?: ResponseActionType): Promise<ResponseAction[]> {
    const rows = await this.run(
      `UPDATE response_actions
          SET status = 'cancelled'
        WHERE incident_id = $1 AND status = 'proposed'
          AND ($2::text IS NULL OR action_type = $2::text)
        RETURNING *`,
      [incidentId, type ?? null]
    );
    return rows.map(mapAction);
  }

  /** Append one audit row. The table rejects UPDATE and DELETE (migration 006). */
  /**
   * The incident email Phishy sent under this outbound message ID, and the
   * actions it proposed. Recorded in the audit trail when the email is sent
   * (`incident_email_sent`); a reply's In-Reply-To is matched against it.
   */
  async findIncidentEmail(
    messageId: string
  ): Promise<{ incidentId: string; proposed: string[] } | undefined> {
    const rows = await this.run(
      `SELECT incident_id, detail FROM response_action_audit
       WHERE event = 'incident_email_sent' AND detail->>'messageId' = $1
       ORDER BY id DESC LIMIT 1`,
      [messageId]
    );
    if (!rows[0]) {
      return undefined;
    }
    const detail = (rows[0].detail ?? {}) as { proposed?: unknown };
    const proposed = Array.isArray(detail.proposed)
      ? detail.proposed.filter((id): id is string => typeof id === 'string')
      : [];
    return { incidentId: rows[0].incident_id as string, proposed };
  }

  async appendAudit(entry: AuditEntry): Promise<void> {
    await this.run(
      `INSERT INTO response_action_audit (incident_id, action_id, event, actor, detail)
       VALUES ($1, $2, $3, $4, $5)`,
      [
        entry.incidentId,
        entry.actionId ?? null,
        entry.event,
        entry.actor,
        entry.detail ? JSON.stringify(entry.detail) : null,
      ]
    );
  }
}

/** Test hook: forget that the missing-table warning was logged */
export function resetResponseStoreWarning(): void {
  warnedMissing = false;
  warnedWaveMissing = false;
}
