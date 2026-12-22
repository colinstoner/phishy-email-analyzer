/**
 * In-memory stand-in for ResponseStore with the same semantics the SQL has:
 * one incident per signature, conditional approval, expiry by time,
 * append-only audit. Tests only.
 */

import { randomUUID } from 'crypto';
import {
  ResponseStore,
  ResponseStoreUnavailableError,
  IncidentPatch,
  NewAction,
  NewIncident,
  WaveMember,
  WaveSighting,
} from '../../../../src/services/response/response.store';
import type {
  ActionResult,
  AuditEntry,
  CampaignIncident,
  ResponseAction,
  ResponseActionStatus,
  ResponseActionType,
} from '../../../../src/services/response/response.types';

export class FakeResponseStore {
  incidents: CampaignIncident[] = [];
  actions: ResponseAction[] = [];
  audit: AuditEntry[] = [];
  /** Analysis ID → campaign signature (email_analyses.campaign_signature) */
  analyses = new Map<string, string>();
  unavailable = false;
  /** campaign_wave_members (migration 007) */
  waveMembers: WaveMember[] = [];
  /** Migration 007 missing: wave methods answer as if there were no wave */
  waveUnavailable = false;

  constructor(private readonly clock: () => Date) {}

  asStore(): ResponseStore {
    return this as unknown as ResponseStore;
  }

  private check(): void {
    if (this.unavailable) {
      throw new ResponseStoreUnavailableError();
    }
  }

  async getIncidentBySignature(signature: string): Promise<CampaignIncident | undefined> {
    this.check();
    const found = this.incidents.find(i => i.campaignSignature === signature);
    return found ? structuredClone(found) : undefined;
  }

  async getIncident(id: string): Promise<CampaignIncident | undefined> {
    this.check();
    const found = this.incidents.find(i => i.id === id);
    return found ? structuredClone(found) : undefined;
  }

  async createIncident(
    incident: NewIncident
  ): Promise<{ incident: CampaignIncident; created: boolean }> {
    this.check();
    const existing = this.incidents.find(i => i.campaignSignature === incident.campaignSignature);
    if (existing) {
      return { incident: structuredClone(existing), created: false };
    }
    const row: CampaignIncident = {
      id: randomUUID(),
      campaignId: incident.campaignId,
      campaignSignature: incident.campaignSignature,
      reference: incident.reference,
      trigger: incident.trigger,
      status: 'open',
      summary: structuredClone(incident.summary),
      reach: structuredClone(incident.reach),
      reportCount: incident.reportCount,
      notifiedReportCount: 0,
      notifiedRecipientCount: 0,
      createdAt: this.clock(),
    };
    this.incidents.push(row);
    return { incident: structuredClone(row), created: true };
  }

  async updateIncident(id: string, patch: IncidentPatch): Promise<void> {
    this.check();
    const row = this.incidents.find(i => i.id === id);
    if (row) {
      const stored = row.summary.removalAnchor;
      const confirmed = row.summary.teamConfirmedBy;
      const anchors = row.summary.removalAnchors ?? [];
      Object.assign(row, structuredClone(patch));
      // As the real store's UPDATE: the anchor list only grows, one per copy
      if (patch.summary) {
        const merged = [...anchors];
        for (const anchor of patch.summary.removalAnchors ?? []) {
          if (
            !merged.some(a => a.mailboxId === anchor.mailboxId && a.messageId === anchor.messageId)
          ) {
            merged.push(structuredClone(anchor));
          }
        }
        if (merged.length > 0) {
          row.summary.removalAnchors = merged;
        }
      }
      // As the real store's UPDATE: a stored anchor and confirmation are write-once
      if (patch.summary && stored) {
        row.summary.removalAnchor = structuredClone(stored);
      }
      if (patch.summary && confirmed) {
        row.summary.teamConfirmedBy = confirmed;
      }
    }
  }

  /** Claim tokens of wave rows, by campaign and sender (claim_token / claimed_until) */
  private claims = new Map<string, { token: string; until: number }>();
  private memberKey = (m: { campaignSignature: string; senderAddress: string }): string =>
    `${m.campaignSignature}\n${m.senderAddress}`;

  async recordWaveSighting(sighting: WaveSighting): Promise<boolean> {
    if (this.waveUnavailable) {
      return false;
    }
    const now = this.clock();
    const row = this.waveMembers.find(
      m =>
        m.campaignSignature === sighting.campaignSignature &&
        m.senderAddress === sighting.senderAddress
    );
    const reporters = sighting.reporter ? [sighting.reporter] : [];
    const anchors = sighting.anchor ? [structuredClone(sighting.anchor)] : [];
    if (row && row.lastReportAt < sighting.windowStart) {
      // As the real UPDATE: a row last reported before the window starts again
      row.reportCount = sighting.reports;
      row.reporters = reporters;
      row.anchors = anchors;
      row.firstReportAt = now;
      row.lastReportAt = now;
    } else if (row) {
      row.reportCount += sighting.reports;
      row.reporters = [...new Set([...row.reporters, ...reporters])].sort();
      row.subject ??= sighting.subject;
      const anchor = sighting.anchor;
      if (
        anchor &&
        row.anchors.length < 25 &&
        !row.anchors.some(a => JSON.stringify(a) === JSON.stringify(anchor))
      ) {
        row.anchors.push(structuredClone(anchor));
      }
      row.lastReportAt = now;
    } else {
      this.waveMembers.push({
        campaignSignature: sighting.campaignSignature,
        senderAddress: sighting.senderAddress,
        subject: sighting.subject,
        reportCount: sighting.reports,
        reporters,
        anchors,
        firstReportAt: now,
        lastReportAt: now,
      });
    }
    return true;
  }

  async claimWave(senderAddress: string, since: Date, token: string): Promise<WaveMember[]> {
    if (this.waveUnavailable) {
      return [];
    }
    const now = this.clock().getTime();
    const claimed = this.waveMembers.filter(m => {
      const held = this.claims.get(this.memberKey(m));
      return (
        m.senderAddress === senderAddress &&
        !m.incidentId &&
        m.lastReportAt > since &&
        (!held || held.until < now)
      );
    });
    for (const member of claimed) {
      this.claims.set(this.memberKey(member), { token, until: now + 120_000 });
    }
    return structuredClone(claimed);
  }

  async releaseWaveClaim(token: string): Promise<void> {
    for (const [key, held] of this.claims) {
      if (held.token === token) {
        this.claims.delete(key);
      }
    }
  }

  /** Test hook: another invocation holds these rows */
  holdWave(senderAddress: string, token = 'other-invocation'): void {
    for (const member of this.waveMembers.filter(m => m.senderAddress === senderAddress)) {
      this.claims.set(this.memberKey(member), { token, until: this.clock().getTime() + 120_000 });
    }
  }

  async getIncidentByWaveMember(signature: string): Promise<CampaignIncident | undefined> {
    if (this.waveUnavailable) {
      return undefined;
    }
    const member = this.waveMembers.find(m => m.campaignSignature === signature && m.incidentId);
    return member?.incidentId ? this.getIncident(member.incidentId) : undefined;
  }

  async findOpenWaveIncident(
    senderAddress: string,
    since: Date
  ): Promise<CampaignIncident | undefined> {
    if (this.waveUnavailable) {
      return undefined;
    }
    const members = this.waveMembers
      .filter(m => m.senderAddress === senderAddress && m.incidentId && m.lastReportAt > since)
      .sort((a, b) => b.lastReportAt.getTime() - a.lastReportAt.getTime());
    for (const member of members) {
      const incident = this.incidents.find(i => i.id === member.incidentId);
      if (incident?.status === 'open') {
        return structuredClone(incident);
      }
    }
    return undefined;
  }

  async unlinkedWave(senderAddress: string, since: Date): Promise<WaveMember[]> {
    if (this.waveUnavailable) {
      return [];
    }
    return structuredClone(
      this.waveMembers.filter(
        m => m.senderAddress === senderAddress && !m.incidentId && m.lastReportAt > since
      )
    );
  }

  async linkWaveMembers(
    incidentId: string,
    senderAddress: string,
    signatures: string[]
  ): Promise<number> {
    if (this.waveUnavailable) {
      return 0;
    }
    let linked = 0;
    for (const member of this.waveMembers) {
      if (
        member.senderAddress === senderAddress &&
        signatures.includes(member.campaignSignature) &&
        !member.incidentId
      ) {
        member.incidentId = incidentId;
        this.claims.delete(this.memberKey(member));
        linked++;
      }
    }
    return linked;
  }

  async waveOf(incidentId: string): Promise<WaveMember[]> {
    if (this.waveUnavailable) {
      return [];
    }
    return structuredClone(this.waveMembers.filter(m => m.incidentId === incidentId));
  }

  async getIncidentForAnalysis(analysisId: string): Promise<CampaignIncident | undefined> {
    this.check();
    const signature = this.analyses.get(analysisId);
    if (!signature) {
      return undefined;
    }
    return (
      (await this.getIncidentBySignature(signature)) ??
      (await this.getIncidentByWaveMember(signature))
    );
  }

  async createAction(action: NewAction): Promise<ResponseAction> {
    this.check();
    const row: ResponseAction = {
      id: randomUUID(),
      incidentId: action.incidentId,
      reference: action.reference,
      type: action.type,
      status: 'proposed',
      authorization: action.authorization,
      scope: structuredClone(action.scope),
      scopeHash: action.scopeHash,
      proposedAt: this.clock(),
      expiresAt: action.expiresAt,
    };
    this.actions.push(row);
    return structuredClone(row);
  }

  async getActionByReference(reference: string): Promise<ResponseAction | undefined> {
    this.check();
    const found = this.actions.find(a => a.reference === reference);
    return found ? structuredClone(found) : undefined;
  }

  async listActions(incidentId: string): Promise<ResponseAction[]> {
    this.check();
    return structuredClone(this.actions.filter(a => a.incidentId === incidentId));
  }

  async approveAction(id: string, approver: string): Promise<ResponseAction | undefined> {
    this.check();
    const row = this.actions.find(a => a.id === id);
    if (!row || row.status !== 'proposed' || row.expiresAt <= this.clock()) {
      return undefined;
    }
    row.status = 'approved';
    row.approvedBy = approver;
    row.approvedAt = this.clock();
    return structuredClone(row);
  }

  async markAutoApproved(id: string): Promise<ResponseAction | undefined> {
    return this.approveAction(id, 'auto');
  }

  async finishAction(
    id: string,
    status: Extract<ResponseActionStatus, 'completed' | 'dry_run_completed' | 'failed'>,
    result: ActionResult
  ): Promise<void> {
    this.check();
    const row = this.actions.find(a => a.id === id);
    if (row && row.status === 'approved') {
      row.status = status;
      row.result = structuredClone(result);
      row.executor = result.executor;
      row.executedAt = this.clock();
    }
  }

  async expireDue(incidentId?: string): Promise<ResponseAction[]> {
    this.check();
    const due = this.actions.filter(
      a =>
        a.status === 'proposed' &&
        a.expiresAt <= this.clock() &&
        (!incidentId || a.incidentId === incidentId)
    );
    for (const row of due) {
      row.status = 'expired';
    }
    return structuredClone(due);
  }

  async cancelProposed(incidentId: string, type?: ResponseActionType): Promise<ResponseAction[]> {
    this.check();
    const due = this.actions.filter(
      a => a.incidentId === incidentId && a.status === 'proposed' && (!type || a.type === type)
    );
    for (const row of due) {
      row.status = 'cancelled';
    }
    return structuredClone(due);
  }

  async appendAudit(entry: AuditEntry): Promise<void> {
    this.check();
    this.audit.push(Object.freeze(structuredClone(entry)));
  }

  async findIncidentEmail(
    messageId: string
  ): Promise<{ incidentId: string; proposed: string[] } | undefined> {
    this.check();
    const entry = [...this.audit]
      .reverse()
      .find(e => e.event === 'incident_email_sent' && e.detail?.messageId === messageId);
    return entry
      ? { incidentId: entry.incidentId, proposed: (entry.detail?.proposed as string[]) ?? [] }
      : undefined;
  }

  events(): string[] {
    return this.audit.map(entry => entry.event);
  }
}
