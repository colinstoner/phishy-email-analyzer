/**
 * Campaign response: what Phishy does once it knows an attack is hitting
 * several people.
 *
 * Off by default (`campaignResponse.enabled`). When on, a campaign becomes
 * an **incident** when it crosses the alert threshold (3 reports from 2
 * people) or, earlier, when one malicious report's blast-radius lookup shows
 * the email reached at least `reachThreshold` people besides its reporters
 * (the reach trigger). Either way:
 *
 * 1. the security team gets an incident email built for a decision (what the
 *    attack is, timeline, blast radius, what Phishy has done, proposed
 *    actions with the exact reply that approves each);
 * 2. the people blast radius found get a targeted warning, one email each,
 *    either after a security-team approval (`employeeWarning: approve`, the
 *    default) or at once (`auto`); the people who reported it are not
 *    warned; the distribution list gets its broadcast as before
 *    (`distributionWarning: auto`) unless the operator changes that;
 * 3. with `campaignResponse.removal.mode: live` (and the separate Graph
 *    write broker deployed and enabled), "remove remaining copies" is
 *    proposed once the incident qualifies (a malicious verdict, or the
 *    security team's confirmation, and a confirmed anchor), with a scope of
 *    exact message IDs per mailbox; approving it moves the approved copies
 *    to Deleted Items, and each person whose copy was moved gets the removal
 *    notice. There is no dry run: until the incident qualifies, no removal
 *    is offered, and the incident email says why and what would change that;
 * 4. later reports and wider reach update the incident in the same thread,
 *    rate-limited;
 * 5. with `linkBySender` (migration 007), malicious reports of one exact
 *    sender address with different subjects, within `linkWindowHours`, are
 *    one incident: a wave that gives every recipient its own subject. Their
 *    reports count together toward the threshold, the incident's reach adds
 *    a lookup of everything that sender delivered in the wave's window, and
 *    the removal covers every reported copy's scope (and, with
 *    `removal.senderWave`, the sender's whole wave once two people's
 *    reported copies with different subjects are confirmed).
 *
 * Nothing runs automatically on one person's word: an action set to `auto`
 * is proposed for approval instead until at least two people have reported
 * the campaign, and goes ahead on the update that brings the second reporter.
 *
 * Trust rules:
 * - Approvals arrive only through the command channel (security-team
 *   membership AND SES SPF/DKIM PASS, checked there) and are re-checked here
 *   against the security team; they name an unguessable action reference
 *   and are idempotent (one conditional UPDATE).
 * - Every address emailed is on a configured safe domain (invariant 4,
 *   extended to blast-radius recipients), checked when the scope is computed
 *   and again when each email is sent. Warnings go one per person; the
 *   attack's links are never included and its strings are defanged.
 * - A missing migration degrades to the campaign alert's behaviour without
 *   campaign response.
 */

import { randomUUID } from 'crypto';
import { createLogger } from '../../utils/logger';
import { emitCampaignResponseMetric } from '../../utils/metrics';
import type { CampaignResponseConfig } from '../../config/schema';
import type { AnalysisResult, EmailSendResult, ExtractedEmailData } from '../../types';
import { MALICIOUS_VERDICTS, ThreatVerdict } from '../../types';
import type { BlastRadiusReport } from '../graph/blast-radius.service';
import type { CampaignMatch, CampaignRecord } from '../intelligence/database.service';
import { computeCampaignSignature } from '../intelligence/database.service';
import type { ApprovalCommand } from '../commands/response.commands';
import type { ReportRisk } from '../../templates/report.html';
import {
  WarningContext,
  approvalLine,
  buildIncidentEmail,
} from '../../templates/campaign.response.html';
import { displayTime } from './display';
import {
  RemovalExecutor,
  SesWarningExecutor,
  WarningMailer,
  createRemovalExecutor,
} from './executors';
import {
  DEFAULT_SAME_MESSAGE_SPREAD_MINUTES,
  LiveRemovalRules,
  anchorFromReport,
  computeLiveRemovalScope,
  computeSenderWaveScope,
  senderWaveOf,
} from './removal.eligibility';
import { generateReference } from './reference';
import {
  MAX_INCIDENT_ANCHORS,
  RESPONSE_MIGRATION,
  ResponseStore,
  ResponseStoreUnavailableError,
  WaveMember,
} from './response.store';
import {
  ActionAuthorization,
  ActionResult,
  ActionScope,
  CampaignIncident,
  FanoutIncidentInput,
  FanoutIncidentOutcome,
  IncidentReach,
  IncidentSummary,
  IncidentWave,
  LiveUnavailableReason,
  RemovalAnchor,
  RemovalScope,
  ResponseAction,
  ResponseActionType,
  WarningScope,
} from './response.types';
import {
  computeWarningScope,
  firstDelivery,
  isEmptyScope,
  isSafeRecipient,
  mergeReach,
  scopeHash,
} from './scope';

const logger = createLogger('campaign-response');

/** Sends the incident email and threaded updates to the security team */
export interface IncidentMailer extends WarningMailer {
  sendThreadedEmail(
    recipients: string[],
    subject: string,
    htmlBody: string,
    textBody: string,
    inReplyTo?: string
  ): Promise<EmailSendResult>;
}

export interface CampaignResponseDeps {
  store: ResponseStore;
  mailer: IncidentMailer;
  config: CampaignResponseConfig;
  safeDomains: string[];
  /** Recipients of incident email (`notification.securityTeamDistribution`) */
  securityTeam: string[];
  /**
   * Addresses whose approvals count: the distribution plus the configured
   * members (`securityTeamCommandSenders`). Never emailed. Defaults to
   * `securityTeam` when not given.
   */
  approvers?: string[];
  distributionList?: string;
  /** The command channel is on, so approvals can arrive */
  commandsEnabled: boolean;
  /** The campaign alert's own broadcast: used when the response tables are missing */
  legacyAlert: (match: CampaignMatch) => Promise<boolean>;
  markCampaignAlerted: (campaignId: string) => Promise<void>;
  removalExecutor?: RemovalExecutor;
  /**
   * Blast radius for every message one sender delivered in a window, any
   * subject (blast radius's sender-only mode): run for an incident linked by
   * sender, so its reach covers the wave's unreported subjects. Absent
   * without blast radius.
   */
  senderWaveLookup?: (
    key: { senderAddress: string; receivedFrom: Date; receivedTo: Date },
    remainingMs: number | undefined
  ) => Promise<BlastRadiusReport>;
  now?: () => Date;
  newReference?: () => string;
  /** Waits between looks for another invocation's wave incident (tests replace it) */
  sleep?: (ms: number) => Promise<void>;
}

export interface CampaignReportInput {
  match: CampaignMatch;
  campaign: CampaignRecord;
  risk: ReportRisk;
  analysis: Pick<AnalysisResult, 'summary' | 'indicators' | 'analysisFailed'>;
  emailData: Pick<ExtractedEmailData, 'subject' | 'forwardedHeaders'> &
    Partial<Pick<ExtractedEmailData, 'retrievedOriginal' | 'userReport' | 'headers'>>;
  analysisId?: string;
  /** Who made this report (`originalForwarder`), when known */
  reporter?: string;
  /** This report's blast-radius lookup, when one ran */
  blastRadius?: BlastRadiusReport;
  blastRadiusEnabled: boolean;
  /**
   * How this report's own reporter was answered, so the incident email says
   * only what happened: `emailed` (their analysis was sent), `silent` (an
   * Outlook Report-button report: the reporter is deliberately never
   * emailed) or `not_sent` (no valid reporter address, or the send failed).
   * Earlier reports of the campaign are not described: how each was answered
   * is not recorded.
   */
  reporterReply?: ReporterReply;
  getRemainingMs?: () => number | undefined;
}

export type ReporterReply = 'emailed' | 'silent' | 'not_sent';

/** The incident email's "done" line for the report that opened it, if any */
export function reporterReplyLine(reply: ReporterReply | undefined): string | undefined {
  switch (reply) {
    case 'emailed':
      return 'Sent the reporter of this report their own analysis.';
    case 'silent':
      return 'This report came through the Report button, so its reporter was not emailed (button reports are silent).';
    default:
      return undefined;
  }
}

export type CampaignResponseOutcome =
  | 'below_threshold'
  | 'opened'
  | 'updated'
  | 'unchanged'
  | 'update_deferred'
  | 'incident_closed'
  | 'fallback'
  | 'error';

/** The reply the command channel sends back to an approver */
export interface ApprovalReply {
  heading: string;
  body: string[];
}

/** Distinct reporters a campaign needs before an `auto` action may run */
export const AUTO_MIN_REPORTERS = 2;

/**
 * A sender wave opens an incident at the campaign alert's own threshold,
 * counted across the sender's campaigns: this many reports from
 * `WAVE_MIN_REPORTERS` people, within `linkWindowHours`.
 */
export const WAVE_MIN_REPORTS = 3;
export const WAVE_MIN_REPORTERS = 2;

/** `campaignResponse.linkWindowHours` when not set: the campaign alert's own window */
export const DEFAULT_LINK_WINDOW_HOURS = 4;

/** How long a report that lost a wave claim waits for the winner's incident: attempts × ms */
const WAVE_CLAIM_WAIT_ATTEMPTS = 6;
const WAVE_CLAIM_WAIT_MS = 500;

/** Widest window the sender-wave lookup reads */
const MAX_WAVE_LOOKUP_MS = 24 * 3_600_000;

/** Subjects a wave summary keeps */
const MAX_WAVE_SUBJECTS = 20;

/** Reports and distinct reporters across a wave's campaigns */
function waveTotals(members: WaveMember[]): { reports: number; reporters: string[] } {
  const reporters = new Set<string>();
  let reports = 0;
  for (const member of members) {
    reports += member.reportCount;
    for (const reporter of member.reporters) {
      reporters.add(reporter.toLowerCase());
    }
  }
  return { reports, reporters: [...reporters] };
}

function sameAnchor(a: RemovalAnchor, b: RemovalAnchor): boolean {
  return a.mailboxId === b.mailboxId && a.messageId === b.messageId;
}

/** The incident's anchors: the list, or the single anchor an earlier version stored */
function anchorsOf(summary: IncidentSummary): RemovalAnchor[] {
  if (summary.removalAnchors?.length) {
    return summary.removalAnchors.slice(0, MAX_INCIDENT_ANCHORS);
  }
  return summary.removalAnchor ? [summary.removalAnchor] : [];
}

/** Why a reach-triggered incident was opened: the numbers, for the email and the audit */
export interface ReachBasis {
  /** Reports of the campaign so far */
  reports: number;
  /** Distinct people who reported it */
  reporters: number;
  /** Delivered recipients the lookup listed who are not reporters */
  recipients: number;
  threshold: number;
}

/**
 * Recipients this report's blast-radius lookup actually listed whose copy
 * reached a mailbox (any folder), not counting anyone who reported the
 * campaign. Conservative on purpose: a recipient whose mailbox was not read,
 * whose copy was not found (quarantined, or not there) or whose delivery
 * failed does not count, and neither does anyone the lookup counted without
 * listing. Undefined when the lookup gave no usable result.
 */
export function countReach(
  report: BlastRadiusReport | undefined,
  reporters: string[]
): number | undefined {
  if (!report || (report.status !== 'complete' && report.status !== 'partial')) {
    return undefined;
  }
  const excluded = new Set(reporters.map(address => address.trim().toLowerCase()));
  if (report.reporterAddress) {
    excluded.add(report.reporterAddress.trim().toLowerCase());
  }
  const reached = new Set<string>();
  for (const recipient of report.recipients ?? []) {
    const address = recipient.address.trim().toLowerCase();
    if (recipient.mailbox === 'found' && address && !excluded.has(address)) {
      reached.add(address);
    }
  }
  return reached.size;
}

function distinctCount(addresses: string[] | undefined): number {
  return new Set((addresses ?? []).map(address => address.trim().toLowerCase())).size;
}

function reachDetectedBy(basis: ReachBasis): string {
  const reports =
    basis.reports <= 1
      ? 'a single report'
      : `${basis.reports} reports from ${basis.reporters} ${basis.reporters === 1 ? 'person' : 'people'}`;
  return `reach, after ${reports}: blast radius found ${basis.recipients} delivered recipient(s) besides the ${basis.reporters === 1 ? 'reporter' : 'reporters'} (reach threshold ${basis.threshold}), so Phishy did not wait for the report-count threshold`;
}

const ADDRESS = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/;
const FORWARD_PREFIX = /^(?:\s*(?:fw|fwd|re)\s*:\s*)+/i;
const PHISHY = 'phishy';

function senderParts(from: string | undefined): { address?: string; name?: string } {
  if (!from) {
    return {};
  }
  const address = from.match(ADDRESS)?.[0]?.toLowerCase();
  // The bracketed address goes, then every remaining bracket and quote: the
  // name is escaped again where it is rendered
  const name = from
    .split(/<[^>]*>/)
    .join('')
    .replace(ADDRESS, '')
    .replace(/[<>"']/g, '')
    .trim();
  return { address, ...(name ? { name: name.slice(0, 120) } : {}) };
}

function levelFor(score: number): string {
  if (score >= 80) return 'critical';
  if (score >= 55) return 'high';
  if (score >= 30) return 'medium';
  return 'low';
}

/**
 * Employees this campaign has emailed, or is about to (an approved warning
 * in flight): warned, sent a removal notice, or thanked by an earlier
 * version (stored results may still carry `thanked`). The per-campaign cap
 * counts these people; none of them is warned again.
 */
function contactedBy(actions: ResponseAction[], except?: string): Set<string> {
  const contacted = new Set<string>();
  for (const action of actions) {
    if (action.id === except) {
      continue;
    }
    if (action.result) {
      for (const address of [
        ...(action.result.warned ?? []),
        ...(action.result.thanked ?? []),
        ...(action.result.notified ?? []),
      ]) {
        contacted.add(address.toLowerCase());
      }
    } else if (action.status === 'approved' && action.scope.kind === 'send_warning') {
      for (const recipient of action.scope.recipients) {
        contacted.add(recipient.address);
      }
    }
  }
  return contacted;
}

/** How long an approved action with no result yet counts as in flight (a Lambda's limit) */
const IN_FLIGHT_MS = 15 * 60_000;

/**
 * Who has had (or, for an approved removal in flight right now, may be about
 * to get) a removal notice for this campaign: nobody gets one twice. An
 * approved removal that never recorded a result and is older than any
 * invocation can run (it crashed, or its result could not be stored) does
 * not count: nobody is treated as notified on its account.
 */
function noticedBy(actions: ResponseAction[], except: string, now: Date): Set<string> {
  const noticed = new Set<string>();
  for (const action of actions) {
    if (action.id === except || action.type !== 'remove_messages') {
      continue;
    }
    if (action.result) {
      for (const address of action.result.notified ?? []) {
        noticed.add(address.toLowerCase());
      }
    } else if (
      action.status === 'approved' &&
      action.scope.kind === 'remove_messages' &&
      action.approvedAt !== undefined &&
      now.getTime() - action.approvedAt.getTime() < IN_FLIGHT_MS
    ) {
      for (const mailbox of action.scope.mailboxes) {
        noticed.add(mailbox.address.toLowerCase());
      }
    }
  }
  return noticed;
}

function distributionDone(actions: ResponseAction[], except?: string): boolean {
  return actions.some(
    action =>
      action.id !== except &&
      action.type === 'send_warning' &&
      action.scope.kind === 'send_warning' &&
      action.scope.distribution &&
      (action.result ? action.result.distributionSent === true : action.status === 'approved')
  );
}

/**
 * A live removal that left nothing to do: every copy was moved or found
 * moved, gone or refused. One that left copies not attempted, failed or of
 * unknown outcome (out of time, throttled, the write broker switched off)
 * may be proposed again with the same scope.
 */
function removalFinished(action: ResponseAction): boolean {
  const outcome = action.result?.removalOutcome;
  return (
    action.status === 'completed' &&
    (!outcome || outcome.notAttempted + outcome.error + outcome.unknown === 0)
  );
}

function actionTitle(type: ResponseActionType): string {
  return type === 'send_warning'
    ? 'targeted warning'
    : 'removal of remaining copies (moves them to Deleted Items)';
}

/** Why no removal is offered, for a command reply (the incident email has the full text) */
const REMOVAL_BLOCKER: Record<LiveUnavailableReason, string> = {
  no_reports: 'nobody has reported it yet.',
  not_malicious: 'the verdict is not malicious.',
  no_anchor:
    "Phishy has not found a reported copy in a reporter's own mailbox. Have a recipient forward it to Phishy with Outlook's Forward button (not as an attachment, subject left as it is).",
};

/** What `removalScope` decided: a live scope to propose, or why none is offered */
type RemovalPlan =
  | { scope: RemovalScope }
  | { notOffered: LiveUnavailableReason }
  /** This deployment does not remove (mode off, or no write broker) */
  | undefined;

/** A malicious model verdict, or the security team's confirmation */
function maliciousOrConfirmed(summary: IncidentSummary): boolean {
  return (
    summary.teamConfirmedBy !== undefined ||
    MALICIOUS_VERDICTS.includes(summary.verdict as ThreatVerdict)
  );
}

export class CampaignResponseService {
  private readonly store: ResponseStore;
  private readonly now: () => Date;
  private readonly newReference: () => string;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly warningExecutor: SesWarningExecutor;
  /** Undefined when this deployment does not remove: then no removal is ever proposed */
  private readonly removalExecutor: RemovalExecutor | undefined;

  constructor(private readonly deps: CampaignResponseDeps) {
    this.store = deps.store;
    this.now = deps.now ?? ((): Date => new Date());
    this.newReference = deps.newReference ?? ((): string => generateReference());
    this.sleep =
      deps.sleep ??
      ((ms: number): Promise<void> => new Promise(resolve => setTimeout(resolve, ms)));
    this.warningExecutor = new SesWarningExecutor(deps.mailer);
    // Only when the operator chose `live` and named a write broker
    this.removalExecutor = deps.removalExecutor ?? createRemovalExecutor(deps.config.removal);
  }

  private get config(): CampaignResponseConfig {
    return this.deps.config;
  }

  /** How far apart reports of one sender may be and still be linked */
  private get linkWindowHours(): number {
    return this.config.linkWindowHours ?? DEFAULT_LINK_WINDOW_HOURS;
  }

  /** The live-removal eligibility rules from configuration, with conservative defaults */
  private get liveRules(): LiveRemovalRules {
    return {
      sameMessageSpreadMinutes:
        this.config.removal?.sameMessageSpreadMinutes ?? DEFAULT_SAME_MESSAGE_SPREAD_MINUTES,
    };
  }

  /**
   * The removal to propose: always a LIVE scope, and only when this
   * deployment removes AND the incident has reports, a malicious verdict (or
   * the security team's confirmation) and a confirmed anchor; it then names
   * only copies with the anchor's sender and exact subject that arrived
   * within the spread of it. Otherwise no removal is offered, and the reason
   * goes in the incident email with what would change it. There is no dry
   * run. The mode is part of the scope, so of what the reference approves.
   */
  private removalScope(incident: CampaignIncident): RemovalPlan {
    if (!this.removalExecutor) {
      return undefined;
    }
    const anchors = anchorsOf(incident.summary);
    if (incident.reportCount === 0) {
      return { notOffered: 'no_reports' };
    }
    if (!maliciousOrConfirmed(incident.summary)) {
      return { notOffered: 'not_malicious' };
    }
    if (anchors.length === 0) {
      return { notOffered: 'no_anchor' };
    }
    const limits = {
      maxMailboxes: this.config.maxRemovalMailboxes,
      maxMessages: this.config.maxRemovalMessages,
    };
    const wave = this.senderWave(incident);
    if (wave) {
      return { scope: computeSenderWaveScope(incident.reach, limits, wave, this.liveRules) };
    }
    return { scope: computeLiveRemovalScope(incident.reach, limits, anchors, this.liveRules) };
  }

  /** Sender-wave eligibility for this incident, when it is on and the anchors support it */
  private senderWave(incident: CampaignIncident): ReturnType<typeof senderWaveOf> {
    if (!this.config.linkBySender || this.config.removal?.senderWave !== true) {
      return undefined;
    }
    return senderWaveOf(anchorsOf(incident.summary), this.liveRules, {
      confirmed: incident.summary.teamConfirmedBy !== undefined,
      maxSpanHours: this.linkWindowHours,
    });
  }

  /** Could a live removal be proposed for this incident (whether or not copies remain)? */
  private qualifiesForRemoval(incident: CampaignIncident): boolean {
    const plan = this.removalScope(incident);
    return plan !== undefined && 'scope' in plan;
  }

  /** This report's anchor, when it supplies a confirmed one (logged by fixed word only) */
  private anchorOf(input: CampaignReportInput): RemovalAnchor | undefined {
    const found = anchorFromReport(input.emailData, input.blastRadius);
    if ('rejected' in found) {
      logger.debug('No removal anchor from this report', { reason: found.rejected });
      return undefined;
    }
    return found.anchor;
  }

  // -------------------------------------------------------------------------
  // Trigger 1: employee reports
  // -------------------------------------------------------------------------

  /**
   * Called for every malicious report the campaign tracker counted, after
   * the reports have been sent. Opens the incident when the campaign has
   * just crossed the threshold, updates it afterwards. Never throws.
   */
  async handleCampaignReport(input: CampaignReportInput): Promise<CampaignResponseOutcome> {
    try {
      const signature = input.match.signature;
      // With linkBySender: this malicious report's campaign, under its sender
      const sender = await this.recordSighting(input);
      const existing = await this.store.getIncidentBySignature(signature);
      if (existing) {
        if (sender) {
          await this.store.linkWaveMembers(existing.id, sender, [signature]);
        }
        return await this.update(existing, input, sender ?? existing.summary.wave?.senderAddress);
      }
      if (this.config.linkBySender) {
        // A campaign already linked to a wave updates that incident, whatever
        // this report's own verdict or sender (it is not counted toward the
        // wave unless it qualified above)
        const member = await this.store.getIncidentByWaveMember(signature);
        if (member) {
          return await this.update(member, input, member.summary.wave?.senderAddress ?? sender);
        }
      }
      if (sender) {
        // Another subject from a sender whose wave already has an incident
        const linked = await this.store.findOpenWaveIncident(sender, this.linkSince());
        if (linked) {
          const added = await this.store.linkWaveMembers(linked.id, sender, [signature]);
          if (added > 0) {
            await this.store.appendAudit({
              incidentId: linked.id,
              event: 'campaign_linked',
              actor: PHISHY,
              detail: { basis: 'sender_address', campaigns: added },
            });
            emitCampaignResponseMetric('CampaignsLinkedBySender', added);
          }
          return await this.update(linked, input, sender, added > 0);
        }
      }
      if (input.match.shouldAlert) {
        return await this.open(input, undefined, sender);
      }
      const reach = this.reachBasis(input);
      if (reach) {
        return await this.open(input, reach, sender);
      }
      return sender ? await this.openWave(input, sender) : 'below_threshold';
    } catch (error) {
      if (error instanceof ResponseStoreUnavailableError) {
        // Migration 006 missing: exactly the campaign alert without campaign response
        if (input.match.shouldAlert) {
          await this.deps.legacyAlert(input.match);
        }
        return 'fallback';
      }
      logger.error('Campaign response failed', {
        error: error instanceof Error ? error.message : String(error),
      });
      return 'error';
    }
  }

  /**
   * The reach trigger: should this report open the incident before the
   * report-count threshold? Only for a malicious verdict (phishing, bec,
   * malware_delivery: not `suspicious`, never a failed analysis), with the
   * trigger on, and only on this report's own usable blast-radius lookup.
   * Safelist reporters never get here: the handler does not track them.
   */
  private reachBasis(input: CampaignReportInput): ReachBasis | undefined {
    const threshold = this.config.reachThreshold ?? 0;
    if (
      threshold <= 0 ||
      input.analysis.analysisFailed ||
      !MALICIOUS_VERDICTS.includes(input.risk.verdict as ThreatVerdict)
    ) {
      return undefined;
    }
    const reporters = input.campaign.uniqueRecipients ?? [];
    const recipients = countReach(input.blastRadius, reporters);
    if (recipients === undefined || recipients < threshold) {
      return undefined;
    }
    return {
      reports: input.match.detectionCount,
      reporters: Math.max(1, distinctCount(reporters)),
      recipients,
      threshold,
    };
  }

  // -------------------------------------------------------------------------
  // Sender waves (linkBySender, migration 007)
  // -------------------------------------------------------------------------

  /** Reports of one sender reported after this are linked */
  private linkSince(): Date {
    return new Date(this.now().getTime() - this.linkWindowHours * 3_600_000);
  }

  /**
   * The sender address a report is linked by: the anchor's From address
   * when the report has one (Exchange's stored value), otherwise the
   * claimed sender. Only for a malicious fused verdict, and never an
   * address on a safe domain. Hostile: compared as data only.
   */
  private waveSender(input: CampaignReportInput): string | undefined {
    if (
      !this.config.linkBySender ||
      input.analysis.analysisFailed ||
      !MALICIOUS_VERDICTS.includes(input.risk.verdict as ThreatVerdict)
    ) {
      return undefined;
    }
    const forwarded = input.emailData.forwardedHeaders ?? {};
    const address = (
      this.anchorOf(input)?.senderAddress ??
      input.blastRadius?.criteria?.senderAddress ??
      senderParts(forwarded['Original-From']).address
    )
      ?.trim()
      .toLowerCase();
    if (!address || !ADDRESS.test(address) || isSafeRecipient(address, this.deps.safeDomains)) {
      return undefined;
    }
    return address.slice(0, 320);
  }

  /** Record this report's campaign under its sender; the sender, or undefined when not linked */
  private async recordSighting(input: CampaignReportInput): Promise<string | undefined> {
    const sender = this.waveSender(input);
    if (!sender) {
      return undefined;
    }
    const anchor = this.reportAnchor(input);
    const reporter = this.reporterOf(input);
    // One report counted, by its own reporter, in the link window: never
    // the campaign's lifetime totals (a campaign is a subject, not a sender)
    const recorded = await this.store.recordWaveSighting({
      campaignSignature: input.match.signature,
      senderAddress: sender,
      subject: this.reportedSubject(input) || undefined,
      reports: 1,
      ...(reporter ? { reporter } : {}),
      ...(anchor ? { anchor } : {}),
      windowStart: this.linkSince(),
    });
    return recorded ? sender : undefined;
  }

  /** The address that made this report, lower case */
  private reporterOf(input: CampaignReportInput): string | undefined {
    const address = (input.reporter ?? input.blastRadius?.reporterAddress)?.trim().toLowerCase();
    return address && ADDRESS.test(address) ? address.slice(0, 320) : undefined;
  }

  /** The sender's campaigns, together, reach the campaign alert's threshold */
  private waveQualifies(members: WaveMember[]): boolean {
    const campaigns = new Set(members.map(member => member.campaignSignature)).size;
    const totals = waveTotals(members);
    return (
      campaigns >= 2 &&
      totals.reports >= WAVE_MIN_REPORTS &&
      totals.reporters.length >= WAVE_MIN_REPORTERS
    );
  }

  /**
   * Open one incident for the sender's wave when its campaigns together
   * cross the threshold. The campaigns are claimed first (one conditional
   * UPDATE), so two reports of the wave arriving at once open one incident:
   * the one that does not get this campaign's row waits briefly for the
   * other's incident and updates it.
   */
  private async openWave(
    input: CampaignReportInput,
    sender: string
  ): Promise<CampaignResponseOutcome> {
    const token = randomUUID();
    const claimed = await this.store.claimWave(sender, this.linkSince(), token);
    if (this.waveQualifies(claimed)) {
      return this.open(input, undefined, sender, true, { token, members: claimed });
    }
    await this.store.releaseWaveClaim(token);
    if (!claimed.some(member => member.campaignSignature === input.match.signature)) {
      const joined = await this.awaitWaveIncident(input.match.signature);
      if (joined) {
        return this.update(joined, input, sender);
      }
    }
    return 'below_threshold';
  }

  /** The incident another invocation is opening with this campaign in it, once it is linked */
  private async awaitWaveIncident(signature: string): Promise<CampaignIncident | undefined> {
    for (let attempt = 0; attempt < WAVE_CLAIM_WAIT_ATTEMPTS; attempt++) {
      await this.sleep(WAVE_CLAIM_WAIT_MS);
      const incident = await this.store.getIncidentByWaveMember(signature);
      if (incident) {
        return incident;
      }
    }
    return undefined;
  }

  /** What the incident email says about a wave of two or more campaigns */
  private waveSummary(
    sender: string,
    members: WaveMember[]
  ):
    | { wave: IncidentWave; reporters: string[]; reports: number; anchors: RemovalAnchor[] }
    | undefined {
    const campaigns = new Map<string, WaveMember>();
    for (const member of members) {
      campaigns.set(member.campaignSignature, member);
    }
    if (campaigns.size < 2) {
      return undefined;
    }
    const totals = waveTotals(members);
    const subjects = [...campaigns.values()]
      .map(member => member.subject)
      .filter((subject): subject is string => !!subject)
      .slice(0, MAX_WAVE_SUBJECTS);
    return {
      wave: {
        senderAddress: sender,
        campaigns: campaigns.size,
        subjects,
        reports: totals.reports,
        reporters: totals.reporters.length,
        windowHours: this.linkWindowHours,
      },
      reporters: totals.reporters,
      reports: totals.reports,
      anchors: members.flatMap(member => member.anchors ?? []),
    };
  }

  /**
   * Add the sender's whole wave to the reach: blast radius in sender-only
   * mode over the wave's window (the earliest known delivery or reported
   * copy minus the spread, to the latest plus the spread, at most a day),
   * so copies with subjects nobody reported are found too. Only once a
   * reported copy from that sender is confirmed (an anchor: the From
   * address Exchange stored), so a sender claimed only in a forward's text
   * never widens who the incident reaches. Returns the reach unchanged
   * without the lookup, or when it gives nothing usable.
   */
  private async withWaveReach(
    reach: IncidentReach,
    summary: IncidentSummary,
    sender: string,
    members: WaveMember[],
    input: CampaignReportInput
  ): Promise<IncidentReach> {
    if (!this.deps.senderWaveLookup || !input.blastRadiusEnabled) {
      return reach;
    }
    const spread = this.liveRules.sameMessageSpreadMinutes * 60_000;
    const points = anchorsOf(summary)
      .filter(anchor => anchor.senderAddress === sender)
      .map(anchor => Date.parse(anchor.receivedAt));
    if (points.length === 0) {
      return reach;
    }
    const delivered = Date.parse(firstDelivery(reach) ?? '');
    if (Number.isFinite(delivered)) {
      points.push(delivered);
    }
    const reported = members.flatMap(member => [
      member.firstReportAt.getTime(),
      member.lastReportAt.getTime(),
    ]);
    const known = points.filter(Number.isFinite);
    const now = this.now().getTime();
    if (known.length === 0) {
      return reach;
    }
    const earliest = Math.min(...known);
    const latest = Math.max(...known, ...reported);
    let to = Math.min(now, latest + spread);
    let from = earliest - spread;
    if (!Number.isFinite(from) || !Number.isFinite(to)) {
      return reach;
    }
    if (to - from > MAX_WAVE_LOOKUP_MS) {
      from = to - MAX_WAVE_LOOKUP_MS;
    }
    if (to < from) {
      to = from;
    }
    const report = await this.deps.senderWaveLookup(
      { senderAddress: sender, receivedFrom: new Date(from), receivedTo: new Date(to) },
      input.getRemainingMs?.()
    );
    logger.info('Sender-wave lookup finished', {
      status: report.status,
      recipients: report.totals?.recipients ?? 0,
      campaigns: new Set(members.map(member => member.campaignSignature)).size,
    });
    return report.status === 'complete' || report.status === 'partial'
      ? mergeReach(reach, report, true)
      : reach;
  }

  /** This report's confirmed anchor, marked with whether its verdict was malicious */
  private reportAnchor(input: CampaignReportInput): RemovalAnchor | undefined {
    const found = this.anchorOf(input);
    return found
      ? { ...found, malicious: MALICIOUS_VERDICTS.includes(input.risk.verdict as ThreatVerdict) }
      : undefined;
  }

  /** The subject this report names (the lookup's, the forwarded block's, or its own minus FW:) */
  private reportedSubject(input: CampaignReportInput): string {
    const forwarded = input.emailData.forwardedHeaders ?? {};
    return (
      input.blastRadius?.criteria?.subject ??
      forwarded['Original-Subject'] ??
      (input.emailData.subject ?? '').replace(FORWARD_PREFIX, '').trim()
    );
  }

  private summaryFrom(
    input: CampaignReportInput,
    previous?: IncidentSummary,
    wave?: { wave: IncidentWave; reporters: string[]; anchors?: RemovalAnchor[] },
    /** This report's own reporters, when not its campaign's (a linked campaign, a wave) */
    reportersOverride?: string[]
  ): IncidentSummary {
    const forwarded = input.emailData.forwardedHeaders ?? {};
    const sender = senderParts(forwarded['Original-From']);
    const criteria = input.blastRadius?.criteria;
    const subject = this.reportedSubject(input);
    const nowIso = this.now().toISOString();
    const reportAnchor = this.reportAnchor(input);
    // The wave's earlier reports (before the incident) kept their reported
    // copies on their campaign's row; this report's comes last
    const anchors = previous ? anchorsOf(previous) : [];
    for (const candidate of [...(wave?.anchors ?? []), ...(reportAnchor ? [reportAnchor] : [])]) {
      if (
        anchors.length < MAX_INCIDENT_ANCHORS &&
        !anchors.some(known => sameAnchor(known, candidate))
      ) {
        anchors.push(candidate);
      }
    }
    const anchor =
      previous?.removalAnchor ??
      [...anchors].sort((a, b) => Date.parse(a.receivedAt) - Date.parse(b.receivedAt))[0];
    const reporters = new Set(
      [
        ...(previous?.reporters ?? []),
        ...(reportersOverride ?? input.campaign.uniqueRecipients ?? []),
        ...(wave?.reporters ?? []),
      ].map(address => address.trim().toLowerCase())
    );
    // A malicious verdict, once the incident has one, is never downgraded by
    // a later report's (say a `suspicious` one): the strongest assessment so
    // far stands. A false positive closes the incident instead.
    const keepPrevious =
      previous !== undefined &&
      MALICIOUS_VERDICTS.includes(previous.verdict as ThreatVerdict) &&
      !MALICIOUS_VERDICTS.includes(input.risk.verdict as ThreatVerdict);
    const risk = keepPrevious
      ? {
          verdict: previous.verdict,
          riskScore: previous.riskScore,
          riskLevel: previous.riskLevel,
          confidence: previous.confidence,
          confidenceBasis: previous.confidenceBasis,
        }
      : input.risk;
    return {
      verdict: risk.verdict,
      riskScore: risk.riskScore,
      riskLevel: risk.riskLevel,
      ...(risk.confidence ? { confidence: risk.confidence } : {}),
      ...(risk.confidenceBasis ? { confidenceBasis: risk.confidenceBasis } : {}),
      reasons: [...(input.analysis.indicators ?? []), ...input.risk.reasons].slice(0, 5),
      ...(input.analysis.summary ? { lure: input.analysis.summary.slice(0, 1000) } : {}),
      ...(subject
        ? { subject: subject.slice(0, 300) }
        : previous?.subject
          ? { subject: previous.subject }
          : {}),
      ...((criteria?.senderAddress ?? sender.address ?? previous?.senderAddress)
        ? { senderAddress: criteria?.senderAddress ?? sender.address ?? previous?.senderAddress }
        : {}),
      ...((sender.name ?? previous?.senderName)
        ? { senderName: sender.name ?? previous?.senderName }
        : {}),
      firstReportAt:
        previous?.firstReportAt ??
        (input.campaign.firstSeenAt instanceof Date
          ? input.campaign.firstSeenAt.toISOString()
          : nowIso),
      lastReportAt: nowIso,
      reporters: [...reporters].slice(0, 200),
      ...((input.analysisId ?? previous?.analysisId)
        ? { analysisId: input.analysisId ?? previous?.analysisId }
        : {}),
      detectedBy: previous?.detectedBy.startsWith('fan-out scan')
        ? 'fan-out scan, then employee reports'
        : (previous?.detectedBy ?? 'employee reports (the campaign alert threshold)'),
      ...(previous?.openedOnReach ? { openedOnReach: previous.openedOnReach } : {}),
      // The first confirmed anchor is kept; a later report never replaces it
      ...(anchor ? { removalAnchor: anchor } : {}),
      // Every confirmed anchor, the store only adds to the list
      ...(anchors.length ? { removalAnchors: anchors } : {}),
      ...((wave?.wave ?? previous?.wave) ? { wave: wave?.wave ?? previous?.wave } : {}),
      ...(previous?.teamConfirmedBy ? { teamConfirmedBy: previous.teamConfirmedBy } : {}),
    };
  }

  private withDelivery(summary: IncidentSummary, reach: IncidentReach): IncidentSummary {
    const first = firstDelivery(reach);
    const earliest =
      first && summary.firstDeliveryAt
        ? Date.parse(first) < Date.parse(summary.firstDeliveryAt)
          ? first
          : summary.firstDeliveryAt
        : (first ?? summary.firstDeliveryAt);
    return earliest ? { ...summary, firstDeliveryAt: earliest } : summary;
  }

  /**
   * Open the incident. `onReach` is set when the reach trigger opened it
   * (before the report-count threshold); it is stored as `trigger_source =
   * 'reports'` (migration 006's CHECK allows only that and `fanout_scan`)
   * with the basis in the summary (`openedOnReach`, "Detected by") and the
   * audit row.
   */
  private async open(
    input: CampaignReportInput,
    onReach?: ReachBasis,
    sender?: string,
    byWave = false,
    claim?: { token: string; members: WaveMember[] }
  ): Promise<CampaignResponseOutcome> {
    // The sender's other campaigns in the window that no incident has yet,
    // claimed so that no other invocation opens a second incident for them:
    // they become part of this one
    let token = claim?.token;
    let members = claim?.members ?? [];
    if (sender && !claim) {
      token = randomUUID();
      members = await this.store.claimWave(sender, this.linkSince(), token);
      if (!members.some(member => member.campaignSignature === input.match.signature)) {
        // Another report holds this campaign's row: it is opening the wave
        const joined = await this.awaitWaveIncident(input.match.signature);
        if (joined) {
          await this.store.releaseWaveClaim(token);
          return this.update(joined, input, sender);
        }
      }
    }
    const wave = sender ? this.waveSummary(sender, members) : undefined;
    let reach = mergeReach(undefined, input.blastRadius, input.blastRadiusEnabled);
    // A wave counts its own reports and reporters, in the window; the
    // campaign's lifetime reporters belong to its own threshold only
    const base = this.summaryFrom(
      input,
      undefined,
      wave,
      byWave ? (wave?.reporters ?? []) : undefined
    );
    const detected = onReach
      ? { ...base, detectedBy: reachDetectedBy(onReach), openedOnReach: onReach }
      : byWave && wave
        ? {
            ...base,
            detectedBy: `employee reports from one sender address: ${wave.reports} report(s) from ${wave.reporters.length} people across ${wave.wave.campaigns} different subjects within ${this.linkWindowHours} hours (the report-count threshold, counted across the sender's campaigns)`,
          }
        : base;
    let summary = this.withDelivery(detected, reach);
    const reportCount = byWave
      ? (wave?.reports ?? input.match.detectionCount)
      : Math.max(input.match.detectionCount, wave?.reports ?? 0);
    const { incident, created } = await this.store.createIncident({
      campaignId: input.campaign.id,
      campaignSignature: input.match.signature,
      reference: this.newReference(),
      trigger: 'reports',
      summary,
      reach,
      reportCount,
    });
    if (!created) {
      // Another report opened it a moment ago (either trigger): join it,
      // with the campaigns this one claimed
      if (sender && token) {
        await this.store.linkWaveMembers(incident.id, sender, [
          ...new Set([input.match.signature, ...members.map(member => member.campaignSignature)]),
        ]);
        await this.store.releaseWaveClaim(token);
      }
      return this.update(incident, input, sender);
    }
    if (sender) {
      const signatures = [
        ...new Set([input.match.signature, ...members.map(member => member.campaignSignature)]),
      ];
      const linked = await this.store.linkWaveMembers(incident.id, sender, signatures);
      if (wave && linked > 1) {
        await this.store.appendAudit({
          incidentId: incident.id,
          event: 'campaign_linked',
          actor: PHISHY,
          detail: { basis: 'sender_address', campaigns: linked - 1 },
        });
        emitCampaignResponseMetric('CampaignsLinkedBySender', linked - 1);
      }
      if (wave) {
        reach = await this.withWaveReach(reach, summary, sender, members, input);
        summary = this.withDelivery(summary, reach);
        await this.store.updateIncident(incident.id, { reach, summary });
        incident.reach = reach;
        incident.summary = summary;
      }
    }
    await this.store.appendAudit({
      incidentId: incident.id,
      event: 'incident_opened',
      actor: PHISHY,
      detail: {
        trigger: 'reports',
        basis: onReach ? 'reach' : byWave ? 'sender_wave' : 'report_count',
        ...(wave ? { waveCampaigns: wave.wave.campaigns } : {}),
        reports: incident.reportCount,
        recipients: reach.totals.recipients,
        ...(onReach
          ? {
              reporters: onReach.reporters,
              reachRecipients: onReach.recipients,
              reachThreshold: onReach.threshold,
            }
          : {}),
      },
    });
    emitCampaignResponseMetric('CampaignIncidentsOpened', 1, {
      Trigger: onReach ? 'reach' : byWave ? 'sender_wave' : 'reports',
    });
    logger.info('Campaign incident opened', {
      incidentId: incident.id,
      basis: onReach ? 'reach' : byWave ? 'sender_wave' : 'report_count',
      reports: incident.reportCount,
      recipients: reach.totals.recipients,
      reachStatus: reach.status,
    });

    const replyLine = reporterReplyLine(input.reporterReply);
    await this.respond(incident, {
      done: replyLine ? [replyLine] : [],
      forceApprove: false,
      getRemainingMs: input.getRemainingMs,
    });
    // `alert_sent_at` means the campaign crossed the report-count threshold
    // and was handled. An incident opened on reach (or on a sender wave) has
    // not crossed it, so it is marked later, by the report that does
    if (input.campaign.id && !onReach && !byWave) {
      await this.deps.markCampaignAlerted(input.campaign.id);
    }
    return 'opened';
  }

  private async update(
    stored: CampaignIncident,
    input: CampaignReportInput,
    sender?: string,
    linkedNow = false
  ): Promise<CampaignResponseOutcome> {
    // A report of a campaign linked by sender counts through the wave's
    // totals; its own campaign's count is not the incident's
    const members = sender ? await this.store.waveOf(stored.id) : [];
    const wave = sender ? this.waveSummary(sender, members) : undefined;
    const own = input.match.signature === stored.campaignSignature;
    const reportCount = Math.max(
      stored.reportCount,
      own ? input.match.detectionCount : 0,
      wave?.reports ?? 0
    );
    if (stored.status !== 'open') {
      await this.store.updateIncident(stored.id, { reportCount });
      return 'incident_closed';
    }
    let reach = mergeReach(stored.reach, input.blastRadius, input.blastRadiusEnabled);
    // A linked campaign's lifetime reporters are not this incident's: only
    // this report's own reporter (and the wave's) are added
    const reporter = this.reporterOf(input);
    let summary = this.withDelivery(
      this.summaryFrom(input, stored.summary, wave, own ? undefined : reporter ? [reporter] : []),
      reach
    );
    const senderAnchors = (incidentSummary: IncidentSummary): number =>
      anchorsOf(incidentSummary).filter(anchor => anchor.senderAddress === sender).length;
    if (sender && wave && (linkedNow || senderAnchors(summary) > senderAnchors(stored.summary))) {
      // A new subject joined the wave, or another reported copy from the
      // sender was confirmed (a first one, or a wider window): look at the
      // sender's whole window again
      reach = await this.withWaveReach(reach, summary, sender, members, input);
      summary = this.withDelivery(summary, reach);
    }
    await this.store.updateIncident(stored.id, { reach, summary, reportCount });
    // The store keeps the first anchor and confirmation written, and only
    // adds to the anchor list (another report, or a "confirmed phishing"
    // reply, may have changed them since this report read the incident):
    // plan from what is stored, never ours
    const fresh = await this.store.getIncident(stored.id);
    const kept = fresh?.summary.removalAnchor;
    if (kept) {
      summary.removalAnchor = kept;
    } else {
      delete summary.removalAnchor;
    }
    if (fresh?.summary.removalAnchors?.length) {
      summary.removalAnchors = fresh.summary.removalAnchors;
    } else {
      delete summary.removalAnchors;
    }
    if (fresh?.summary.teamConfirmedBy) {
      summary.teamConfirmedBy = fresh.summary.teamConfirmedBy;
    }
    const incident: CampaignIncident = { ...stored, reach, summary, reportCount };
    // This report made the incident qualify for removal (its anchor, or its
    // malicious verdict): a removal can be proposed for the first time
    const qualified = this.qualifiesForRemoval(incident) && !this.qualifiesForRemoval(stored);
    // Two people's reported copies from one sender with different subjects
    // are now confirmed: the removal can cover the sender's whole wave
    const waveQualified =
      !qualified && this.senderWave(incident) !== undefined && !this.senderWave(stored);
    const moreAnchors =
      !qualified && !waveQualified && anchorsOf(summary).length > anchorsOf(stored.summary).length;
    if (stored.summary.openedOnReach && input.match.shouldAlert && input.campaign.id) {
      // The reach-opened incident has now crossed the report-count threshold
      // too: record it as the report-count trigger would have
      await this.deps.markCampaignAlerted(input.campaign.id);
    }
    // The report that brings the second reporter releases `auto` actions
    // held for approval until now
    const released =
      this.autoConfigured(incident) && this.autoHeld(stored) && !this.autoHeld(incident);

    const expired = await this.expire(incident);
    const changes: string[] = [];
    if (reportCount > incident.notifiedReportCount) {
      changes.push(
        `${reportCount - incident.notifiedReportCount} new report(s) since the last email (${reportCount} in all).`
      );
    }
    if (reach.totals.recipients > incident.notifiedRecipientCount) {
      changes.push(
        `Blast radius now ${reach.totals.recipients} recipient(s) (was ${incident.notifiedRecipientCount}).`
      );
    }
    if (expired.length > 0) {
      changes.push(`${expired.length} proposed action(s) expired without approval.`);
    }
    if (released) {
      changes.push(
        'A second person has reported it, so actions set to send automatically are no longer held for approval.'
      );
    }
    if (qualified) {
      changes.push(
        'This incident now qualifies for removal of the remaining copies, so a removal is proposed below.'
      );
    }
    if (linkedNow && wave) {
      changes.push(
        `A report with another subject from the same sender was linked to this incident (${wave.wave.campaigns} different subjects from that sender so far).`
      );
    }
    if (waveQualified) {
      changes.push(
        "Reported copies with different subjects from the same sender are now confirmed in two people's mailboxes, so the removal below covers every email from that sender in the wave's window, whatever its subject."
      );
    }
    if (moreAnchors) {
      changes.push(
        "Another reported copy was confirmed in a reporter's own mailbox, so the removal below also covers the copies that match it."
      );
    }
    if (changes.length === 0) {
      return 'unchanged';
    }

    const intervalMs = this.config.updateIntervalMinutes * 60_000;
    // An incident whose first email has not gone yet (a report racing the one
    // that opened it) counts from its creation, so it is not emailed twice
    const last = (incident.lastUpdateSentAt ?? incident.createdAt).getTime();
    if (!released && !qualified && !waveQualified && this.now().getTime() - last < intervalMs) {
      // Folded into the next update; proposals are not changed without one.
      // A release is never deferred: it is decided on this transition only.
      // Nor is qualifying for removal: it happens once per incident, and the
      // removal it allows should not wait out the interval
      return 'update_deferred';
    }

    await this.respond(incident, {
      done: [],
      changes,
      forceApprove: incident.trigger === 'fanout_scan' && incident.reportCount === 0,
      releaseHeld: released,
      getRemainingMs: input.getRemainingMs,
    });
    return 'updated';
  }

  // -------------------------------------------------------------------------
  // Trigger 2: the behaviour-based fan-out scan
  // -------------------------------------------------------------------------

  /**
   * Open an incident for an alert raised before anyone reported the message
   * (a campaign with zero reports). For the scheduled fan-out scan to call.
   * Nothing is sent to employees without a security-team approval on this
   * path, whatever `employeeWarning` says: there is no model verdict yet.
   * Reports of the same message later join the incident (same campaign
   * signature) and update it.
   *
   * When the incident already exists (opened by reports, or by an earlier
   * sighting of the same wave) the scan's reach is merged into it; if its
   * opening email never went out that email is sent now, otherwise the
   * caller's `changes` become a threaded update (also `approve` only). The
   * scheduled job calls this only for a new or materially grown wave, so
   * those updates are already rate-limited by its dedupe; the report-side
   * `updateIntervalMinutes` does not apply to them.
   *
   * Never throws; undefined when the response tables are missing or the
   * incident could not be opened. `email` says what the security team was
   * sent, so the caller can fall back to its own alert when nothing went.
   */
  async openIncidentFromFanoutAlert(
    input: FanoutIncidentInput
  ): Promise<FanoutIncidentOutcome | undefined> {
    try {
      const signature =
        input.campaignSignature ??
        computeCampaignSignature(this.deps.safeDomains[0] ?? 'unknown', input.subject);
      const reach = mergeReach(undefined, input.reach, input.reach !== undefined);
      const score = Math.max(0, Math.min(100, Math.round(input.riskScore ?? 50)));
      const sender = senderParts(
        input.senderName ? `${input.senderName} <${input.senderAddress}>` : input.senderAddress
      );
      const summary: IncidentSummary = this.withDelivery(
        {
          verdict: 'suspicious',
          riskScore: score,
          riskLevel: levelFor(score),
          confidenceBasis: 'unassessed',
          reasons: input.reasons.slice(0, 5),
          subject: input.subject.slice(0, 300),
          ...(sender.address ? { senderAddress: sender.address } : {}),
          ...(sender.name ? { senderName: sender.name } : {}),
          ...(input.firstDeliveryAt ? { firstDeliveryAt: input.firstDeliveryAt } : {}),
          detectedBy: 'fan-out scan (no reports yet)',
        },
        reach
      );
      const { incident, created } = await this.store.createIncident({
        campaignSignature: signature,
        reference: this.newReference(),
        trigger: 'fanout_scan',
        summary,
        reach,
        reportCount: 0,
      });
      const ids = { incidentId: incident.id, reference: incident.reference };
      // With linkBySender, the scan's wave is recorded under its sender, so a
      // report of the same sender with another subject joins this incident.
      // No reports are counted: the scan is not a report
      const waveSender = sender.address?.toLowerCase();
      if (
        this.config.linkBySender &&
        waveSender &&
        !isSafeRecipient(waveSender, this.deps.safeDomains) &&
        (await this.store.recordWaveSighting({
          campaignSignature: signature,
          senderAddress: waveSender,
          subject: input.subject.slice(0, 300),
          reports: 0,
          windowStart: this.linkSince(),
        }))
      ) {
        await this.store.linkWaveMembers(incident.id, waveSender, [signature]);
      }
      if (!created) {
        return { ...ids, created: false, email: await this.fanoutSighting(incident, input) };
      }
      await this.store.appendAudit({
        incidentId: incident.id,
        event: 'incident_opened',
        actor: PHISHY,
        detail: { trigger: 'fanout_scan', recipients: reach.totals.recipients },
      });
      emitCampaignResponseMetric('CampaignIncidentsOpened', 1, { Trigger: 'fanout_scan' });
      const sent = await this.respond(incident, { done: [], forceApprove: true });
      return { ...ids, created: true, email: sent ? 'opened' : 'not_sent' };
    } catch (error) {
      if (error instanceof ResponseStoreUnavailableError) {
        logger.warn(
          `Fan-out scan could not open a campaign-response incident: its tables are missing. Apply migrations/${RESPONSE_MIGRATION}; the scan sends its plain alert instead`
        );
        return undefined;
      }
      logger.error('Could not open an incident from the fan-out alert', {
        error: error instanceof Error ? error.message : String(error),
      });
      return undefined;
    }
  }

  /**
   * The scan saw a wave whose incident already exists: merge its reach and
   * tell the security team in the incident's own thread. Everything stays
   * `approve`: a scan sighting never sends anything to employees by itself.
   */
  private async fanoutSighting(
    stored: CampaignIncident,
    input: FanoutIncidentInput
  ): Promise<FanoutIncidentOutcome['email']> {
    const reach = mergeReach(stored.reach, input.reach, input.reach !== undefined);
    if (stored.status !== 'open') {
      await this.store.updateIncident(stored.id, { reach });
      return 'closed';
    }
    const summary = this.withDelivery(stored.summary, reach);
    await this.store.updateIncident(stored.id, { reach, summary });
    const incident: CampaignIncident = { ...stored, reach, summary };
    if (!stored.lastUpdateSentAt) {
      // The opening email never went out (it failed): send it now
      const sent = await this.respond(incident, { done: [], forceApprove: true });
      return sent ? 'opened' : 'not_sent';
    }
    if (!input.changes || input.changes.length === 0) {
      return 'unchanged';
    }
    const expired = await this.expire(incident);
    const changes = [
      ...input.changes,
      ...(expired.length > 0
        ? [`${expired.length} proposed action(s) expired without approval.`]
        : []),
    ];
    const sent = await this.respond(incident, { done: [], changes, forceApprove: true });
    return sent ? 'updated' : 'not_sent';
  }

  // -------------------------------------------------------------------------
  // Planning, the incident email, auto actions
  // -------------------------------------------------------------------------

  private async expire(incident: CampaignIncident): Promise<ResponseAction[]> {
    const expired = await this.store.expireDue(incident.id);
    for (const action of expired) {
      await this.store.appendAudit({
        incidentId: incident.id,
        actionId: action.id,
        event: 'action_expired',
        actor: PHISHY,
        detail: { type: action.type, expiresAt: action.expiresAt.toISOString() },
      });
      emitCampaignResponseMetric('ResponseActionsExpired', 1, { ActionType: action.type });
    }
    return expired;
  }

  /** Something this incident could send would run without an approval, but for the hold */
  private autoConfigured(incident: CampaignIncident): boolean {
    const modes = this.modes(incident, false, false);
    return modes.targeted === 'auto' || modes.distribution === 'auto';
  }

  /**
   * `auto` actions wait for an approval until the campaign has reports from
   * at least two different people (a reach-triggered incident can open on
   * one report from one person).
   */
  private autoHeld(incident: CampaignIncident): boolean {
    return distinctCount(this.reportersOf(incident)) < AUTO_MIN_REPORTERS;
  }

  private modes(
    incident: CampaignIncident,
    forceApprove: boolean,
    applyHold = true
  ): {
    targeted: 'off' | 'approve' | 'auto';
    distribution: 'off' | 'approve' | 'auto';
    notes: string[];
  } {
    const notes: string[] = [];
    const audience = this.config.audience;
    let targeted: 'off' | 'approve' | 'auto' =
      audience === 'distribution' ? 'off' : this.config.employeeWarning;
    let distribution: 'off' | 'approve' | 'auto' =
      audience === 'recipients' ? 'off' : this.config.distributionWarning;
    if (distribution !== 'off' && !this.deps.distributionList) {
      notes.push(
        'No distribution list is configured (PHISHY_CAMPAIGN_ALERTS_DISTRIBUTION), so no broadcast was sent or proposed.'
      );
      distribution = 'off';
    }
    if (targeted !== 'off' && incident.reach.status === 'not_enabled') {
      notes.push(
        'No targeted warning is possible: blast radius is not enabled, so Phishy does not know who received it.'
      );
      targeted = 'off';
    }
    const held = applyHold && !forceApprove && this.autoHeld(incident);
    if (held && incident.reportCount > 0 && (targeted === 'auto' || distribution === 'auto')) {
      const parts = [
        ...(targeted === 'auto' ? ['the targeted warning'] : []),
        ...(distribution === 'auto' ? ['the warning to the distribution list'] : []),
      ];
      const what = parts.join(' and ');
      const [is, it] = parts.length > 1 ? ['are', 'they go'] : ['is', 'it goes'];
      notes.push(
        `${what.charAt(0).toUpperCase()}${what.slice(1)} ${is} set to send automatically, but waiting for your approval because only one person has reported it so far. ${it.charAt(0).toUpperCase()}${it.slice(1)} ahead automatically when a second person reports it, or when you approve.`
      );
    }
    if (forceApprove || held) {
      // The fan-out scan's mechanism: proposed for approval, never sent unasked
      targeted = targeted === 'auto' ? 'approve' : targeted;
      distribution = distribution === 'auto' ? 'approve' : distribution;
    }
    return { targeted, distribution, notes };
  }

  private async propose(
    incident: CampaignIncident,
    type: ResponseActionType,
    scope: ActionScope,
    authorization: ActionAuthorization,
    existing: ResponseAction[]
  ): Promise<ResponseAction | undefined> {
    const hash = scopeHash(scope);
    if (authorization === 'approve') {
      const same = existing.find(
        a =>
          a.type === type &&
          a.status === 'proposed' &&
          a.scopeHash === hash &&
          a.expiresAt > this.now()
      );
      if (same) {
        return same; // nothing changed: keep its reference
      }
      if (
        type === 'remove_messages' &&
        existing.some(a => a.type === type && removalFinished(a) && a.scopeHash === hash)
      ) {
        return undefined; // that exact scope was already fully carried out
      }
      for (const cancelled of await this.store.cancelProposed(incident.id, type)) {
        await this.store.appendAudit({
          incidentId: incident.id,
          actionId: cancelled.id,
          event: 'action_cancelled',
          actor: PHISHY,
          detail: { reason: 'superseded' },
        });
      }
    }
    const action = await this.store.createAction({
      incidentId: incident.id,
      reference: this.newReference(),
      type,
      authorization,
      scope,
      scopeHash: hash,
      expiresAt: new Date(this.now().getTime() + this.config.approvalTtlHours * 3_600_000),
    });
    await this.store.appendAudit({
      incidentId: incident.id,
      actionId: action.id,
      event: 'action_proposed',
      actor: PHISHY,
      detail: { type, authorization, scopeHash: hash, ...this.scopeCounts(scope) },
    });
    emitCampaignResponseMetric('ResponseActionsProposed', 1, { ActionType: type });
    return action;
  }

  private scopeCounts(scope: ActionScope): Record<string, number | boolean> {
    return scope.kind === 'send_warning'
      ? { recipients: scope.recipients.length, distribution: scope.distribution }
      : { mailboxes: scope.mailboxes.length, messages: scope.messageCount };
  }

  private warningScope(
    incident: CampaignIncident,
    actions: ResponseAction[],
    targeted: boolean,
    distribution: boolean,
    extraContacted: Set<string> = new Set()
  ): WarningScope {
    const contacted = contactedBy(actions);
    for (const address of extraContacted) {
      contacted.add(address);
    }
    return computeWarningScope({
      reach: incident.reach,
      reporters:
        incident.trigger === 'fanout_scan' && incident.reportCount === 0
          ? []
          : this.reportersOf(incident),
      safeDomains: this.deps.safeDomains,
      alreadyContacted: contacted,
      remaining: this.config.maxWarningsPerCampaign - contacted.size,
      targeted,
      distribution: distribution && !distributionDone(actions),
    });
  }

  private reportersOf(incident: CampaignIncident): string[] {
    return incident.summary.reporters ?? [];
  }

  /**
   * Work out the actions for the incident's current state, send the incident
   * email (or the threaded update), then run whatever `auto` allows.
   */
  private async respond(
    incident: CampaignIncident,
    options: {
      done: string[];
      changes?: string[];
      forceApprove: boolean;
      /** The second reporter arrived: warnings held for approval give way to `auto` */
      releaseHeld?: boolean;
      getRemainingMs?: () => number | undefined;
    }
  ): Promise<boolean> {
    const modes = this.modes(incident, options.forceApprove);
    if (options.releaseHeld) {
      // The held proposals are replaced by what runs now (and by a fresh
      // proposal for anything still set to approve), so no reference the
      // team holds can send the same warning a second time
      for (const cancelled of await this.store.cancelProposed(incident.id, 'send_warning')) {
        await this.store.appendAudit({
          incidentId: incident.id,
          actionId: cancelled.id,
          event: 'action_cancelled',
          actor: PHISHY,
          detail: { reason: 'released_to_auto' },
        });
      }
    }
    const actions = await this.store.listActions(incident.id);
    const done = [...options.done, ...this.history(incident, actions)];
    const notes = [...modes.notes];

    // Auto parts first (computed now, executed after the email has gone)
    let auto: ResponseAction | undefined;
    const autoScope = this.warningScope(
      incident,
      actions,
      modes.targeted === 'auto',
      modes.distribution === 'auto'
    );
    if (!isEmptyScope(autoScope)) {
      const created = await this.propose(incident, 'send_warning', autoScope, 'auto', actions);
      // Only the invocation whose conditional UPDATE moved it to `approved`
      // runs it. Undefined means another invocation got there first (it
      // cancelled or approved this proposal): this one sends nothing
      auto = created ? await this.store.markAutoApproved(created.id) : undefined;
      if (auto) {
        done.push(this.autoLine(autoScope));
      } else if (created) {
        logger.info('Automatic warning not run: another invocation handled it', {
          incidentId: incident.id,
          actionId: created.id,
        });
      }
    }

    // Approval parts
    const autoContacted = new Set(autoScope.recipients.map(r => r.address));
    const approveScope = this.warningScope(
      incident,
      actions,
      modes.targeted === 'approve',
      modes.distribution === 'approve' && !autoScope.distribution,
      autoContacted
    );
    if (!isEmptyScope(approveScope)) {
      await this.propose(incident, 'send_warning', approveScope, 'approve', actions);
    } else if (
      modes.targeted !== 'off' &&
      autoScope.recipients.length === 0 &&
      incident.reach.recipients.length === 0
    ) {
      notes.push(
        'No targeted warning was proposed: the blast-radius lookup has not found any recipient yet.'
      );
    }

    const removal = this.removalScope(incident);
    let removalNotOffered: LiveUnavailableReason | undefined;
    if (removal && 'scope' in removal) {
      if (!isEmptyScope(removal.scope)) {
        await this.propose(incident, 'remove_messages', removal.scope, 'approve', actions);
      }
    } else {
      removalNotOffered = removal?.notOffered;
      // A removal still proposed from before (an earlier version's dry run,
      // or a deployment no longer live) can no longer be approved: withdraw it
      await this.withdrawRemovals(incident, 'removal_not_live');
    }

    const current = await this.store.listActions(incident.id);
    const proposed = current.filter(a => a.status === 'proposed' && a.authorization === 'approve');
    if (proposed.length > 0) {
      done.push(
        this.deps.commandsEnabled
          ? 'The proposed actions below are waiting for your approval.'
          : 'Actions are proposed below, but approvals cannot be received while the command channel is off.'
      );
    }

    const idleReason =
      proposed.length === 0 ? this.idleReason(incident, current, modes) : undefined;

    const sent = await this.sendIncidentEmail(incident, {
      proposed,
      done,
      notes,
      changes: options.changes,
      ...(idleReason ? { idleReason } : {}),
      ...(removalNotOffered ? { removalNotOffered } : {}),
    });

    if (auto?.scope.kind === 'send_warning') {
      await this.runWarning(incident, auto, auto.scope, options.getRemainingMs);
    }
    return sent;
  }

  /** Cancel the incident's proposed removals that could only run as a dry run */
  private async withdrawRemovals(incident: CampaignIncident, reason: string): Promise<number> {
    const cancelled = await this.store.cancelProposed(incident.id, 'remove_messages');
    for (const action of cancelled) {
      await this.store.appendAudit({
        incidentId: incident.id,
        actionId: action.id,
        event: 'action_cancelled',
        actor: PHISHY,
        detail: { reason },
      });
    }
    return cancelled.length;
  }

  private autoLine(scope: WarningScope): string {
    const parts: string[] = [];
    if (scope.recipients.length) {
      parts.push(`the warning to ${scope.recipients.length} recipient(s)`);
    }
    if (scope.distribution) {
      parts.push('the warning to the distribution list');
    }
    return `Sending ${parts.join(', ')} now (set to send automatically).`;
  }

  /** " at <time>" for when an action ran (or was approved), or nothing */
  private actionAt(action: ResponseAction): string {
    const when = action.executedAt ?? action.approvedAt;
    const shown = when ? displayTime(when.toISOString(), this.config.timeZone) : undefined;
    return shown ? ` at ${shown}` : '';
  }

  /** Who approved an action, or that it was automatic */
  private actionBy(action: ResponseAction): string {
    return action.approvedBy && action.approvedBy !== 'auto'
      ? `approved by ${action.approvedBy}`
      : 'sent automatically';
  }

  /**
   * Why there is nobody to warn, from the incident's real reach: the same
   * scope computation a proposal uses, plus who among the recipients
   * reported it. Undefined when someone could be warned after all.
   */
  private nobodyToWarn(incident: CampaignIncident, actions: ResponseAction[]): string | undefined {
    const reach = incident.reach;
    if (reach.status === 'not_enabled') {
      return 'blast radius is not enabled, so Phishy does not know who received it';
    }
    const scope = this.warningScope(incident, actions, true, false);
    if (scope.recipients.length > 0) {
      return undefined;
    }
    const reporters = new Set(
      (incident.trigger === 'fanout_scan' && incident.reportCount === 0
        ? []
        : this.reportersOf(incident)
      ).map(address => address.trim().toLowerCase())
    );
    const listed = new Map<string, (typeof reach.recipients)[number]>();
    for (const recipient of reach.recipients) {
      listed.set(recipient.address.trim().toLowerCase(), recipient);
    }
    let reporterCopies = 0;
    let reporterNoCopy = 0;
    for (const [address, recipient] of listed) {
      if (reporters.has(address)) {
        if (recipient.mailbox === 'not_delivered' || recipient.mailbox === 'not_found') {
          reporterNoCopy += 1;
        } else {
          reporterCopies += 1;
        }
      }
    }
    const s = scope.skipped;
    const notDelivered = s.notDelivered + reporterNoCopy;
    const known = listed.size + s.unlisted;
    if (known === 0) {
      return 'the blast-radius lookup has not found anyone who received it';
    }
    const others = notDelivered + s.unsafeAddress + s.alreadyContacted + s.overCap + s.unlisted;
    if (reporterCopies > 0 && others === 0) {
      return reporterCopies === 1
        ? 'the only mailbox that has it belongs to the person who reported it'
        : 'the only mailboxes that have it belong to people who reported it';
    }
    if (reporterCopies === 0 && notDelivered === known) {
      return 'no copy was delivered to a mailbox (blocked, quarantined or not found)';
    }
    const clause = (count: number, one: string, many: string): string =>
      count ? `${count} ${count === 1 ? one : many}` : '';
    const clauses = [
      clause(reporterCopies, 'reported it themselves', 'reported it themselves'),
      clause(
        notDelivered,
        'did not get a copy in their mailbox',
        'did not get a copy in their mailbox'
      ),
      clause(s.unsafeAddress, 'is not on a safe domain', 'are not on a safe domain'),
      clause(
        s.alreadyContacted,
        'was already emailed for this campaign',
        'were already emailed for this campaign'
      ),
      clause(
        s.overCap,
        `is over the per-campaign cap of ${this.config.maxWarningsPerCampaign}`,
        `are over the per-campaign cap of ${this.config.maxWarningsPerCampaign}`
      ),
      clause(s.unlisted, 'has no known address', 'have no known address'),
    ].filter(Boolean);
    return `of the ${known} recipient(s) Phishy knows about, ${clauses.join(', ')}`;
  }

  /** Who a warning reached, in words: "3 people", "the distribution list", both, or nothing */
  private warnedWho(people: number, distribution: boolean): string | undefined {
    const who = people > 0 ? `${people} ${people === 1 ? 'person' : 'people'}` : '';
    if (who && distribution) {
      return `${who} and the distribution list`;
    }
    return who || (distribution ? 'the distribution list' : undefined);
  }

  /**
   * Why a warning that ran reached nobody, from its result and scope: its
   * failures, or that it named nobody (the reason from the current reach),
   * or that the people it named could no longer be emailed when it ran.
   */
  private whyNobodyWarned(
    incident: CampaignIncident,
    actions: ResponseAction[],
    action: ResponseAction
  ): string {
    const r = action.result ?? { executor: '', dryRun: false, summary: [] };
    const named = action.scope.kind === 'send_warning' ? action.scope.recipients.length : 0;
    const problems = [
      r.failed ? `${r.failed} email(s) failed` : '',
      r.notSentForTime ? `${r.notSentForTime} were not sent before time ran out` : '',
    ].filter(Boolean);
    if (problems.length) {
      return problems.join(' and ');
    }
    if (named === 0) {
      return this.nobodyToWarn(incident, actions) ?? 'the approved warning named nobody to email';
    }
    return `none of the ${named} recipient(s) it named could still be emailed when it ran (already contacted, no longer on a safe domain, or over the cap)`;
  }

  /** "The warning approved by x at t" or "The automatic warning at t" */
  private warningName(action: ResponseAction): string {
    return action.approvedBy && action.approvedBy !== 'auto'
      ? `The warning approved by ${action.approvedBy}${this.actionAt(action)}`
      : `The automatic warning${this.actionAt(action)}`;
  }

  /**
   * Why nothing is waiting for approval, in one plain sentence, from the
   * actions' real state: the latest warning that was approved or sent (and
   * what it reached), or why no warning can be proposed.
   */
  private idleReason(
    incident: CampaignIncident,
    actions: ResponseAction[],
    modes: { targeted: 'off' | 'approve' | 'auto'; distribution: 'off' | 'approve' | 'auto' }
  ): string {
    const latest = [...actions]
      .reverse()
      .find(
        a =>
          a.type === 'send_warning' &&
          (a.status === 'approved' || a.status === 'completed' || a.status === 'failed')
      );
    if (latest) {
      const auto = !latest.approvedBy || latest.approvedBy === 'auto';
      const at = this.actionAt(latest);
      if (latest.status === 'approved') {
        const scope = latest.scope.kind === 'send_warning' ? latest.scope : undefined;
        const who = this.warnedWho(scope?.recipients.length ?? 0, scope?.distribution ?? false);
        const to = who ? ` to ${who}` : '';
        return auto
          ? `The warning is set to send automatically and is being sent now${to}.`
          : `The warning was already approved by ${latest.approvedBy}${at} and is being sent now${to}.`;
      }
      if (latest.status === 'failed') {
        return `${this.warningName(latest)} could not be sent (see the logs), and there is no new warning to propose.`;
      }
      const r = latest.result;
      const who = this.warnedWho(r?.warned?.length ?? 0, r?.distributionSent ?? false);
      if (who) {
        return auto
          ? `The warning was already sent automatically${at} to ${who}.`
          : `The warning was already approved by ${latest.approvedBy}${at} and sent to ${who}.`;
      }
      return auto
        ? `The automatic warning${at} had nobody to warn: ${this.whyNobodyWarned(incident, actions, latest)}.`
        : `The warning was already approved by ${latest.approvedBy}${at}, but there was nobody to warn: ${this.whyNobodyWarned(incident, actions, latest)}.`;
    }
    if (modes.targeted === 'off' && modes.distribution === 'off') {
      const targetedOff =
        this.config.audience === 'distribution' || this.config.employeeWarning === 'off';
      const listOff =
        this.config.audience === 'recipients' || this.config.distributionWarning === 'off';
      if (targetedOff && listOff) {
        return 'No warning can be proposed: warnings are turned off in the configuration.';
      }
      const reasons = [
        targetedOff
          ? 'targeted warnings are turned off'
          : 'blast radius is not enabled, so Phishy does not know who received it',
        listOff
          ? 'the distribution-list warning is turned off'
          : 'no distribution list is configured',
      ];
      return `No warning can be proposed: ${reasons.join(', and ')}.`;
    }
    const why = this.nobodyToWarn(incident, actions);
    return why
      ? `No warning can be proposed: there is nobody to warn (0 recipients), because ${why}.`
      : 'No warning is proposed right now.';
  }

  /** What earlier actions did, one line each */
  private history(incident: CampaignIncident, actions: ResponseAction[]): string[] {
    const lines: string[] = [];
    for (const action of actions) {
      if (!action.result) {
        continue;
      }
      const by = this.actionBy(action);
      const at = this.actionAt(action);
      if (action.type === 'send_warning') {
        // A stored `thanked` list (an earlier version's thank-you note) is
        // still read for who was contacted, but not described here
        const r = action.result;
        const people = r.warned?.length ?? 0;
        const failed = r.failed ? ` ${r.failed} email(s) failed.` : '';
        if (people > 0) {
          lines.push(
            `Warned ${people} recipient(s)${r.distributionSent ? ' and the distribution list' : ''} (${by}${at}).${failed}`
          );
        } else if (r.distributionSent) {
          lines.push(`Warned the distribution list (${by}${at}).${failed}`);
        } else {
          lines.push(
            `${this.warningName(action)} reached nobody: ${this.whyNobodyWarned(incident, actions, action)}.`
          );
        }
      } else if (!action.result.dryRun) {
        const r = action.result;
        const messages = (r.removed ?? []).reduce((n, m) => n + m.messages, 0);
        lines.push(
          `Removed ${messages} message(s) from ${r.removed?.length ?? 0} mailbox(es), moved to Deleted Items (${by}${at}); sent ${r.notified?.length ?? 0} removal notice(s).${r.noticesFailed ? ` ${r.noticesFailed} notice(s) failed.` : ''}`
        );
      } else {
        const counts = action.result.wouldRemove;
        // A result stored by an earlier version has no `toMove`: its
        // `messages` counted copies already in Deleted Items too
        lines.push(
          counts?.toMove !== undefined
            ? `Ran the removal dry run (${by}${at}): it would move ${counts.toMove} copy(ies) in ${counts.toMoveMailboxes ?? 0} mailbox(es) to Deleted Items; ${counts.alreadyInDeletedItems} already there. No mailbox was changed.`
            : `Ran the removal dry run (${by}${at}): it matched ${counts?.messages ?? 0} copy(ies) in ${counts?.mailboxes ?? 0} mailbox(es), Deleted Items included. No mailbox was changed.`
        );
      }
    }
    return lines;
  }

  private async sendIncidentEmail(
    incident: CampaignIncident,
    content: {
      proposed: ResponseAction[];
      done: string[];
      notes: string[];
      changes?: string[];
      idleReason?: string;
      removalNotOffered?: LiveUnavailableReason;
    }
  ): Promise<boolean> {
    const team = this.deps.securityTeam;
    if (team.length === 0) {
      logger.warn(
        'Campaign incident has no security team to tell (notification.securityTeamDistribution is empty)'
      );
      return false;
    }
    const email = buildIncidentEmail({
      incident,
      proposed: content.proposed,
      done: content.done,
      notes: content.notes,
      ...(content.changes ? { changes: content.changes } : {}),
      ...(content.idleReason ? { idleReason: content.idleReason } : {}),
      commandsEnabled: this.deps.commandsEnabled,
      timeZone: this.config.timeZone,
      ...(content.removalNotOffered ? { removalNotOffered: content.removalNotOffered } : {}),
    });
    let result: EmailSendResult;
    try {
      result =
        content.changes && incident.threadMessageId
          ? await this.deps.mailer.sendThreadedEmail(
              team,
              email.subject,
              email.html,
              email.text,
              incident.threadMessageId
            )
          : await this.deps.mailer.sendEmail(
              team[0],
              email.subject,
              email.html,
              email.text,
              team.slice(1)
            );
    } catch (error) {
      result = { success: false, error: error instanceof Error ? error.message : String(error) };
    }
    if (!result.success) {
      logger.error('Campaign incident email was not sent', {
        incidentId: incident.id,
        error: result.error,
      });
      return false;
    }
    await this.store.updateIncident(incident.id, {
      ...(incident.threadMessageId || !result.messageId
        ? {}
        : { threadMessageId: result.messageId }),
      lastUpdateSentAt: this.now(),
      notifiedReportCount: incident.reportCount,
      notifiedRecipientCount: incident.reach.totals.recipients,
    });
    if (result.messageId) {
      // Which proposals this exact email carried: a reply to it with a bare
      // APPROVE WARNING is bound to them (see `handleBareWarningApproval`)
      await this.store.appendAudit({
        incidentId: incident.id,
        event: 'incident_email_sent',
        actor: PHISHY,
        detail: { messageId: result.messageId, proposed: content.proposed.map(a => a.id) },
      });
    }
    if (content.changes) {
      await this.store.appendAudit({
        incidentId: incident.id,
        event: 'incident_updated',
        actor: PHISHY,
        detail: { reports: incident.reportCount, recipients: incident.reach.totals.recipients },
      });
      emitCampaignResponseMetric('CampaignIncidentUpdates', 1);
    }
    return true;
  }

  private warningContext(
    incident: CampaignIncident,
    confirmedBy: WarningContext['confirmedBy']
  ): Omit<WarningContext, 'warnedCount'> {
    return {
      summary: incident.summary,
      // The warning speaks of colleagues: count people, not reports, when known
      reportCount:
        incident.reportCount === 0
          ? 0
          : distinctCount(this.reportersOf(incident)) || incident.reportCount,
      timeZone: this.config.timeZone,
      alreadyClickedInstructions: this.config.alreadyClickedInstructions,
      incidentReference: incident.reference,
      confirmedBy,
    };
  }

  private async runWarning(
    incident: CampaignIncident,
    action: ResponseAction,
    scope: WarningScope,
    getRemainingMs?: () => number | undefined
  ): Promise<string[]> {
    const confirmedBy = action.authorization === 'approve' ? 'security_team' : 'phishy';
    try {
      const result = await this.warningExecutor.execute(scope, {
        incident,
        warning: this.warningContext(incident, confirmedBy),
        safeDomains: this.deps.safeDomains,
        distributionList: this.deps.distributionList,
        getRemainingMs,
      });
      await this.store.finishAction(action.id, 'completed', result);
      await this.store.appendAudit({
        incidentId: incident.id,
        actionId: action.id,
        event: 'action_executed',
        actor: action.approvedBy ?? PHISHY,
        detail: {
          executor: result.executor,
          warned: result.warned?.length ?? 0,
          distributionSent: result.distributionSent ?? false,
          failed: result.failed ?? 0,
          notSentForTime: result.notSentForTime ?? 0,
        },
      });
      return result.summary;
    } catch (error) {
      logger.error('Campaign warning failed', {
        incidentId: incident.id,
        error: error instanceof Error ? error.message : String(error),
      });
      await this.store.finishAction(action.id, 'failed', {
        executor: this.warningExecutor.name,
        dryRun: false,
        summary: ['The warning could not be sent.'],
      });
      await this.store.appendAudit({
        incidentId: incident.id,
        actionId: action.id,
        event: 'action_failed',
        actor: PHISHY,
      });
      return ['The warning could not be sent. See the logs.'];
    }
  }

  // -------------------------------------------------------------------------
  // Approvals (from the command channel)
  // -------------------------------------------------------------------------

  private isSecurityTeam(address: string): boolean {
    const sender = address.trim().toLowerCase();
    const approvers = this.deps.approvers ?? this.deps.securityTeam;
    return approvers.some(member => member.trim().toLowerCase() === sender);
  }

  /**
   * Carry out approvals the command channel has authenticated (security-team
   * membership AND SPF/DKIM PASS) and parsed strictly. Each names an action
   * by its reference. Never throws.
   */
  async handleApprovals(
    commands: ApprovalCommand[],
    approver: string,
    getRemainingMs?: () => number | undefined
  ): Promise<ApprovalReply> {
    if (!this.isSecurityTeam(approver)) {
      // The channel checked this already; a second check costs nothing
      emitCampaignResponseMetric('ResponseActionApprovalsRejected', 1, {
        Reason: 'not_security_team',
      });
      return {
        heading: 'Phishy did not act on that approval',
        body: ['You are not on the security team.'],
      };
    }
    const body: string[] = [];
    let acted = false;
    // True while every approval that ran was a live removal that moved nothing
    let onlyMovedNothing = true;
    for (const command of commands) {
      try {
        const lines = await this.approve(command, approver.trim().toLowerCase(), getRemainingMs);
        acted = acted || lines.acted;
        if (lines.acted && !lines.movedNothing) {
          onlyMovedNothing = false;
        }
        body.push(...lines.body, '');
      } catch (error) {
        if (error instanceof ResponseStoreUnavailableError) {
          return {
            heading: 'Phishy could not act on that approval',
            body: [
              `Campaign response is not available: apply migrations/006_campaign_response.sql.`,
            ],
          };
        }
        logger.error('Approval failed', {
          error: error instanceof Error ? error.message : String(error),
        });
        body.push(
          `${command.reference}: Phishy could not process this approval. Nothing was done.`,
          ''
        );
      }
    }
    return {
      heading: !acted
        ? 'Phishy did not carry out an approval'
        : onlyMovedNothing
          ? 'Approved, but no message was moved'
          : 'Done: approval carried out',
      body: body.length ? body : ['Nothing to do.'],
    };
  }

  /**
   * A reply that says only `APPROVE WARNING`, with no reference. It is an
   * approval only when Phishy can establish what the approver was looking
   * at: the reply's In-Reply-To must be an incident email Phishy sent, and
   * that email must have proposed exactly one warning. The approval is then
   * of that proposal by its own reference, through the normal path, so a
   * proposal that has since been replaced, expired or carried out is refused
   * there exactly as a stale reference is. A reply to an older email can
   * therefore never approve a newer, wider scope. Never throws.
   */
  async handleBareWarningApproval(
    repliedToMessageIds: string[],
    approver: string,
    getRemainingMs?: () => number | undefined
  ): Promise<ApprovalReply> {
    const refuse = (reason: string, line: string): ApprovalReply => {
      emitCampaignResponseMetric('ResponseActionApprovalsRejected', 1, {
        ActionType: 'send_warning',
        Reason: reason,
      });
      return {
        heading: 'Phishy did not carry out an approval',
        body: [
          line,
          'Nothing was done. Reply to the latest incident email, or use the full line it shows: APPROVE WARNING <reference>.',
        ],
      };
    };
    if (!this.isSecurityTeam(approver)) {
      return refuse('not_security_team', 'You are not on the security team.');
    }
    try {
      let email: { incidentId: string; proposed: string[] } | undefined;
      for (const messageId of repliedToMessageIds.slice(0, 3)) {
        email = await this.store.findIncidentEmail(messageId);
        if (email) {
          break;
        }
      }
      if (!email) {
        return refuse(
          'bare_no_incident_email',
          'APPROVE WARNING without a reference works only as a direct reply to an incident email, and Phishy could not match your reply to one.'
        );
      }
      const listed = new Set(email.proposed);
      const all = (await this.store.listActions(email.incidentId)).filter(
        action => action.type === 'send_warning'
      );
      const warnings = all.filter(action => listed.has(action.id));
      if (warnings.length !== 1) {
        // Say what the state actually is, so the approver knows what to do
        emitCampaignResponseMetric('ResponseActionApprovalsRejected', 1, {
          ActionType: 'send_warning',
          Reason: 'bare_no_single_warning',
        });
        const heading = 'Phishy did not carry out an approval';
        if (all.some(action => action.status === 'proposed')) {
          return {
            heading,
            body: [
              'The incident email you replied to is not the one that proposes the warning. A different incident email in this thread has it: look for the one headed "... waiting for your approval" and reply to that one.',
              'Nothing was done.',
            ],
          };
        }
        const sent = [...all]
          .reverse()
          .find(action => action.status === 'completed' || action.status === 'approved');
        if (sent) {
          const when = sent.approvedAt
            ? displayTime(sent.approvedAt.toISOString(), this.config.timeZone)
            : undefined;
          return {
            heading,
            body: [
              `There is nothing to approve: the warning for this incident was already approved${sent.approvedBy ? ` by ${sent.approvedBy}` : ''}${when ? ` at ${when}` : ''}.`,
              ...(sent.result?.summary ?? []),
              'Phishy will propose a new warning in this thread if the email reaches more people.',
            ],
          };
        }
        return {
          heading,
          body: [
            'There is nothing to approve: no warning is proposed for this incident right now.',
            'Phishy proposes one, in this thread, when the email is found in the mailbox of someone who has not reported it.',
          ],
        };
      }
      return await this.handleApprovals(
        [{ verb: 'WARNING', reference: warnings[0].reference }],
        approver,
        getRemainingMs
      );
    } catch (error) {
      if (error instanceof ResponseStoreUnavailableError) {
        return {
          heading: 'Phishy could not act on that approval',
          body: [`Campaign response is not available: apply migrations/006_campaign_response.sql.`],
        };
      }
      logger.error('Bare warning approval failed', {
        error: error instanceof Error ? error.message : String(error),
      });
      return refuse('bare_error', 'Phishy could not process this approval.');
    }
  }

  private async reject(
    action: ResponseAction | undefined,
    incidentId: string | undefined,
    reason: string,
    approver: string
  ): Promise<void> {
    emitCampaignResponseMetric('ResponseActionApprovalsRejected', 1, {
      ActionType: action?.type ?? 'unknown',
      Reason: reason,
    });
    if (incidentId) {
      await this.store.appendAudit({
        incidentId,
        ...(action ? { actionId: action.id } : {}),
        event: 'approval_rejected',
        actor: approver,
        detail: { reason },
      });
    }
  }

  private async approve(
    command: ApprovalCommand,
    approver: string,
    getRemainingMs?: () => number | undefined
  ): Promise<{ acted: boolean; body: string[]; movedNothing?: boolean }> {
    const action = await this.store.getActionByReference(command.reference);
    const expected: ResponseActionType =
      command.verb === 'WARNING' ? 'send_warning' : 'remove_messages';
    if (!action) {
      await this.reject(undefined, undefined, 'unknown_reference', approver);
      return {
        acted: false,
        body: [
          `${command.reference}: no proposed action has this reference. Use the reference from the latest incident email.`,
        ],
      };
    }
    const incident = await this.store.getIncident(action.incidentId);
    if (!incident) {
      await this.reject(action, undefined, 'unknown_incident', approver);
      return {
        acted: false,
        body: [
          `${command.reference}: the incident for this action was not found. Nothing was done.`,
        ],
      };
    }
    if (action.type !== expected) {
      await this.reject(action, incident.id, 'wrong_type', approver);
      return {
        acted: false,
        body: [
          `${command.reference} is not a ${expected === 'send_warning' ? 'targeted warning' : 'removal of remaining copies'}. Nothing was done. Check the line in the incident email.`,
        ],
      };
    }
    if (incident.status !== 'open') {
      await this.reject(action, incident.id, 'incident_closed', approver);
      return {
        acted: false,
        body: [
          `${command.reference}: incident ${incident.reference} is ${incident.status === 'false_positive' ? 'marked a false positive' : 'closed'}. Nothing was done.`,
        ],
      };
    }
    if (action.status !== 'proposed') {
      return this.alreadyHandled(action, incident, approver);
    }
    if (action.expiresAt <= this.now()) {
      return this.expired(action, incident, approver);
    }
    if (
      action.scope.kind === 'remove_messages' &&
      (action.scope.mode !== 'live' || !this.removalExecutor)
    ) {
      return this.notLive(action, incident, approver);
    }

    const approved = await this.store.approveAction(action.id, approver);
    if (!approved) {
      // Approved by someone else a moment ago, or expired in between
      const latest = (await this.store.getActionByReference(command.reference)) ?? action;
      return latest.status === 'proposed' || latest.status === 'expired'
        ? this.expired(latest, incident, approver)
        : this.alreadyHandled(latest, incident, approver);
    }
    await this.store.appendAudit({
      incidentId: incident.id,
      actionId: approved.id,
      event: 'action_approved',
      actor: approver,
      detail: { scopeHash: approved.scopeHash },
    });
    emitCampaignResponseMetric('ResponseActionApprovals', 1, { ActionType: approved.type });
    logger.info('Response action approved', {
      incidentId: incident.id,
      actionId: approved.id,
      type: approved.type,
    });

    if (approved.scope.kind === 'send_warning') {
      const heading = `Approved: ${actionTitle(approved.type)} for incident reference ${incident.reference} (action reference ${approved.reference}).`;
      const scope = this.recheckWarning(approved, await this.store.listActions(incident.id));
      const summary = await this.runWarning(incident, approved, scope, getRemainingMs);
      return { acted: true, body: [heading, ...summary] };
    }
    return this.runRemoval(incident, approved, approved.scope, approver, getRemainingMs);
  }

  /**
   * A removal that cannot move anything: proposed as a dry run by an earlier
   * version, or this deployment no longer removes. Nothing is approved or
   * run; the proposal is withdrawn and the reply says, in its headline, that
   * no mail was moved.
   */
  private async notLive(
    action: ResponseAction,
    incident: CampaignIncident,
    approver: string
  ): Promise<{ acted: boolean; body: string[]; movedNothing?: boolean }> {
    await this.reject(action, incident.id, 'not_live', approver);
    await this.withdrawRemovals(incident, 'removal_not_live');
    const why = this.removalExecutor
      ? `It was proposed as a dry run by an earlier version of Phishy. Dry runs no longer exist, so it was withdrawn. ${
          this.qualifiesForRemoval(incident)
            ? 'This incident qualifies for removal: the next incident update proposes it.'
            : 'A removal is proposed in an incident update as soon as this incident qualifies; the update says what is missing.'
        }`
      : 'This deployment does not remove email from mailboxes (campaignResponse.removal.mode is not live, or no Graph write broker is configured), so it was withdrawn.';
    return {
      acted: false,
      movedNothing: true,
      body: [
        `NO MAIL WAS MOVED. ${action.reference} (incident ${incident.reference}) cannot remove anything.`,
        why,
      ],
    };
  }

  /**
   * Carry out an approved live removal. After the executor has run,
   * mailboxes may have changed: its real result is persisted first, and a
   * failure to record it (or to send the notices) never overwrites that
   * result or tells the approver something that did not happen.
   */
  private async runRemoval(
    incident: CampaignIncident,
    approved: ResponseAction,
    scope: RemovalScope,
    approver: string,
    getRemainingMs?: () => number | undefined
  ): Promise<{ acted: boolean; body: string[]; movedNothing?: boolean }> {
    const executor = this.removalExecutor;
    if (!executor || scope.mode !== 'live') {
      // `approve` refuses these before approving; never run anything else
      return this.notLive(approved, incident, approver);
    }
    // Both codes labelled: the incident's reference, and this action's own
    const heading = `Approved: ${actionTitle(approved.type)} for incident reference ${incident.reference} (action reference ${approved.reference}).`;

    let executed: ActionResult;
    try {
      executed = await executor.execute(approved, scope, incident.reach, { getRemainingMs });
    } catch (error) {
      // The executor does not throw; if it ever did, say what that means
      logger.error('Removal executor failed', {
        incidentId: incident.id,
        actionId: approved.id,
        error: error instanceof Error ? error.name : 'unknown',
      });
      const summary =
        'The removal could not be completed. Some copies may have been moved to Deleted Items, and nobody was sent a removal notice. Check the write broker log for this action.';
      await this.store
        .finishAction(approved.id, 'failed', {
          executor: executor.name,
          dryRun: false,
          summary: [summary],
        })
        .catch(() => undefined);
      return { acted: false, body: [heading, summary] };
    }

    // Only the people whose copy was actually moved get a notice.
    // `sendRemovalNotices` never throws.
    const result = await this.sendRemovalNotices(
      incident,
      approved,
      scope,
      executed,
      getRemainingMs
    );
    const body = [heading, ...result.summary];
    // A removal that moved nothing (refused, nothing left to move): the
    // reply's headline says so instead of reading as a removal carried out
    const movedNothing = (result.removalOutcome?.moved ?? 0) === 0;

    try {
      await this.store.finishAction(approved.id, 'completed', result);
      await this.store.appendAudit({
        incidentId: incident.id,
        actionId: approved.id,
        event: 'action_executed',
        actor: approver,
        detail: {
          executor: result.executor,
          ...(result.removalOutcome ?? {}),
          removedMailboxes: result.removed?.length ?? 0,
          notified: result.notified?.length ?? 0,
          noticesFailed: result.noticesFailed ?? 0,
          noticesNotSentForTime: result.noticesNotSentForTime ?? 0,
        },
      });
    } catch (error) {
      // What happened still happened: log it in full (counts only) and tell
      // the approver the real outcome, with the recording failure
      logger.error('Removal result could not be recorded', {
        incidentId: incident.id,
        actionId: approved.id,
        executor: result.executor,
        ...(result.removalOutcome ?? {}),
        removedMailboxes: result.removed?.length ?? 0,
        notified: result.notified?.length ?? 0,
        error: error instanceof Error ? error.name : 'unknown',
      });
      return {
        acted: true,
        movedNothing,
        body: [
          ...body,
          'Phishy could not record this result in its database (see the logs). What is reported above is what happened.',
        ],
      };
    }
    return { acted: true, movedNothing, body };
  }

  /**
   * Re-check an approved warning before sending: only people the approved
   * scope named, still on a safe domain, not contacted since, within the
   * cap. Never adds anyone.
   */
  private recheckWarning(action: ResponseAction, actions: ResponseAction[]): WarningScope {
    const scope = action.scope as WarningScope;
    const contacted = contactedBy(actions, action.id);
    let remaining = Math.max(0, this.config.maxWarningsPerCampaign - contacted.size);
    const keep = (address: string): boolean => {
      if (
        remaining <= 0 ||
        contacted.has(address) ||
        !isSafeRecipient(address, this.deps.safeDomains)
      ) {
        return false;
      }
      remaining -= 1;
      return true;
    };
    return {
      ...scope,
      recipients: scope.recipients.filter(r => keep(r.address)),
      distribution: scope.distribution && !distributionDone(actions, action.id),
    };
  }

  /**
   * After a real (non-dry-run) removal: tell each person whose copy was
   * actually removed, one email each. The dry-run executor never reports
   * `removed`, so this sends only after a live removal.
   *
   * - Only mailboxes the executor reported with at least one copy moved,
   *   and only ones the approved scope named: the address is the scope's
   *   (Phishy's own lookup), matched by mailbox ID, never the executor's.
   * - Reporters included, when their own copy was removed.
   * - Safe domain (checked here and again at sending), never twice, and
   *   within `maxWarningsPerCampaign`, which counts distinct people
   *   emailed: someone already warned is not counted again.
   *
   * Never throws: the removal has happened, so its result is kept whatever
   * the notices do.
   */
  private async sendRemovalNotices(
    incident: CampaignIncident,
    action: ResponseAction,
    scope: RemovalScope,
    result: ActionResult,
    getRemainingMs?: () => number | undefined
  ): Promise<ActionResult> {
    const byMailbox = new Map(scope.mailboxes.map(m => [m.mailboxId, m.address.toLowerCase()]));
    const targets: string[] = [];
    for (const removed of result.removed ?? []) {
      const address = byMailbox.get(removed.mailboxId);
      if (address && removed.messages > 0 && !targets.includes(address)) {
        targets.push(address);
      }
    }
    if (targets.length === 0) {
      return result;
    }
    let sending = false;
    try {
      const actions = await this.store.listActions(incident.id);
      const noticed = noticedBy(actions, action.id, this.now());
      const contacted = contactedBy(actions, action.id);
      let remaining = Math.max(0, this.config.maxWarningsPerCampaign - contacted.size);
      let unsafe = 0;
      let overCap = 0;
      const addresses: string[] = [];
      for (const address of targets) {
        if (noticed.has(address)) {
          continue;
        }
        if (!isSafeRecipient(address, this.deps.safeDomains)) {
          unsafe += 1;
          continue;
        }
        if (!contacted.has(address)) {
          if (remaining <= 0) {
            overCap += 1;
            continue;
          }
          remaining -= 1;
        }
        addresses.push(address);
      }
      sending = addresses.length > 0;
      const sent =
        addresses.length > 0
          ? await this.warningExecutor.sendRemovalNotices(addresses, {
              incident,
              warning: this.warningContext(
                incident,
                action.authorization === 'approve' ? 'security_team' : 'phishy'
              ),
              safeDomains: this.deps.safeDomains,
              getRemainingMs,
            })
          : { notified: [], failed: 0, notSentForTime: 0 };
      if (unsafe > 0) {
        emitCampaignResponseMetric('CampaignWarningsSkipped', unsafe, { Reason: 'unsafe_address' });
      }
      if (overCap > 0) {
        emitCampaignResponseMetric('CampaignWarningsSkipped', overCap, { Reason: 'over_cap' });
      }
      const summary = [
        `Sent ${sent.notified.length} removal notice(s), one email per person whose copy was removed.`,
        ...(sent.failed > 0 ? [`${sent.failed} notice(s) could not be sent.`] : []),
        ...(sent.notSentForTime > 0
          ? [`${sent.notSentForTime} notice(s) were not sent because processing time ran out.`]
          : []),
        ...(unsafe > 0 ? [`${unsafe} not on a safe domain, so not notified.`] : []),
        ...(overCap > 0 ? [`${overCap} over the per-campaign cap, so not notified.`] : []),
      ];
      return {
        ...result,
        summary: [...result.summary, ...summary],
        notified: sent.notified,
        noticesFailed: sent.failed,
        noticesNotSentForTime: sent.notSentForTime,
      };
    } catch (error) {
      logger.error('Removal notices failed', {
        incidentId: incident.id,
        sending,
        error: error instanceof Error ? error.name : 'unknown',
      });
      // Before sending began nothing went out; after, some notices may have
      return {
        ...result,
        summary: [
          ...result.summary,
          sending
            ? 'Sending the removal notices failed part-way: some people may have been sent one and others not. See the logs.'
            : 'The removal notices could not be sent: none went out. See the logs.',
        ],
        notified: [],
      };
    }
  }

  private async alreadyHandled(
    action: ResponseAction,
    incident: CampaignIncident,
    approver: string
  ): Promise<{ acted: boolean; body: string[]; movedNothing?: boolean }> {
    await this.reject(
      action,
      incident.id,
      action.status === 'cancelled' ? 'superseded' : 'duplicate',
      approver
    );
    if (action.status === 'cancelled') {
      return {
        acted: false,
        body: [
          `${action.reference}: this proposal was replaced by a newer one. Nothing was done. Use the reference in the latest incident update.`,
        ],
      };
    }
    const when = action.approvedAt
      ? displayTime(action.approvedAt.toISOString(), this.config.timeZone)
      : undefined;
    return {
      acted: false,
      body: [
        `${action.reference}: already approved${action.approvedBy ? ` by ${action.approvedBy}` : ''}${when ? ` at ${when}` : ''}. Nothing was done again.`,
        ...(action.result?.summary ?? []),
      ],
    };
  }

  /** An approval that arrived too late: expire it and propose the same kind again */
  private async expired(
    action: ResponseAction,
    incident: CampaignIncident,
    approver: string
  ): Promise<{ acted: boolean; body: string[]; movedNothing?: boolean }> {
    await this.expire(incident);
    await this.reject(action, incident.id, 'expired', approver);
    const expiredAt =
      displayTime(action.expiresAt.toISOString(), this.config.timeZone) ??
      action.expiresAt.toISOString();
    const actions = await this.store.listActions(incident.id);
    let scope: ActionScope | undefined;
    if (action.type === 'send_warning') {
      const modes = this.modes(incident, true);
      scope = this.warningScope(
        incident,
        actions,
        modes.targeted !== 'off',
        modes.distribution !== 'off'
      );
    } else {
      // Only ever a live removal again; none when the incident no longer qualifies
      const plan = this.removalScope(incident);
      scope = plan && 'scope' in plan ? plan.scope : undefined;
    }
    const fresh =
      !scope || isEmptyScope(scope)
        ? undefined
        : await this.propose(incident, action.type, scope, 'approve', actions);
    if (!fresh) {
      return {
        acted: false,
        body: [
          `${action.reference}: this approval expired at ${expiredAt}. Nothing was done, and there is nothing left to propose.`,
        ],
      };
    }
    return {
      acted: false,
      body: [
        `${action.reference}: this approval expired at ${expiredAt}. Nothing was done.`,
        'Phishy re-checked the scope and proposed it again. To approve it, reply with this line, on a line of its own:',
        `  ${approvalLine(fresh)}`,
        `It is good until ${displayTime(fresh.expiresAt.toISOString(), this.config.timeZone) ?? fresh.expiresAt.toISOString()}.`,
      ],
    };
  }

  // -------------------------------------------------------------------------
  // Verdict feedback (the existing "false positive" command)
  // -------------------------------------------------------------------------

  /**
   * A security-team verdict on an analysis. A false positive closes the
   * campaign's incident and cancels its proposed actions. A confirmation
   * counts as a malicious verdict for removal: when that makes the incident
   * qualify, an update proposing the removal is sent at once. Returns a line
   * for the command reply, or undefined. Never throws.
   */
  async onVerdict(
    analysisId: string,
    verdict: 'confirmed_phishing' | 'false_positive',
    by: string
  ): Promise<string | undefined> {
    if (verdict === 'confirmed_phishing') {
      return this.onConfirmed(analysisId, by.trim().toLowerCase());
    }
    try {
      const incident = await this.store.getIncidentForAnalysis(analysisId);
      if (incident?.status !== 'open') {
        return undefined;
      }
      await this.store.updateIncident(incident.id, { status: 'false_positive' });
      const cancelled = await this.store.cancelProposed(incident.id);
      await this.store.appendAudit({
        incidentId: incident.id,
        event: 'incident_false_positive',
        actor: by.trim().toLowerCase(),
        detail: { analysisId, cancelled: cancelled.length },
      });
      for (const action of cancelled) {
        await this.store.appendAudit({
          incidentId: incident.id,
          actionId: action.id,
          event: 'action_cancelled',
          actor: by.trim().toLowerCase(),
          detail: { reason: 'false_positive' },
        });
      }
      return `Incident ${incident.reference} is marked a false positive; ${cancelled.length} proposed action(s) cancelled. No further warning will be sent for it.`;
    } catch (error) {
      logger.warn('Could not apply the verdict to a campaign incident', {
        error: error instanceof Error ? error.message : String(error),
      });
      return undefined;
    }
  }

  /**
   * Why a qualifying incident has no removal waiting, from the recorded
   * state only: never a claim that the mail is gone unless the write broker
   * reported it moved.
   */
  private whyNoRemoval(actions: ResponseAction[]): string {
    const last = [...actions]
      .reverse()
      .find(a => a.type === 'remove_messages' && a.status === 'completed' && a.result);
    const o = last?.result?.removalOutcome;
    if (!last || !o) {
      return "The incident's lookups found no copy that matches the reported email's sender, exact subject and arrival time, so there is nothing Phishy may move.";
    }
    const left = o.mismatch + o.notAllowed + o.error + o.notAttempted + o.unknown;
    const parts = [
      `${o.moved} moved to Deleted Items`,
      `${o.alreadyDeleted} already in Deleted Items`,
      `${o.notFound} no longer found`,
      ...(o.mismatch ? [`${o.mismatch} refused as not matching`] : []),
      ...(o.notAllowed ? [`${o.notAllowed} refused by the write broker's mailbox allowlist`] : []),
      ...(o.error + o.notAttempted + o.unknown
        ? [`${o.error + o.notAttempted + o.unknown} failed, not attempted or of unknown outcome`]
        : []),
    ];
    return `The removal approved by ${last.approvedBy ?? 'the security team'}${this.actionAt(last)} already covered these copies: ${parts.join(', ')}.${
      left > 0
        ? ' The copies it did not move are still in those mailboxes: handle them by hand (see that approval reply for the mailboxes).'
        : ''
    }`;
  }

  private async onConfirmed(analysisId: string, by: string): Promise<string | undefined> {
    try {
      const found = await this.store.getIncidentForAnalysis(analysisId);
      if (found?.status !== 'open') {
        return undefined;
      }
      const already = found.summary.teamConfirmedBy;
      if (!already) {
        // Write-once in the store: a report processed at the same time keeps it
        await this.store.updateIncident(found.id, {
          summary: { ...found.summary, teamConfirmedBy: by },
        });
        await this.store.appendAudit({
          incidentId: found.id,
          event: 'incident_confirmed',
          actor: by,
          detail: { analysisId },
        });
      }
      // Plan from what is stored now, not from what this reply read
      const incident = (await this.store.getIncident(found.id)) ?? {
        ...found,
        summary: { ...found.summary, teamConfirmedBy: by },
      };
      const confirmed = already
        ? `Incident ${incident.reference} was already confirmed as phishing by ${already}.`
        : `Incident ${incident.reference} is confirmed as phishing.`;
      const plan = this.removalScope(incident);
      if (!plan) {
        return confirmed;
      }
      if ('notOffered' in plan) {
        return `${confirmed} A removal still cannot be offered: ${REMOVAL_BLOCKER[plan.notOffered]}`;
      }
      // Propose (or keep the same proposal and its reference) and send it,
      // whatever earlier emails offered: repeating the reply retries this
      const sent = await this.respond(incident, {
        done: [],
        changes: [
          already
            ? `${by} asked again for the removal of the remaining copies of this confirmed phishing email.`
            : `${by} confirmed it as phishing, so a removal of the remaining copies is proposed below.`,
        ],
        forceApprove: incident.trigger === 'fanout_scan' && incident.reportCount === 0,
      });
      const actions = await this.store.listActions(incident.id);
      const removal = actions.find(a => a.type === 'remove_messages' && a.status === 'proposed');
      if (!removal) {
        return `${confirmed} No new removal is proposed. ${this.whyNoRemoval(actions)}`;
      }
      if (!sent) {
        return `${confirmed} A removal is proposed, but the incident update could not be sent (see the logs). Reply "confirmed phishing" again to resend it.`;
      }
      return `${confirmed} A removal of the remaining copies is proposed in an incident update sent just now (action reference ${removal.reference}).`;
    } catch (error) {
      logger.warn('Could not apply the confirmation to a campaign incident', {
        error: error instanceof Error ? error.message : String(error),
      });
      return undefined;
    }
  }
}
