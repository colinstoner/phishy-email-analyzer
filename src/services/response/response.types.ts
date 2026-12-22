/**
 * Campaign response: the data model.
 *
 * An **incident** is a campaign Phishy is responding to: opened when a
 * campaign crosses the alert threshold (employee reports), when one
 * malicious report's blast radius shows enough reach (the reach trigger,
 * stored as `reports`), or by a
 * behaviour-based alert before anyone has reported it (the fan-out scan).
 * A **response action** is one thing Phishy may do about an incident, with a
 * scope computed by code, an approver, an approval window and a result.
 * Every state change is written to an append-only audit trail.
 *
 * A removal action names the exact Graph message IDs per mailbox, its caps
 * and its approver; the live executor (`executors.ts`) hands the approved
 * scope to the separate Graph write broker. There is no dry run.
 */

import type {
  BlastRadiusFolder,
  BlastRadiusRecipient,
  BlastRadiusReport,
} from '../graph/blast-radius.service';

export type IncidentTrigger = 'reports' | 'fanout_scan';
export type IncidentStatus = 'open' | 'false_positive' | 'closed';

export type ResponseActionType = 'send_warning' | 'remove_messages';

/**
 * - `proposed`: waiting for a security-team approval until `expiresAt`
 * - `approved`: approved; the executor is running (or was interrupted)
 * - `completed`: the executor ran (warnings sent; see `result`)
 * - `dry_run_completed`: an earlier version's dry run ran; nothing was changed (no longer written)
 * - `expired`: not approved in time
 * - `cancelled`: superseded by a newer proposal, or the incident was ruled a false positive
 * - `failed`: the executor could not run
 */
export type ResponseActionStatus =
  'proposed' | 'approved' | 'completed' | 'dry_run_completed' | 'expired' | 'cancelled' | 'failed';

/** How an action is authorized: a security-team approval, or the operator's `auto` setting */
export type ActionAuthorization = 'approve' | 'auto';

/** One person a warning goes to. The address came from Phishy's own Graph lookup. */
export interface WarningRecipient {
  address: string;
  /** When their mailbox received the copy (ISO), when known */
  receivedAt?: string;
  folder?: BlastRadiusFolder;
}

export interface WarningSkips {
  /** Message trace says delivery failed, or the mailbox did not hold it */
  notDelivered: number;
  /** Address not on a configured safe domain, or not a plain address */
  unsafeAddress: number;
  /** Already emailed for this campaign (warned, sent a removal notice, or thanked by an earlier version) */
  alreadyContacted: number;
  /** Over `maxWarningsPerCampaign` */
  overCap: number;
  /** Counted by blast radius but not listed (the listing is capped), so no address is known */
  unlisted: number;
}

export interface WarningScope {
  kind: 'send_warning';
  /**
   * People who received the attack: each gets the warning, individually.
   * Reporters are never in it: they reported it themselves. (Scopes
   * stored by an earlier version may also carry a `reporters` list for a
   * thank-you note; it is ignored.)
   */
  recipients: WarningRecipient[];
  /** Also send the broadcast to the distribution list */
  distribution: boolean;
  skipped: WarningSkips;
}

/** One mailbox and the exact copies a removal would act on */
export interface RemovalMailbox {
  address: string;
  /** Entra directory object ID of the mailbox */
  mailboxId: string;
  /** Graph message IDs Phishy's blast-radius lookup matched for this campaign */
  messageIds: string[];
  /**
   * A live scope only: for each copy in `messageIds`, what the write broker
   * must find when it re-reads the copy, or it refuses to move it. Pairs,
   * never sets: each copy carries its own expected values.
   */
  verify?: LiveCopyCheck[];
  folder: BlastRadiusFolder;
  isRead?: boolean;
}

/** What one copy must still be, at removal time, to be moved */
export interface LiveCopyCheck {
  messageId: string;
  internetMessageId: string;
  /** The anchor's From address, lower case */
  senderAddress: string;
  /** `subjectKeyHash` of the anchor's subject */
  subjectHash: string;
  /** The allowed received-time window (ISO) */
  receivedFrom: string;
  receivedTo: string;
}

/**
 * The incident's anchor: the original message Phishy's own original-message
 * lookup found in a reporter's mailbox, as Exchange stored it, and that the
 * reporter's blast-radius row shows the reporter forwarded. Only an incident
 * with one may propose a live removal. Every string is hostile (the sender
 * wrote it) and is compared as data or shown through `displayText`.
 */
export interface RemovalAnchor {
  /** The reporter's mailbox (Entra object ID) and the copy's Graph ID in it */
  mailboxId: string;
  messageId: string;
  internetMessageId: string;
  /** From address as stored, lower case */
  senderAddress: string;
  /** Subject as stored (at most 255 characters) */
  subject: string;
  subjectHash: string;
  /** When the reporter's mailbox received it (ISO) */
  receivedAt: string;
  /**
   * The report that supplied it had a malicious fused verdict (`phishing`,
   * `bec`, `malware_delivery`). Absent on anchors stored by an earlier
   * version. Sender-wave eligibility counts only such anchors (or every
   * anchor once the security team confirmed the incident).
   */
  malicious?: boolean;
}

/**
 * The incident's sender wave (`campaignResponse.linkBySender`): campaigns
 * with different subjects from one exact sender address, linked within
 * `linkWindowHours`. Every string is hostile and shown defanged.
 */
export interface IncidentWave {
  /** The sender address the campaigns share, lower case */
  senderAddress: string;
  /** Campaigns (subject signatures) in the wave, this incident's own included */
  campaigns: number;
  /** Their subjects as reported (at most 20, each at most 300 characters) */
  subjects: string[];
  /** Malicious reports counted across the wave, and distinct reporters */
  reports: number;
  reporters: number;
  windowHours: number;
}

/** Why a deployment that removes live offers no removal for this incident (yet) */
export type LiveUnavailableReason = 'no_anchor' | 'not_malicious' | 'no_reports';

/** What a live removal's scope rests on, for the approver */
export interface LiveRemovalBasis {
  anchor: RemovalAnchor;
  /**
   * Every anchor the scope was computed from (`anchor` is the first). Absent
   * on a scope stored by an earlier version: then `anchor` is the only one.
   */
  anchors?: RemovalAnchor[];
  /**
   * The rule the scope was computed under.
   * - `sender_subject`: every included copy has the sender and exact
   *   subject of one of `anchors` and arrived within the spread of that
   *   anchor, with its own Message-ID recorded (the union of each anchor's
   *   scope).
   * - `sender_wave`: at least two anchors, from two different reporters'
   *   mailboxes, with the same sender and different subjects; every
   *   included copy has that sender and arrived within `wave`'s window, with
   *   its own Message-ID and its OWN subject hash recorded, whatever the
   *   subject (`campaignResponse.removal.senderWave`).
   * Absent on a scope stored by an earlier version, whose copies all had to
   * carry the anchor's Message-ID: the executor still holds such a scope to
   * that.
   */
  match?: 'sender_subject' | 'sender_wave';
  /** `sender_wave` only: the sender and the window every copy was held to */
  wave?: {
    senderAddress: string;
    receivedFrom: string;
    receivedTo: string;
    /** Distinct subjects among the anchors */
    anchorSubjects: number;
  };
  /** `sender_wave` only: included copies whose subject no anchor has */
  otherSubjectCopies?: number;
  /** Separately sent messages (distinct Message-IDs) among the included copies */
  distinctMessages?: number;
  /** Every included copy arrived within this many minutes of the anchor */
  sameMessageSpreadMinutes: number;
  /** Arrival span (ISO) of the included copies */
  firstReceivedAt?: string;
  lastReceivedAt?: string;
  /** Copies the lookup matched that fail the rule (sender, exact subject, window): not included */
  excluded: number;
}

export interface RemovalScope {
  kind: 'remove_messages';
  /**
   * `live`: computed under the live rules (an anchor, and only copies that
   * match it on sender, exact subject and time). Part of the scope, so of
   * its hash and of what the reference approves. Every scope Phishy proposes
   * now is live; absent only on a dry-run scope stored by an earlier
   * version, which is never carried out (approving it is refused).
   */
  mode?: 'live';
  live?: LiveRemovalBasis;
  /** Stored by an earlier version on its dry-run scopes; no longer written */
  liveUnavailable?: LiveUnavailableReason;
  mailboxes: RemovalMailbox[];
  messageCount: number;
  limits: { maxMailboxes: number; maxMessages: number };
  skipped: {
    /** Found, but the lookup returned no usable mailbox or message ID */
    noIdentifiers: number;
    /** Already purged (Recoverable Items): nothing left to remove */
    alreadyPurged: number;
    overMailboxCap: number;
    overMessageCap: number;
  };
  /** When the blast-radius data behind this scope was looked up */
  reachLookedUpAt?: string;
}

export type ActionScope = WarningScope | RemovalScope;

export interface ResponseAction {
  id: string;
  incidentId: string;
  /** Unguessable reference the security team quotes to approve it */
  reference: string;
  type: ResponseActionType;
  status: ResponseActionStatus;
  authorization: ActionAuthorization;
  scope: ActionScope;
  /** SHA-256 of the canonical scope: what was approved is exactly what was proposed */
  scopeHash: string;
  proposedAt: Date;
  expiresAt: Date;
  approvedBy?: string;
  approvedAt?: Date;
  executedAt?: Date;
  executor?: string;
  result?: ActionResult;
}

/** What an executor did. Counts and code-written lines; addresses only where listed. */
export interface ActionResult {
  /** Executor name, e.g. `ses_warning` or `dry_run_removal` */
  executor: string;
  /** True only on a result an earlier version's dry run stored; always false now */
  dryRun: boolean;
  summary: string[];
  /** Warnings: who was emailed (so nobody is emailed twice) */
  warned?: string[];
  /**
   * Reporters sent a thank-you note by an earlier version (the note no
   * longer exists). Only read: still counted as already contacted.
   */
  thanked?: string[];
  distributionSent?: boolean;
  failed?: number;
  notSentForTime?: number;
  /** An earlier version's removal dry run: what it would have done (no longer written) */
  wouldRemove?: RemovalCounts;
  /**
   * A live removal: per-message outcomes by count (moved, already in Deleted
   * Items, not found, refused as mismatch or outside the write broker's
   * allowlist, errors, not attempted, unknown). Recorded in the audit row.
   */
  removalOutcome?: {
    moved: number;
    alreadyDeleted: number;
    notFound: number;
    mismatch: number;
    notAllowed: number;
    error: number;
    notAttempted: number;
    unknown: number;
  };
  /**
   * An earlier version's removal dry run: where every recipient the incident
   * knew of ended up, counts only (no longer written)
   */
  removalRecipients?: RemovalRecipientCounts;
  /**
   * A removal: the mailboxes a copy was actually moved out of, as the
   * executor reports them. Removal notices go only to these.
   */
  removed?: RemovedMailbox[];
  /** Removal notices: who was emailed (so nobody gets one twice) */
  notified?: string[];
  noticesFailed?: number;
  noticesNotSentForTime?: number;
}

/** One mailbox a removal executor actually moved copies out of */
export interface RemovedMailbox {
  /** Entra directory object ID: must be a mailbox the approved scope named */
  mailboxId: string;
  /** Copies moved to Deleted Items in this mailbox (a notice needs at least 1) */
  messages: number;
}

export interface RemovalCounts {
  /** Mailboxes still holding an approved copy, in any folder (Deleted Items included) */
  mailboxes: number;
  /** Approved copies still found, in any folder (Deleted Items included) */
  messages: number;
  unreadInInbox: number;
  readInInbox: number;
  inJunk: number;
  alreadyInDeletedItems: number;
  /** In another folder, or one the lookup could not identify */
  elsewhere: number;
  /** In the approved scope but no longer matched by the latest lookup */
  noLongerMatched: number;
  /** Copies the latest lookup found that the approved scope did not name (not acted on) */
  newSinceApproval: number;
  /**
   * Copies a removal would actually move to Deleted Items: unread and read
   * in the inbox, in Junk, and elsewhere (`messages` minus
   * `alreadyInDeletedItems`). Absent in results stored by earlier versions,
   * whose `messages` counted Deleted Items too.
   */
  toMove?: number;
  /** Mailboxes holding at least one copy to move (absent in earlier results) */
  toMoveMailboxes?: number;
  /** Mailboxes whose remaining approved copies are all already in Deleted Items */
  alreadyInDeletedItemsMailboxes?: number;
}

/**
 * Every recipient the incident's reach lists or counts, each in exactly one
 * category, so the categories add up to `total`. Only what the stored
 * blast-radius data can tell apart is a category of its own.
 */
export interface RemovalRecipientCounts {
  /** Recipients listed by the incident's lookups, plus those counted but not listed */
  total: number;
  /** In the approved scope, with a copy a removal would move */
  toMove: number;
  /** In the approved scope, every remaining copy already in Deleted Items */
  alreadyInDeletedItems: number;
  /** In the approved scope, but no approved copy is matched any more (purged, moved, or not read again) */
  noLongerMatched: number;
  /** Copy found only in Recoverable Items: deleted and emptied by the user */
  onlyInRecoverableItems: number;
  /** Mailbox read, and no copy in it */
  noCopyFound: number;
  /**
   * Delivered (message trace), but the mailbox was not read: not a mailbox
   * Phishy can open (a shared mailbox, group or alias), or the lookup did
   * not reach it (time budget, mailbox cap, or a failed request). The stored
   * data does not say which.
   */
  mailboxNotOpened: number;
  /** Message trace says delivery failed */
  notDelivered: number;
  /** Copy found, but without a usable mailbox or message ID */
  noIdentifiers: number;
  /**
   * Copy found with IDs, but the approved scope does not name the mailbox:
   * over a cap when it was proposed, or found by a later lookup
   */
  notInApprovedScope: number;
  /** Another address of a mailbox already counted */
  sameMailbox: number;
  /** Counted by a lookup but not listed (the listing is capped): no address is known */
  unlisted: number;
}

export type AuditEvent =
  | 'incident_opened'
  | 'incident_updated'
  | 'incident_email_sent'
  | 'incident_false_positive'
  | 'incident_confirmed'
  /** A campaign with another subject from the same sender was linked to the incident */
  | 'campaign_linked'
  | 'action_proposed'
  | 'action_approved'
  | 'approval_rejected'
  | 'action_expired'
  | 'action_cancelled'
  | 'action_executed'
  /** Written by an earlier version's dry run; no longer written */
  | 'action_dry_run'
  | 'action_failed';

export interface AuditEntry {
  incidentId: string;
  actionId?: string;
  event: AuditEvent;
  /** `phishy` for Phishy's own decisions, otherwise the authenticated approver's address */
  actor: string;
  detail?: Record<string, unknown>;
}

/**
 * What the incident email says about the attack. Every string from the
 * suspicious email (subject, sender, the model's summary of it) is hostile
 * and is defanged and escaped where it is shown.
 */
export interface IncidentSummary {
  verdict: string;
  riskScore: number;
  riskLevel: string;
  confidence?: string;
  confidenceBasis?:
    'model' | 'security_team' | 'threat_intel' | 'attachment_inspection' | 'unassessed';
  /** The main reasons (model indicators and intelligence reasons), at most 5 */
  reasons: string[];
  /** The model's one-paragraph summary of the lure */
  lure?: string;
  subject?: string;
  senderAddress?: string;
  senderName?: string;
  /** Earliest delivery any mailbox recorded (ISO), when known */
  firstDeliveryAt?: string;
  /** First and latest report (ISO); absent for an incident with no report yet */
  firstReportAt?: string;
  lastReportAt?: string;
  /**
   * Who reported it (`originalForwarder` of each report, from the campaign
   * tracker; at most 200). Never warned (they reported it themselves);
   * sent a removal notice only if their own copy is actually removed.
   */
  reporters?: string[];
  /** Latest analysis in the campaign, quoted so "false positive" replies match it */
  analysisId?: string;
  /** Plain words for what opened the incident */
  detectedBy: string;
  /** The first confirmed anchor a report supplied (see `RemovalAnchor`); never replaced */
  removalAnchor?: RemovalAnchor;
  /**
   * Every confirmed anchor the incident's reports supplied (the first
   * included), at most `MAX_INCIDENT_ANCHORS`; the store only ever adds to
   * it. Absent on incidents stored by an earlier version: then
   * `removalAnchor` is the only one.
   */
  removalAnchors?: RemovalAnchor[];
  /** Set when reports from one sender with different subjects were linked into this incident */
  wave?: IncidentWave;
  /**
   * Who on the security team confirmed it as phishing ("confirmed phishing"
   * reply), lower case. Counts as a malicious verdict for removal; a later
   * report's model verdict never takes it away.
   */
  teamConfirmedBy?: string;
  /**
   * Set when the reach trigger opened the incident (a malicious report whose
   * blast-radius lookup found enough delivered recipients) rather than the
   * report-count threshold. `trigger_source` stays `reports`.
   */
  openedOnReach?: {
    reports: number;
    reporters: number;
    recipients: number;
    threshold: number;
  };
}

/** Blast radius merged across the incident's lookups */
export interface IncidentReach {
  status: 'complete' | 'partial' | 'unavailable' | 'not_enabled';
  note?: string;
  lookedUpAt?: string;
  totals: {
    recipients: number;
    read: number;
    replied: number;
    forwarded: number;
    stillInInbox: number;
    notDelivered: number;
  };
  /** Recipients counted by a lookup but not listed by it (its listing is capped) */
  unlisted: number;
  recipients: BlastRadiusRecipient[];
  caveats: string[];
  coverage?: { mailboxesChecked: number; mailboxesEligible: number; lowerBound: boolean };
}

export interface CampaignIncident {
  id: string;
  campaignId?: string;
  campaignSignature: string;
  reference: string;
  trigger: IncidentTrigger;
  status: IncidentStatus;
  summary: IncidentSummary;
  reach: IncidentReach;
  reportCount: number;
  /** SES message ID of the first incident email, which updates reply to */
  threadMessageId?: string;
  lastUpdateSentAt?: Date;
  notifiedReportCount: number;
  notifiedRecipientCount: number;
  createdAt: Date;
}

/**
 * What the scheduled fan-out scan hands over when it alerts before anyone
 * has reported the message. Every string is hostile (it came from mail
 * flow). See `CampaignResponseService.openIncidentFromFanoutAlert`.
 */
export interface FanoutIncidentInput {
  /** The campaign signature reports of this message will compute, when the caller knows it */
  campaignSignature?: string;
  subject: string;
  senderAddress: string;
  senderName?: string;
  /** Earliest delivery the scan saw (ISO) */
  firstDeliveryAt?: string;
  /**
   * The scan's reach: same shape as a blast-radius report. Absent when blast
   * radius is not enabled (the incident then says so and proposes no
   * targeted warning).
   */
  reach?: BlastRadiusReport;
  /** Code-written reasons the scan alerted (e.g. "reached 48 people in 6 minutes") */
  reasons: string[];
  /** The scan's own 0-100 score, when it has one (no model verdict exists yet) */
  riskScore?: number;
  /**
   * Code-written lines saying what is new, for when the incident already
   * exists and has been emailed (opened by reports, or by an earlier scan
   * sighting): they become a threaded update. Without them an existing
   * incident only takes the new reach.
   */
  changes?: string[];
}

/**
 * What `openIncidentFromFanoutAlert` sent the security team:
 * - `opened`: the opening incident email (a new incident, or one whose first
 *   email had never gone out)
 * - `updated`: a threaded update to the incident's existing email
 * - `unchanged`: nothing; the incident exists, was emailed, and no change
 *   lines were given
 * - `closed`: nothing; the incident is a false positive or closed
 * - `not_sent`: the email failed; the caller should tell the team another way
 */
export type FanoutIncidentEmail = 'opened' | 'updated' | 'unchanged' | 'closed' | 'not_sent';

export interface FanoutIncidentOutcome {
  incidentId: string;
  reference: string;
  created: boolean;
  email: FanoutIncidentEmail;
}
