/**
 * Which copies a LIVE removal may name. Pure functions, no I/O.
 *
 * Blast radius finds copies by what the forward's text claims (sender,
 * subject, a window, or a Message-ID), and a hostile email can steer that:
 * plant a fake forwarded-header block, or reuse a real email's Message-ID.
 * That is acceptable for a warning; it is not for a move. So
 * a live removal rests on an **anchor**, and names only copies that match
 * it on every rule below.
 *
 * 1. The anchor is the original message Phishy's original-message lookup
 *    found in the reporter's own mailbox, as Exchange stored it
 *    (`retrievedOriginal.identity`: Graph ID, Internet Message-ID, From
 *    address, subject; its received time). It is bound to THIS forward by
 *    the report's own top-level headers, as SES received them: the anchor's
 *    Internet Message-ID must be the report's single `In-Reply-To` ID, or,
 *    without one, its last `References` entry; and the report's own Subject
 *    (reply/forward prefixes removed) must match the anchor's. A
 *    Message-ID search must find it exactly once in the reporter's mailbox;
 *    the reporter's blast-radius row must hold it once, first, with the same
 *    stored values; Exchange's last verb on it must be "forwarded"; its
 *    normalized subject must not be empty.
 * 2. Two eligibility rules and no others (invariant 7).
 *    The sender-and-subject rule, below: with several anchors the scope is
 *    the union of each anchor's, every copy held to the anchor it matched.
 *    The sender-wave rule (`senderWaveOf`, `computeSenderWaveScope`;
 *    `campaignResponse.removal.senderWave`, off by default): at least two
 *    anchors from malicious reports in two different reporters' mailboxes,
 *    one sender, different subjects; then any copy from that sender in the
 *    wave's window, recorded with its own subject hash.
 *    Under the sender-and-subject rule a copy is eligible only when ALL hold: it has a
 *    mailbox ID and Graph ID; Exchange stored an Internet Message-ID for it
 *    (its own: recorded so the write broker moves that message and no
 *    other); its From address equals the anchor's (case aside); its
 *    normalized subject equals the anchor's exactly (`subjectKeyHash`); and
 *    it arrived within `sameMessageSpreadMinutes` of the anchor. The copy
 *    need NOT carry the anchor's Message-ID: real waves are sent as many
 *    separate messages (one per handful of Bcc recipients) within minutes,
 *    each with its own ID. Missing data is never a match.
 * 3. Copies that fail stay in the reach (warnings are unchanged) and are
 *    counted as excluded, never silently dropped.
 */

import type { BlastRadiusReport, CopyDetail } from '../graph/blast-radius.service';
import { stripReplyForwardPrefixes, subjectGroupKey, subjectKeyHash } from '../graph/subject.key';
import { stripAngleBrackets } from '../graph/trace.operations';
import type { ExtractedEmailData } from '../../types';
import type {
  IncidentReach,
  LiveCopyCheck,
  LiveRemovalBasis,
  RemovalAnchor,
  RemovalMailbox,
  RemovalScope,
} from './response.types';
import type { RemovalLimits } from './scope';
import { MAX_RECEIVED_WINDOW_MS } from '../graph-write/write.protocol';

export const DEFAULT_SAME_MESSAGE_SPREAD_MINUTES = 60;

export interface LiveRemovalRules {
  sameMessageSpreadMinutes: number;
}

/** Why a report gave no anchor (fixed words, for logs) */
export type AnchorRejection =
  | 'report_button'
  | 'no_original'
  | 'incomplete_identity'
  | 'not_the_forwarded_message'
  | 'no_blast_radius'
  | 'reporter_copy_not_found'
  | 'ambiguous_message_id'
  | 'uniqueness_unknown'
  | 'reporter_copy_differs'
  | 'not_forwarded_by_reporter';

const bare = (id: string): string => stripAngleBrackets(id.trim());

const sameId = (a: string | undefined, b: string | undefined): boolean =>
  a !== undefined && b !== undefined && bare(a) === bare(b);

/** Longest header value read; a longer one binds nothing */
const MAX_HEADER_CHARS = 20_000;

/**
 * The Message-IDs in a report's own top-level header (all lines with that
 * name, any case), bare and in order, or undefined when the header is too
 * long to read whole. Only the report's headers as SES received them are
 * read: never body text, never an attached message's headers.
 */
function headerIds(
  headers: Record<string, string> | undefined,
  name: string
): string[] | undefined {
  const wanted = name.toLowerCase();
  const ids: string[] = [];
  for (const [key, value] of Object.entries(headers ?? {})) {
    if (key.toLowerCase() !== wanted || typeof value !== 'string') {
      continue;
    }
    if (value.length > MAX_HEADER_CHARS) {
      return undefined;
    }
    for (const match of value.matchAll(/<([^<>\s]{1,460})>/g)) {
      ids.push(bare(match[1]));
    }
  }
  return ids;
}

/**
 * The Message-ID this report says it forwards: its single `In-Reply-To`
 * ID; or, when it has no `In-Reply-To`, only the LAST `References` ID (the
 * parent, RFC 5322). The other `References` entries may have been copied
 * from the original, whose sender wrote them, so they never bind. An
 * `In-Reply-To` naming more than one ID binds nothing.
 */
export function forwardedMessageId(
  headers: Record<string, string> | undefined
): string | undefined {
  const inReplyTo = headerIds(headers, 'In-Reply-To');
  if (inReplyTo === undefined || inReplyTo.length > 1) {
    return undefined;
  }
  if (inReplyTo.length === 1) {
    return inReplyTo[0];
  }
  const references = headerIds(headers, 'References');
  return references && references.length > 0 ? references[references.length - 1] : undefined;
}

/** Is `internetMessageId` the message this report's own headers say it forwards? */
export function namedByForward(
  headers: Record<string, string> | undefined,
  internetMessageId: string
): boolean {
  const named = forwardedMessageId(headers);
  return named !== undefined && named === bare(internetMessageId);
}

/**
 * The anchor this report supplies, or why it supplies none. Only values
 * Phishy's own lookups produced, and the report's own top-level headers,
 * are used; nothing from the forward's body text.
 */
export function anchorFromReport(
  emailData: Partial<
    Pick<ExtractedEmailData, 'retrievedOriginal' | 'userReport' | 'headers' | 'subject'>
  >,
  blastRadius: BlastRadiusReport | undefined
): { anchor: RemovalAnchor } | { rejected: AnchorRejection } {
  if (emailData.userReport) {
    return { rejected: 'report_button' };
  }
  const original = emailData.retrievedOriginal;
  if (!original) {
    return { rejected: 'no_original' };
  }
  const identity = original.identity;
  const receivedAt = Date.parse(original.receivedAt ?? '');
  if (
    !identity?.internetMessageId ||
    !identity.senderAddress ||
    identity.subject === undefined ||
    subjectGroupKey(identity.subject) === '' ||
    !Number.isFinite(receivedAt)
  ) {
    return { rejected: 'incomplete_identity' };
  }
  // Bound to THIS forward by its own headers: the ID its client wrote, and
  // its own subject (decoded, top level) agreeing with the stored one
  if (
    !namedByForward(emailData.headers, identity.internetMessageId) ||
    subjectGroupKey(stripReplyForwardPrefixes(emailData.subject)) !==
      subjectGroupKey(identity.subject)
  ) {
    return { rejected: 'not_the_forwarded_message' };
  }
  // Unique in the reporter's mailbox by a real Message-ID search
  if (identity.sameMessageIdCount === '2+') {
    return { rejected: 'ambiguous_message_id' };
  }
  if (identity.sameMessageIdCount !== '1') {
    return { rejected: 'uniqueness_unknown' };
  }
  const reporter = blastRadius?.reporterAddress?.toLowerCase();
  if (
    !blastRadius ||
    !reporter ||
    (blastRadius.status !== 'complete' && blastRadius.status !== 'partial')
  ) {
    return { rejected: 'no_blast_radius' };
  }
  const row = (blastRadius.recipients ?? []).find(
    r => r.address.toLowerCase() === reporter && r.mailbox === 'found'
  );
  const index = row?.messageIds?.indexOf(identity.messageId) ?? -1;
  if (!row?.mailboxId || index < 0) {
    return { rejected: 'reporter_copy_not_found' };
  }
  // A sender chooses the Message-ID: the reporter's mailbox must hold only
  // one message with it, or which one was forwarded is not known
  const withId = (row.copyDetails ?? []).filter(d =>
    sameId(d.internetMessageId, identity.internetMessageId)
  ).length;
  if (withId !== 1) {
    return { rejected: 'ambiguous_message_id' };
  }
  const subjectHash = subjectKeyHash(identity.subject);
  const detail = row.copyDetails?.[index];
  if (
    detail?.messageId !== identity.messageId ||
    !sameId(detail.internetMessageId, identity.internetMessageId) ||
    detail.senderAddress !== identity.senderAddress.toLowerCase() ||
    detail.subjectHash !== subjectHash
  ) {
    return { rejected: 'reporter_copy_differs' };
  }
  // The folder and last verb blast radius reports belong to the first copy
  if (index !== 0 || row.response !== 'forwarded') {
    return { rejected: 'not_forwarded_by_reporter' };
  }
  return {
    anchor: {
      mailboxId: row.mailboxId,
      messageId: identity.messageId,
      internetMessageId: identity.internetMessageId,
      senderAddress: identity.senderAddress.toLowerCase(),
      subject: identity.subject,
      subjectHash,
      receivedAt: new Date(receivedAt).toISOString(),
    },
  };
}

/** The received-time window around the anchor: anchor ± `sameMessageSpreadMinutes` */
export function anchorWindow(
  anchor: RemovalAnchor,
  rules: LiveRemovalRules
): { from: number; to: number } {
  const at = Date.parse(anchor.receivedAt);
  const span = rules.sameMessageSpreadMinutes * 60_000;
  return { from: at - span, to: at + span };
}

/**
 * Is this copy eligible: a stored Message-ID of its own, the anchor's sender
 * and exact subject, inside the window?
 */
export function copyEligible(
  detail: CopyDetail | undefined,
  messageId: string,
  anchor: RemovalAnchor,
  rules: LiveRemovalRules
): boolean {
  if (detail?.messageId !== messageId) {
    return false;
  }
  if (!detail.internetMessageId || bare(detail.internetMessageId) === '') {
    return false;
  }
  if (!detail.senderAddress || detail.senderAddress !== anchor.senderAddress) {
    return false;
  }
  if (!detail.subjectHash || detail.subjectHash !== anchor.subjectHash) {
    return false;
  }
  const received = Date.parse(detail.receivedAt ?? '');
  const window = anchorWindow(anchor, rules);
  return Number.isFinite(received) && received >= window.from && received <= window.to;
}

/**
 * The sender wave a set of anchors supports (sender-wave eligibility,
 * `campaignResponse.removal.senderWave`), or undefined. It needs at least two
 * qualifying anchors (from a malicious report, or every anchor once the
 * security team confirmed the incident) in two DIFFERENT reporters'
 * mailboxes, with the same sender address and at least two different
 * subjects, all received within `maxSpanHours` of each other. The window is
 * the first such anchor minus the spread to the last plus the spread. When
 * several senders qualify, the one with the most anchors (then the earliest)
 * is taken: one removal covers one sender.
 */
export function senderWaveOf(
  anchors: RemovalAnchor[],
  rules: LiveRemovalRules,
  options: { confirmed: boolean; maxSpanHours: number }
): SenderWave | undefined {
  const bySender = new Map<string, RemovalAnchor[]>();
  for (const anchor of anchors) {
    if (!options.confirmed && anchor.malicious !== true) {
      continue;
    }
    const at = Date.parse(anchor.receivedAt);
    if (!anchor.senderAddress || !Number.isFinite(at)) {
      continue;
    }
    bySender.set(anchor.senderAddress, [...(bySender.get(anchor.senderAddress) ?? []), anchor]);
  }
  const candidates: SenderWave[] = [];
  for (const [senderAddress, group] of bySender) {
    const times = group.map(anchor => Date.parse(anchor.receivedAt));
    const first = Math.min(...times);
    const last = Math.max(...times);
    const mailboxes = new Set(group.map(anchor => anchor.mailboxId));
    const subjects = new Set(group.map(anchor => anchor.subjectHash));
    if (
      mailboxes.size < 2 ||
      subjects.size < 2 ||
      last - first > options.maxSpanHours * 3_600_000
    ) {
      continue;
    }
    const span = rules.sameMessageSpreadMinutes * 60_000;
    // The write broker accepts a received window of at most 12 hours; a
    // wider wave falls back to the sender-and-subject rule (never a wider
    // write protocol)
    if (last + span - (first - span) > MAX_RECEIVED_WINDOW_MS) {
      continue;
    }
    candidates.push({
      senderAddress,
      anchors: group,
      from: first - span,
      to: last + span,
      anchorSubjects: subjects.size,
    });
  }
  candidates.sort((a, b) => b.anchors.length - a.anchors.length || a.from - b.from);
  return candidates[0];
}

/** A sender wave: the sender, the anchors it rests on and the window every copy is held to */
export interface SenderWave {
  senderAddress: string;
  anchors: RemovalAnchor[];
  from: number;
  to: number;
  anchorSubjects: number;
}

const SUBJECT_HASH = /^[0-9a-f]{64}$/;

/** Is this copy in the sender wave: its own Message-ID and subject hash, the wave's sender, in the window? */
export function copyInWave(
  detail: CopyDetail | undefined,
  messageId: string,
  wave: Pick<SenderWave, 'senderAddress' | 'from' | 'to'>
): boolean {
  if (detail?.messageId !== messageId) {
    return false;
  }
  if (!detail.internetMessageId || bare(detail.internetMessageId) === '') {
    return false;
  }
  if (!detail.senderAddress || detail.senderAddress !== wave.senderAddress) {
    return false;
  }
  if (!detail.subjectHash || !SUBJECT_HASH.test(detail.subjectHash)) {
    return false;
  }
  const received = Date.parse(detail.receivedAt ?? '');
  return Number.isFinite(received) && received >= wave.from && received <= wave.to;
}

/** For one copy: the check it is recorded with, or undefined when it is not eligible */
type CopyRule = (detail: CopyDetail | undefined, messageId: string) => LiveCopyCheck | undefined;

function collectScope(
  reach: IncidentReach,
  limits: RemovalLimits,
  rule: CopyRule
): {
  mailboxes: RemovalMailbox[];
  messageCount: number;
  excluded: number;
  distinct: number;
  first?: number;
  last?: number;
  skipped: RemovalScope['skipped'];
} {
  const skipped = { noIdentifiers: 0, alreadyPurged: 0, overMailboxCap: 0, overMessageCap: 0 };
  const mailboxes: RemovalMailbox[] = [];
  let messageCount = 0;
  let excluded = 0;
  let first: number | undefined;
  let last: number | undefined;
  const distinct = new Set<string>();

  for (const recipient of reach.recipients) {
    if (recipient.mailbox !== 'found') {
      continue;
    }
    if (recipient.folder === 'recoverable') {
      skipped.alreadyPurged += 1;
      continue;
    }
    const ids = recipient.messageIds ?? [];
    if (!recipient.mailboxId || ids.length === 0) {
      skipped.noIdentifiers += 1;
      continue;
    }
    const eligible: Array<{ check: LiveCopyCheck; at: number }> = [];
    ids.forEach((id, index) => {
      const detail = recipient.copyDetails?.[index];
      const check = rule(detail, id);
      if (!check) {
        excluded += 1;
        return;
      }
      eligible.push({ at: Date.parse(detail?.receivedAt ?? ''), check });
    });
    if (eligible.length === 0) {
      continue;
    }
    if (mailboxes.length >= limits.maxMailboxes) {
      skipped.overMailboxCap += 1;
      continue;
    }
    if (messageCount + eligible.length > limits.maxMessages) {
      skipped.overMessageCap += 1;
      continue;
    }
    for (const copy of eligible) {
      distinct.add(bare(copy.check.internetMessageId));
      first = first === undefined ? copy.at : Math.min(first, copy.at);
      last = last === undefined ? copy.at : Math.max(last, copy.at);
    }
    mailboxes.push({
      address: recipient.address.toLowerCase(),
      mailboxId: recipient.mailboxId,
      messageIds: eligible.map(copy => copy.check.messageId),
      verify: eligible.map(copy => copy.check),
      folder: recipient.folder ?? 'unknown',
      ...(recipient.isRead !== undefined ? { isRead: recipient.isRead } : {}),
    });
    messageCount += eligible.length;
  }
  return { mailboxes, messageCount, excluded, distinct: distinct.size, first, last, skipped };
}

function scopeFrom(
  reach: IncidentReach,
  limits: RemovalLimits,
  collected: ReturnType<typeof collectScope>,
  live: LiveRemovalBasis
): RemovalScope {
  return {
    kind: 'remove_messages',
    mode: 'live',
    live: {
      ...live,
      distinctMessages: collected.distinct,
      ...(collected.first !== undefined
        ? { firstReceivedAt: new Date(collected.first).toISOString() }
        : {}),
      ...(collected.last !== undefined
        ? { lastReceivedAt: new Date(collected.last).toISOString() }
        : {}),
      excluded: collected.excluded,
    },
    mailboxes: collected.mailboxes,
    messageCount: collected.messageCount,
    limits: { maxMailboxes: limits.maxMailboxes, maxMessages: limits.maxMessages },
    skipped: collected.skipped,
    ...(reach.lookedUpAt ? { reachLookedUpAt: reach.lookedUpAt } : {}),
  };
}

/** The anchors to compute from: one, or several (oldest first), never empty */
function anchorList(anchors: RemovalAnchor | RemovalAnchor[]): RemovalAnchor[] {
  const list = Array.isArray(anchors) ? anchors : [anchors];
  return [...list].sort((a, b) => Date.parse(a.receivedAt) - Date.parse(b.receivedAt));
}

/**
 * The live removal scope under the sender-and-subject rule: only eligible
 * copies, per mailbox, each with what the write broker must re-verify. With
 * several anchors it is the union of each anchor's scope: a copy is
 * eligible when it matches ANY anchor (that anchor's sender, exact subject
 * and spread), and is recorded with that anchor's values (the first
 * matching anchor, oldest first). Same caps and skips as
 * `computeRemovalScope`, plus the count of copies the lookup matched but
 * that are not eligible.
 */
export function computeLiveRemovalScope(
  reach: IncidentReach,
  limits: RemovalLimits,
  anchors: RemovalAnchor | RemovalAnchor[],
  rules: LiveRemovalRules
): RemovalScope {
  const list = anchorList(anchors);
  const windows = list.map(anchor => {
    const window = anchorWindow(anchor, rules);
    return {
      anchor,
      receivedFrom: new Date(window.from).toISOString(),
      receivedTo: new Date(window.to).toISOString(),
    };
  });
  const collected = collectScope(reach, limits, (detail, id) => {
    const match = windows.find(w => copyEligible(detail, id, w.anchor, rules));
    if (!match || !detail?.internetMessageId) {
      return undefined;
    }
    return {
      messageId: id,
      internetMessageId: detail.internetMessageId,
      senderAddress: match.anchor.senderAddress,
      subjectHash: match.anchor.subjectHash,
      receivedFrom: match.receivedFrom,
      receivedTo: match.receivedTo,
    };
  });
  return scopeFrom(reach, limits, collected, {
    anchor: list[0],
    ...(list.length > 1 ? { anchors: list } : {}),
    match: 'sender_subject',
    sameMessageSpreadMinutes: rules.sameMessageSpreadMinutes,
    excluded: 0,
  });
}

/**
 * The live removal scope under sender-wave eligibility: every copy from the
 * wave's sender that arrived in its window, whatever its subject, each
 * recorded with its OWN Internet Message-ID and subject hash (so the write
 * broker re-verifies the copy it was shown, not the anchor's subject).
 * `otherSubjectCopies` counts the included copies whose subject no anchor
 * has: the approver is shown them separately.
 */
export function computeSenderWaveScope(
  reach: IncidentReach,
  limits: RemovalLimits,
  wave: SenderWave,
  rules: LiveRemovalRules
): RemovalScope {
  const list = anchorList(wave.anchors);
  const reported = new Set(list.map(anchor => anchor.subjectHash));
  const receivedFrom = new Date(wave.from).toISOString();
  const receivedTo = new Date(wave.to).toISOString();
  let otherSubjectCopies = 0;
  const collected = collectScope(reach, limits, (detail, id) => {
    if (!copyInWave(detail, id, wave) || !detail?.internetMessageId || !detail.subjectHash) {
      return undefined;
    }
    return {
      messageId: id,
      internetMessageId: detail.internetMessageId,
      senderAddress: wave.senderAddress,
      subjectHash: detail.subjectHash,
      receivedFrom,
      receivedTo,
    };
  });
  for (const mailbox of collected.mailboxes) {
    for (const check of mailbox.verify ?? []) {
      if (!reported.has(check.subjectHash)) {
        otherSubjectCopies += 1;
      }
    }
  }
  return scopeFrom(reach, limits, collected, {
    anchor: list[0],
    anchors: list,
    match: 'sender_wave',
    wave: {
      senderAddress: wave.senderAddress,
      receivedFrom,
      receivedTo,
      anchorSubjects: wave.anchorSubjects,
    },
    otherSubjectCopies,
    sameMessageSpreadMinutes: rules.sameMessageSpreadMinutes,
    excluded: 0,
  });
}
