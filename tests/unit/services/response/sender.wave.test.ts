/**
 * Sender waves: a wave that gives every recipient its own subject.
 *
 * - Linking (`linkBySender`, migration 007): malicious reports of one exact
 *   sender address with different subjects become one incident.
 * - The sender-wave lookup: the incident's reach covers everything that
 *   sender delivered in the wave's window.
 * - Removal: the union of every anchor's scope (always), and sender-wave
 *   eligibility (`removal.senderWave`) once two people's reported copies with
 *   different subjects are confirmed; the executor sends only checks that
 *   say what the scope's basis says.
 *
 * In-memory store, recording mailer, stub write broker. Invented data only.
 */

import {
  CampaignReportInput,
  CampaignResponseService,
} from '../../../../src/services/response/campaign.response.service';
import type {
  BlastRadiusRecipient,
  BlastRadiusReport,
  CopyDetail,
} from '../../../../src/services/graph/blast-radius.service';
import type { CampaignResponseConfig } from '../../../../src/config/schema';
import { DEFAULT_ALREADY_CLICKED_INSTRUCTIONS } from '../../../../src/config/schema';
import type { RemovalExecutor } from '../../../../src/services/response/executors';
import { LiveRemovalExecutor } from '../../../../src/services/response/live.removal.executor';
import {
  computeLiveRemovalScope,
  computeSenderWaveScope,
  senderWaveOf,
} from '../../../../src/services/response/removal.eligibility';
import type {
  ActionResult,
  RemovalAnchor,
  RemovalScope,
  ResponseAction,
} from '../../../../src/services/response/response.types';
import { mergeReach } from '../../../../src/services/response/scope';
import type { RemoveMessagesParams } from '../../../../src/services/graph-write/write.protocol';
import { subjectKeyHash } from '../../../../src/services/graph/subject.key';
import { FakeResponseStore } from './fake.store';

const SAFE = ['example.com'];
const TEAM = ['security@example.com'];
const SENDER = 'info@examp1e-wave.test';
const MAILBOX = (n: number): string => `${String(n).padStart(8, '0')}-2222-4222-8222-222222222222`;
const RULES = { sameMessageSpreadMinutes: 60 };
const LIMITS = { maxMailboxes: 500, maxMessages: 1000 };
const T0 = Date.parse('2026-12-21T19:00:00.000Z');
const at = (minutes: number): string => new Date(T0 + minutes * 60_000).toISOString();
const subjectOf = (n: number): string => `Mastering Topic ${n} #AB${1000 + n}`;
const imidOf = (n: number): string => `<wave-${n}@mail.examp1e-wave.test>`;

function copy(n: number, extra: Partial<CopyDetail> = {}): CopyDetail {
  return {
    messageId: `AAMkAG-${n}`,
    internetMessageId: imidOf(n),
    senderAddress: SENDER,
    subjectHash: subjectKeyHash(subjectOf(n)),
    receivedAt: at(n),
    ...extra,
  };
}

/** Recipient n holds copy n (its own subject), arriving n minutes after T0 */
function row(n: number, extra: Partial<BlastRadiusRecipient> = {}): BlastRadiusRecipient {
  return {
    address: `person${n}@example.com`,
    mailbox: 'found',
    folder: 'inbox',
    isRead: false,
    response: 'none',
    mailboxId: MAILBOX(n),
    messageIds: [`AAMkAG-${n}`],
    copyDetails: [copy(n)],
    receivedAt: at(n),
    ...extra,
  };
}

function anchorOf(n: number, extra: Partial<RemovalAnchor> = {}): RemovalAnchor {
  return {
    mailboxId: MAILBOX(n),
    messageId: `AAMkAG-${n}`,
    internetMessageId: imidOf(n),
    senderAddress: SENDER,
    subject: subjectOf(n),
    subjectHash: subjectKeyHash(subjectOf(n)),
    receivedAt: at(n),
    malicious: true,
    ...extra,
  };
}

function report(
  recipients: BlastRadiusRecipient[],
  extra: Partial<BlastRadiusReport> = {}
): BlastRadiusReport {
  return {
    status: 'complete',
    route: 'trace',
    matchedBy: 'senderSubject',
    totals: { recipients: recipients.length, read: 0, replied: 0, forwarded: 0 },
    recipients,
    lookedUpAt: at(30),
    ...extra,
  };
}

describe('sender-wave eligibility (pure)', () => {
  it('needs two qualifying anchors in two different mailboxes with different subjects', () => {
    expect(senderWaveOf([anchorOf(1)], RULES, { confirmed: false, maxSpanHours: 4 })).toBe(
      undefined
    );
    // Same mailbox twice: one person's word is not a wave
    expect(
      senderWaveOf([anchorOf(1), anchorOf(2, { mailboxId: MAILBOX(1) })], RULES, {
        confirmed: false,
        maxSpanHours: 4,
      })
    ).toBe(undefined);
    // Same subject: the sender-and-subject rule already covers it
    expect(
      senderWaveOf(
        [anchorOf(1), anchorOf(2, { subject: subjectOf(1), subjectHash: anchorOf(1).subjectHash })],
        RULES,
        { confirmed: false, maxSpanHours: 4 }
      )
    ).toBe(undefined);
    const wave = senderWaveOf([anchorOf(1), anchorOf(5)], RULES, {
      confirmed: false,
      maxSpanHours: 4,
    });
    expect(wave).toMatchObject({ senderAddress: SENDER, anchorSubjects: 2 });
    expect(new Date(wave!.from).toISOString()).toBe(at(1 - 60));
    expect(new Date(wave!.to).toISOString()).toBe(at(5 + 60));
  });

  it('counts only anchors from malicious reports, unless the team confirmed the incident', () => {
    const anchors = [anchorOf(1), anchorOf(2, { malicious: false })];
    expect(senderWaveOf(anchors, RULES, { confirmed: false, maxSpanHours: 4 })).toBe(undefined);
    expect(senderWaveOf(anchors, RULES, { confirmed: true, maxSpanHours: 4 })).toBeDefined();
    // An anchor stored by an earlier version carries no flag: it does not count
    const legacy = [anchorOf(1), { ...anchorOf(2), malicious: undefined }];
    expect(senderWaveOf(legacy, RULES, { confirmed: false, maxSpanHours: 4 })).toBe(undefined);
  });

  it('refuses anchors further apart than the link window, and anchors of different senders', () => {
    expect(
      senderWaveOf([anchorOf(1), anchorOf(2, { receivedAt: at(5 * 60) })], RULES, {
        confirmed: false,
        maxSpanHours: 4,
      })
    ).toBe(undefined);
    expect(
      senderWaveOf(
        [anchorOf(1), anchorOf(2, { senderAddress: 'other@examp1e-wave.test' })],
        RULES,
        {
          confirmed: false,
          maxSpanHours: 4,
        }
      )
    ).toBe(undefined);
  });

  it('records each copy with its OWN Message-ID and subject hash, the wave sender and window', () => {
    const wave = senderWaveOf([anchorOf(1), anchorOf(2)], RULES, {
      confirmed: false,
      maxSpanHours: 4,
    })!;
    const reach = mergeReach(
      undefined,
      report([
        row(1),
        row(2),
        row(3), // a subject nobody reported, same sender, in the window
        row(4, { copyDetails: [copy(4, { senderAddress: 'someone@else.test' })] }),
        row(5, { copyDetails: [copy(5, { receivedAt: at(200) })] }), // outside the window
        row(6, { copyDetails: [copy(6, { internetMessageId: undefined })] }),
      ]),
      true
    );
    const scope = computeSenderWaveScope(reach, LIMITS, wave, RULES);
    expect(scope.live).toMatchObject({
      match: 'sender_wave',
      otherSubjectCopies: 1,
      excluded: 3,
      wave: { senderAddress: SENDER, receivedFrom: at(-59), receivedTo: at(62) },
    });
    expect(scope.mailboxes.map(m => m.address)).toEqual([
      'person1@example.com',
      'person2@example.com',
      'person3@example.com',
    ]);
    const third = scope.mailboxes[2].verify![0];
    expect(third).toEqual({
      messageId: 'AAMkAG-3',
      internetMessageId: imidOf(3),
      senderAddress: SENDER,
      subjectHash: subjectKeyHash(subjectOf(3)),
      receivedFrom: at(-59),
      receivedTo: at(62),
    });
  });

  it('the union of anchored scopes: a copy matching any anchor, held to that anchor', () => {
    // Two anchors with one subject each; copies 1 and 2 match one each,
    // copy 3 (another subject) matches neither
    const reach = mergeReach(undefined, report([row(1), row(2), row(3)]), true);
    const scope = computeLiveRemovalScope(reach, LIMITS, [anchorOf(2), anchorOf(1)], RULES);
    expect(scope.live).toMatchObject({ match: 'sender_subject', excluded: 1 });
    // Oldest anchor first
    expect(scope.live?.anchor.messageId).toBe('AAMkAG-1');
    expect(scope.live?.anchors?.map(a => a.messageId)).toEqual(['AAMkAG-1', 'AAMkAG-2']);
    const checks = scope.mailboxes.flatMap(m => m.verify ?? []);
    expect(checks.map(c => c.subjectHash)).toEqual([
      subjectKeyHash(subjectOf(1)),
      subjectKeyHash(subjectOf(2)),
    ]);
    expect(checks[1]).toMatchObject({ receivedFrom: at(2 - 60), receivedTo: at(2 + 60) });
  });
});

describe('the reach merge keeps copies an earlier lookup found', () => {
  it('adds the newer row, keeping the older row’s other copies with their details', () => {
    const wide = report([
      row(1, {
        messageIds: ['AAMkAG-1', 'AAMkAG-1b'],
        copyDetails: [copy(1), copy(1, { messageId: 'AAMkAG-1b', subjectHash: 'f'.repeat(64) })],
      }),
    ]);
    const narrow = report([row(1)]);
    const merged = mergeReach(mergeReach(undefined, wide, true), narrow, true);
    expect(merged.recipients[0].messageIds).toEqual(['AAMkAG-1', 'AAMkAG-1b']);
    expect(merged.recipients[0].copyDetails?.[1].subjectHash).toBe('f'.repeat(64));
  });

  it('does not mix copies of different mailboxes', () => {
    const merged = mergeReach(
      mergeReach(undefined, report([row(1)]), true),
      report([row(1, { mailboxId: MAILBOX(50), messageIds: ['AAMkAG-50'], copyDetails: [] })]),
      true
    );
    expect(merged.recipients[0].messageIds).toEqual(['AAMkAG-50']);
  });
});

describe('the executor sends only checks that say what the basis says', () => {
  function stub() {
    const calls: RemoveMessagesParams[] = [];
    const client = {
      removeMessages: jest.fn(async (params: RemoveMessagesParams) => {
        calls.push(params);
        return {
          ok: true as const,
          result: {
            mailboxes: params.mailboxes.map(m => ({
              mailboxId: m.mailboxId,
              messages: m.messages.map(x => ({
                messageId: x.messageId,
                outcome: 'moved' as const,
              })),
            })),
            bounds: {
              maxMailboxes: 50,
              maxMessagesPerMailbox: 5,
              maxMessages: 100,
              budgetMs: params.budgetMs,
              concurrency: 4,
            },
            durationMs: 1,
          },
        };
      }),
    };
    return { calls, executor: new LiveRemovalExecutor({ client }) };
  }
  const actionFor = (scope: RemovalScope): ResponseAction => ({
    id: '9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d',
    incidentId: 'incident-1',
    reference: 'PHY-AAAA-BBBB-CCCC-DDDD',
    type: 'remove_messages',
    status: 'approved',
    authorization: 'approve',
    scope,
    scopeHash: 'hash',
    proposedAt: new Date(),
    expiresAt: new Date(Date.now() + 3_600_000),
    approvedBy: TEAM[0],
  });

  it('a sender-wave scope: each copy with its own subject hash, inside the wave window', async () => {
    const wave = senderWaveOf([anchorOf(1), anchorOf(2)], RULES, {
      confirmed: false,
      maxSpanHours: 4,
    })!;
    const reach = mergeReach(undefined, report([row(1), row(2), row(3)]), true);
    const scope = computeSenderWaveScope(reach, LIMITS, wave, RULES);
    const { calls, executor } = stub();
    const result = await executor.execute(actionFor(scope), scope, reach);
    const sent = calls.flatMap(c => c.mailboxes.flatMap(m => m.messages));
    expect(sent.map(m => m.expectedSubjectSha256)).toEqual(
      [1, 2, 3].map(n => subjectKeyHash(subjectOf(n)))
    );
    expect(new Set(sent.map(m => m.expectedSenderAddress))).toEqual(new Set([SENDER]));
    expect(result.removalOutcome?.moved).toBe(3);
  });

  it('refuses a stored sender-wave check that names another sender or a wider window', async () => {
    const wave = senderWaveOf([anchorOf(1), anchorOf(2)], RULES, {
      confirmed: false,
      maxSpanHours: 4,
    })!;
    const reach = mergeReach(undefined, report([row(1), row(2), row(3)]), true);
    const scope = computeSenderWaveScope(reach, LIMITS, wave, RULES);
    const tampered = structuredClone(scope);
    tampered.mailboxes[0].verify![0].senderAddress = 'someone@else.test';
    tampered.mailboxes[1].verify![0].receivedTo = at(600);
    const { calls, executor } = stub();
    const result = await executor.execute(actionFor(tampered), tampered, reach);
    const sent = calls.flatMap(c => c.mailboxes.flatMap(m => m.messages.map(x => x.messageId)));
    expect(sent).toEqual(['AAMkAG-3']);
    expect(result.removalOutcome?.notAttempted).toBe(2);
  });

  it('a union scope: a check from any listed anchor is sent, one from no anchor is not', async () => {
    const reach = mergeReach(undefined, report([row(1), row(2)]), true);
    const scope = computeLiveRemovalScope(reach, LIMITS, [anchorOf(1), anchorOf(2)], RULES);
    const forged = structuredClone(scope);
    forged.mailboxes[1].verify![0].subjectHash = subjectKeyHash('Something else');
    const { calls, executor } = stub();
    await executor.execute(actionFor(forged), forged, reach);
    expect(calls.flatMap(c => c.mailboxes.flatMap(m => m.messages.map(x => x.messageId)))).toEqual([
      'AAMkAG-1',
    ]);
  });
});

// ---------------------------------------------------------------------------
// The whole path through CampaignResponseService
// ---------------------------------------------------------------------------

function config(overrides: Partial<CampaignResponseConfig> = {}): CampaignResponseConfig {
  return {
    enabled: true,
    audience: 'recipients',
    employeeWarning: 'approve',
    distributionWarning: 'auto',
    approvalTtlHours: 4,
    maxWarningsPerCampaign: 100,
    maxRemovalMailboxes: 500,
    maxRemovalMessages: 1000,
    updateIntervalMinutes: 30,
    reachThreshold: 0,
    alreadyClickedInstructions: DEFAULT_ALREADY_CLICKED_INSTRUCTIONS,
    timeZone: 'UTC',
    linkBySender: true,
    ...overrides,
  };
}

function recordingExecutor(): RemovalExecutor {
  return {
    name: 'fake_write_removal',
    changesMailboxes: true,
    execute: jest.fn(async (_action, approved): Promise<ActionResult> => ({
      executor: 'fake_write_removal',
      dryRun: false,
      summary: ['Removed.'],
      removed: approved.mailboxes.map(m => ({ mailboxId: m.mailboxId, messages: 1 })),
    })),
  };
}

function setup(
  cfg: Partial<CampaignResponseConfig> = {},
  options: {
    waveLookup?: BlastRadiusReport;
    removal?: boolean;
    sleep?: (ms: number) => Promise<void>;
  } = {}
) {
  let now = new Date(at(20));
  const clock = (): Date => now;
  const store = new FakeResponseStore(clock);
  const sent: Array<{ to: string; subject: string; text: string }> = [];
  let n = 0;
  const mailer = {
    sendEmail: jest.fn(async (to: string, subject: string, _html: string, text: string) => {
      sent.push({ to, subject, text });
      return { success: true, messageId: `ses-${++n}` };
    }),
    sendThreadedEmail: jest.fn(
      async (recipients: string[], subject: string, _html: string, text: string) => {
        sent.push({ to: recipients[0], subject, text });
        return { success: true, messageId: `ses-${++n}` };
      }
    ),
  };
  const senderWaveLookup = jest.fn(async () => options.waveLookup ?? report([]));
  let refs = 0;
  const service = new CampaignResponseService({
    store: store.asStore(),
    mailer,
    config: config(cfg),
    safeDomains: SAFE,
    securityTeam: TEAM,
    commandsEnabled: true,
    legacyAlert: jest.fn().mockResolvedValue(true),
    markCampaignAlerted: jest.fn().mockResolvedValue(undefined),
    ...(options.removal ? { removalExecutor: recordingExecutor() } : {}),
    senderWaveLookup,
    now: clock,
    sleep: options.sleep ?? (async () => undefined),
    newReference: () =>
      `PHY-WAVE-BBBB-CCCC-${'ABCDEFGHJKMNPQRS'[++refs % 16]}${'2345'[refs % 4]}XA`,
  });
  return {
    service,
    store,
    sent,
    senderWaveLookup,
    advance: (ms: number): void => {
      now = new Date(now.getTime() + ms);
    },
  };
}

/**
 * Report n of the wave: its own subject (so its own campaign), reporter n,
 * one report so far, below the campaign alert's own threshold; with
 * `anchored`, what a live removal needs (the reporter's own copy, bound by
 * In-Reply-To, marked forwarded).
 */
function waveReport(
  n: number,
  options: { anchored?: boolean; verdict?: string; sender?: string } = {}
): CampaignReportInput {
  const sender = options.sender ?? SENDER;
  const reporter = `reporter${n}@example.com`;
  const reporterRow: BlastRadiusRecipient = {
    ...row(n, { address: reporter, response: 'forwarded', isRead: true }),
    copyDetails: [copy(n, { senderAddress: sender })],
  };
  return {
    match: {
      campaignId: `campaign-${n}`,
      signature: `sig${String(n).padStart(13, '0')}`,
      detectionCount: 1,
      uniqueRecipientCount: 1,
      hoursActive: 0.1,
      shouldAlert: false,
    },
    campaign: {
      id: `campaign-${n}`,
      campaignSignature: `sig${String(n).padStart(13, '0')}`,
      senderDomain: 'example.com',
      subjectPattern: `topic ${n}`,
      detectionCount: 1,
      uniqueRecipients: [reporter],
      riskLevel: 'critical',
      sampleIndicators: [],
      firstSeenAt: new Date(at(n + 1)),
      lastSeenAt: new Date(at(n + 1)),
      isActive: true,
    },
    risk: {
      verdict: options.verdict ?? 'bec',
      riskScore: 92,
      riskLevel: 'critical',
      reasons: ['Shares links with earlier reports'],
      confidenceBasis: 'model',
    },
    analysis: { summary: 'A generic business lure with a per-recipient subject.', indicators: [] },
    emailData: {
      subject: `FW: ${subjectOf(n)}`,
      forwardedHeaders: {
        'Original-From': `Info <${sender}>`,
        'Original-Subject': subjectOf(n),
      },
      ...(options.anchored
        ? {
            headers: { 'In-Reply-To': imidOf(n) },
            retrievedOriginal: {
              location: 'mailbox' as const,
              receivedAt: at(n),
              headers: [],
              headersTruncated: false,
              identity: {
                messageId: `AAMkAG-${n}`,
                internetMessageId: imidOf(n),
                senderAddress: sender,
                subject: subjectOf(n),
                sameMessageIdCount: '1' as const,
              },
            },
          }
        : {}),
    },
    blastRadius: report([reporterRow], {
      reporterAddress: reporter,
      criteria: {
        senderAddress: sender,
        subject: subjectOf(n),
        receivedFrom: at(-600),
        receivedTo: at(60),
      },
    }),
    blastRadiusEnabled: true,
  };
}

describe('linking reports by sender', () => {
  it('opens one incident when one sender’s campaigns reach 3 reports from 2 people', async () => {
    const { service, store, sent } = setup();
    expect(await service.handleCampaignReport(waveReport(1))).toBe('below_threshold');
    expect(await service.handleCampaignReport(waveReport(2))).toBe('below_threshold');
    expect(await service.handleCampaignReport(waveReport(3))).toBe('opened');
    expect(store.incidents).toHaveLength(1);
    const incident = store.incidents[0];
    expect(incident.reportCount).toBe(3);
    expect(incident.summary.wave).toMatchObject({
      senderAddress: SENDER,
      campaigns: 3,
      reports: 3,
      reporters: 3,
    });
    expect(incident.summary.reporters?.sort()).toEqual([
      'reporter1@example.com',
      'reporter2@example.com',
      'reporter3@example.com',
    ]);
    expect(incident.summary.detectedBy).toContain('across 3 different subjects');
    expect(store.waveMembers.every(m => m.incidentId === incident.id)).toBe(true);
    expect(store.audit.find(e => e.event === 'campaign_linked')?.detail).toEqual({
      basis: 'sender_address',
      campaigns: 2,
    });
    const email = sent.find(e => TEAM.includes(e.to))!;
    expect(email.text).toContain('Grouped by sender');
    expect(email.text).toContain('Subjects in this wave');
    expect(email.text).toContain('Mastering Topic 2 #AB1002');
  });

  it('is off by default: each subject stays its own campaign', async () => {
    const { service, store } = setup({ linkBySender: undefined });
    for (const n of [1, 2, 3]) {
      expect(await service.handleCampaignReport(waveReport(n))).toBe('below_threshold');
    }
    expect(store.incidents).toEqual([]);
    expect(store.waveMembers).toEqual([]);
  });

  it('links a later report with another subject to the open incident and counts it', async () => {
    const { service, store, sent, advance } = setup();
    for (const n of [1, 2, 3]) {
      await service.handleCampaignReport(waveReport(n));
    }
    advance(31 * 60_000);
    expect(await service.handleCampaignReport(waveReport(4))).toBe('updated');
    expect(store.incidents).toHaveLength(1);
    expect(store.incidents[0].reportCount).toBe(4);
    expect(store.incidents[0].summary.wave?.campaigns).toBe(4);
    expect(sent[sent.length - 1].text).toContain(
      'A report with another subject from the same sender was linked to this incident (4 different subjects from that sender so far).'
    );
    // A second report of a linked campaign finds the incident through its link
    advance(31 * 60_000);
    const again = waveReport(4);
    again.match.detectionCount = 2;
    again.campaign.uniqueRecipients = ['reporter4@example.com', 'reporter9@example.com'];
    await service.handleCampaignReport(again);
    expect(store.incidents).toHaveLength(1);
    expect(store.incidents[0].reportCount).toBe(5);
  });

  it('never links a report that is not malicious, or a sender on a safe domain', async () => {
    const { service, store } = setup();
    await service.handleCampaignReport(waveReport(1));
    await service.handleCampaignReport(waveReport(2, { verdict: 'suspicious' }));
    await service.handleCampaignReport(waveReport(3, { sender: 'colleague@example.com' }));
    expect(store.incidents).toEqual([]);
    expect(store.waveMembers.map(m => m.senderAddress)).toEqual([SENDER]);
  });

  it('does not link reports further apart than the link window', async () => {
    const { service, store, advance } = setup({ linkWindowHours: 1 });
    await service.handleCampaignReport(waveReport(1));
    await service.handleCampaignReport(waveReport(2));
    advance(2 * 3_600_000);
    expect(await service.handleCampaignReport(waveReport(3))).toBe('below_threshold');
    expect(store.incidents).toEqual([]);
  });

  it('without migration 007, behaves exactly as with linking off', async () => {
    const { service, store } = setup();
    store.waveUnavailable = true;
    for (const n of [1, 2, 3]) {
      expect(await service.handleCampaignReport(waveReport(n))).toBe('below_threshold');
    }
    expect(store.incidents).toEqual([]);
  });
});

describe('the sender-wave lookup', () => {
  it('reads the sender’s whole window when the wave opens, and adds what it finds', async () => {
    const { service, store, senderWaveLookup } = setup(
      {},
      { waveLookup: report([row(7), row(8)], { matchedBy: 'sender' }) }
    );
    for (const n of [1, 2, 3]) {
      await service.handleCampaignReport(waveReport(n, { anchored: true }));
    }
    expect(senderWaveLookup).toHaveBeenCalledTimes(1);
    const [key] = senderWaveLookup.mock.calls[0] as unknown as [
      { senderAddress: string; receivedFrom: Date; receivedTo: Date },
    ];
    expect(key.senderAddress).toBe(SENDER);
    // From the earliest reported copy minus the spread to the latest report plus it
    expect(key.receivedFrom.toISOString()).toBe(at(1 - 60));
    expect(key.receivedTo.getTime()).toBeLessThanOrEqual(Date.parse(at(20)));
    const addresses = store.incidents[0].reach.recipients.map(r => r.address);
    expect(addresses).toEqual(
      expect.arrayContaining(['person7@example.com', 'person8@example.com'])
    );
  });

  it('is not run until a reported copy from that sender is confirmed (a claimed sender never widens it)', async () => {
    const { service, store, senderWaveLookup } = setup({}, { waveLookup: report([row(7)]) });
    for (const n of [1, 2, 3]) {
      await service.handleCampaignReport(waveReport(n));
    }
    expect(store.incidents).toHaveLength(1);
    expect(senderWaveLookup).not.toHaveBeenCalled();
  });

  it('is not run for an incident of one subject', async () => {
    const { service, senderWaveLookup } = setup();
    const single = waveReport(1);
    single.match = { ...single.match, detectionCount: 3, shouldAlert: true };
    await service.handleCampaignReport(single);
    expect(senderWaveLookup).not.toHaveBeenCalled();
  });
});

describe('removal across a wave', () => {
  // The wave lookup found copy 7: same sender, a subject nobody reported
  const wide = report([row(1), row(2), row(3), row(7)], { matchedBy: 'sender' });

  it('with senderWave, covers every copy from the sender in the window, whatever its subject', async () => {
    const { service, store, sent } = setup(
      { removal: { mode: 'live', senderWave: true } },
      { waveLookup: wide, removal: true }
    );
    for (const n of [1, 2, 3]) {
      await service.handleCampaignReport(waveReport(n, { anchored: true }));
    }
    const removal = store.actions.find(
      a => a.type === 'remove_messages' && a.status === 'proposed'
    );
    expect(removal).toBeDefined();
    const scope = removal!.scope as RemovalScope;
    expect(scope.live?.match).toBe('sender_wave');
    expect(scope.live?.otherSubjectCopies).toBe(1);
    expect(scope.mailboxes.map(m => m.address)).toContain('person7@example.com');
    const text = sent.find(e => TEAM.includes(e.to))!.text;
    expect(text).toContain('WHATEVER ITS SUBJECT');
    expect(text).toContain('1 of these copies have a subject nobody reported');
  });

  it('without senderWave, the union of the reported copies’ scopes: unreported subjects stay', async () => {
    const { service, store } = setup(
      { removal: { mode: 'live' } },
      { waveLookup: wide, removal: true }
    );
    for (const n of [1, 2, 3]) {
      await service.handleCampaignReport(waveReport(n, { anchored: true }));
    }
    const removal = store.actions.find(
      a => a.type === 'remove_messages' && a.status === 'proposed'
    );
    const scope = removal!.scope as RemovalScope;
    expect(scope.live?.match).toBe('sender_subject');
    expect(scope.live?.anchors).toHaveLength(3);
    const named = scope.mailboxes.map(m => m.address);
    expect(named).toEqual(
      expect.arrayContaining(['person1@example.com', 'person2@example.com', 'person3@example.com'])
    );
    expect(named).not.toContain('person7@example.com');
    expect(store.incidents[0].summary.removalAnchors).toHaveLength(3);
  });

  it('a later anchor qualifying the wave is proposed at once, inside the update interval', async () => {
    const { service, store, sent, advance } = setup(
      { removal: { mode: 'live', senderWave: true } },
      { waveLookup: wide, removal: true }
    );
    // Only report 1 is anchored when the wave opens: no sender wave yet
    await service.handleCampaignReport(waveReport(1, { anchored: true }));
    await service.handleCampaignReport(waveReport(2));
    await service.handleCampaignReport(waveReport(3));
    const first = store.actions.find(a => a.type === 'remove_messages' && a.status === 'proposed');
    expect((first!.scope as RemovalScope).live?.match).toBe('sender_subject');
    advance(5 * 60_000);
    // Report 5 brings a second person's reported copy with another subject
    expect(await service.handleCampaignReport(waveReport(5, { anchored: true }))).toBe('updated');
    const latest = store.actions.find(a => a.type === 'remove_messages' && a.status === 'proposed');
    expect((latest!.scope as RemovalScope).live?.match).toBe('sender_wave');
    expect(sent[sent.length - 1].text).toContain(
      "Reported copies with different subjects from the same sender are now confirmed in two people's mailboxes"
    );
  });
});

describe('review follow-ups', () => {
  it('counts each report in the window, never a campaign’s lifetime totals or reporters', async () => {
    const { service, store } = setup();
    // Two old campaigns with long histories: one new report each
    for (const n of [1, 2]) {
      const input = waveReport(n);
      input.match.detectionCount = 40;
      input.campaign.uniqueRecipients = Array.from(
        { length: 9 },
        (_, i) => `old${n}-${i}@example.com`
      );
      expect(await service.handleCampaignReport(input)).toBe('below_threshold');
    }
    expect(store.waveMembers.map(m => [m.reportCount, m.reporters])).toEqual([
      [1, ['reporter1@example.com']],
      [1, ['reporter2@example.com']],
    ]);
    expect(store.incidents).toEqual([]);
    // The third report opens the wave: 3 reports, 3 reporters, none of the history
    const third = waveReport(3);
    third.campaign.uniqueRecipients = ['old3@example.com', 'reporter3@example.com'];
    expect(await service.handleCampaignReport(third)).toBe('opened');
    expect(store.incidents[0].reportCount).toBe(3);
    expect(store.incidents[0].summary.reporters?.sort()).toEqual([
      'reporter1@example.com',
      'reporter2@example.com',
      'reporter3@example.com',
    ]);
  });

  it('starts a quiet campaign’s count again once it falls outside the window', async () => {
    const { service, store, advance } = setup({ linkWindowHours: 1 });
    await service.handleCampaignReport(waveReport(1));
    advance(2 * 3_600_000);
    await service.handleCampaignReport(waveReport(1));
    expect(store.waveMembers[0].reportCount).toBe(1);
  });

  it('two reports opening one wave at once: the one beaten to the claim joins the other’s incident', async () => {
    const { service, store } = setup(
      {},
      {
        // While this report waits, the other invocation opens and links the wave
        sleep: async () => {
          if (store.incidents.length === 0) {
            const { incident } = await store.createIncident({
              campaignSignature: 'other-invocation',
              reference: 'PHY-OTHR-BBBB-CCCC-DDDD',
              trigger: 'reports',
              summary: {
                verdict: 'bec',
                riskScore: 92,
                riskLevel: 'critical',
                reasons: [],
                detectedBy: 'x',
              },
              reach: {
                status: 'complete',
                totals: {
                  recipients: 0,
                  read: 0,
                  replied: 0,
                  forwarded: 0,
                  stillInInbox: 0,
                  notDelivered: 0,
                },
                unlisted: 0,
                recipients: [],
                caveats: [],
              },
              reportCount: 3,
            });
            await store.linkWaveMembers(
              incident.id,
              SENDER,
              store.waveMembers.map(m => m.campaignSignature)
            );
          }
        },
      }
    );
    await service.handleCampaignReport(waveReport(1));
    await service.handleCampaignReport(waveReport(2));
    // Another invocation holds the wave's rows when report 3 arrives
    const third = waveReport(3);
    await store.recordWaveSighting({
      campaignSignature: third.match.signature,
      senderAddress: SENDER,
      reports: 1,
      reporter: 'reporter3@example.com',
      windowStart: new Date(0),
    });
    store.holdWave(SENDER);
    const outcome = await service.handleCampaignReport(third);
    expect(['updated', 'update_deferred', 'unchanged']).toContain(outcome);
    expect(store.incidents).toHaveLength(1);
    expect(store.incidents[0].reference).toBe('PHY-OTHR-BBBB-CCCC-DDDD');
  });

  it('a false-positive reply on a linked campaign’s analysis closes the wave’s incident', async () => {
    const { service, store, advance } = setup();
    for (const n of [1, 2, 3]) {
      await service.handleCampaignReport(waveReport(n));
    }
    advance(31 * 60_000);
    const fourth = { ...waveReport(4), analysisId: '7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f' };
    await service.handleCampaignReport(fourth);
    store.analyses.set(fourth.analysisId, fourth.match.signature);
    await service.onVerdict(fourth.analysisId, 'false_positive', TEAM[0]);
    expect(store.incidents[0].status).toBe('false_positive');
  });

  it('a later report of a linked campaign updates the incident even when it would not qualify', async () => {
    const { service, store } = setup();
    for (const n of [1, 2, 3]) {
      await service.handleCampaignReport(waveReport(n));
    }
    const suspicious = waveReport(2, { verdict: 'suspicious' });
    suspicious.match.shouldAlert = true;
    suspicious.match.detectionCount = 3;
    const outcome = await service.handleCampaignReport(suspicious);
    expect(outcome).not.toBe('opened');
    expect(store.incidents).toHaveLength(1);
  });

  it('refreshes the wave lookup when a reported copy is confirmed for an already-linked campaign', async () => {
    const { service, senderWaveLookup } = setup({}, { waveLookup: report([row(7)]) });
    for (const n of [1, 2, 3]) {
      await service.handleCampaignReport(waveReport(n));
    }
    expect(senderWaveLookup).not.toHaveBeenCalled();
    // A second report of campaign 2, this time with a confirmed reported copy
    await service.handleCampaignReport(waveReport(2, { anchored: true }));
    expect(senderWaveLookup).toHaveBeenCalledTimes(1);
  });

  it('never proposes a sender-wave window wider than the write broker accepts (12 hours)', () => {
    const wide = { sameMessageSpreadMinutes: 360 };
    expect(
      senderWaveOf([anchorOf(1), anchorOf(61)], wide, { confirmed: false, maxSpanHours: 4 })
    ).toBe(undefined);
    expect(
      senderWaveOf([anchorOf(1), anchorOf(61)], RULES, { confirmed: false, maxSpanHours: 4 })
    ).toBeDefined();
  });
});
