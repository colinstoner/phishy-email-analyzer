/**
 * Campaign-response emails: plain language first, the same risk score and
 * Confidence lines as the report, no links from the attack, hostile text
 * defanged and escaped. Invented example.com data only.
 */

import {
  buildDistributionWarning,
  buildEmployeeWarning,
  buildIncidentEmail,
  buildRemovalNotice,
  incidentSubject,
  summaryRisk,
  WarningContext,
} from '../../../src/templates/campaign.response.html';
import { riskScoreLines } from '../../../src/templates/report.html';
import type {
  CampaignIncident,
  IncidentSummary,
  RemovalScope,
  ResponseAction,
} from '../../../src/services/response/response.types';
import { emptyReach, mergeReach } from '../../../src/services/response/scope';

const HOSTILE_SUBJECT = 'Invoice <b>2291</b> overdue — pay at https://pay.examp1e-billing.test/now';

const summary: IncidentSummary = {
  verdict: 'phishing',
  riskScore: 92,
  riskLevel: 'critical',
  confidence: 'Very High',
  confidenceBasis: 'model',
  reasons: [
    'Link to http://login.examp1e-billing.test hidden behind "View invoice"',
    '<img src=x onerror=1>',
  ],
  lure: 'Fake invoice reminder pointing to https://login.examp1e-billing.test',
  subject: HOSTILE_SUBJECT,
  senderAddress: 'billing@examp1e-billing.test',
  senderName: 'Accounts Team',
  firstDeliveryAt: '2026-11-17T09:14:00.000Z',
  firstReportAt: '2026-11-17T09:21:00.000Z',
  lastReportAt: '2026-11-17T09:40:00.000Z',
  analysisId: '3f2b8a1c-0d4e-4f6a-9b2c-7e8d1a5f3c9b',
  detectedBy: 'employee reports (the campaign alert threshold)',
};

const context: Omit<WarningContext, 'warnedCount'> = {
  summary,
  reportCount: 3,
  timeZone: 'UTC',
  alreadyClickedInstructions: 'Call the service desk on extension 4400 and change your password.',
  incidentReference: 'PHY-AAAA-BBBB-CCCC-DDDD',
  confirmedBy: 'security_team',
};

function noLinks(html: string, text: string): void {
  for (const body of [html, text]) {
    expect(body).not.toMatch(/https?:\/\//i);
    expect(body).not.toMatch(/examp1e-billing\.test/);
  }
  expect(html).not.toMatch(/<a\s/i);
}

describe('employee warning', () => {
  const email = buildEmployeeWarning(context, {
    address: 'person1@example.com',
    receivedAt: '2026-11-17T09:14:00.000Z',
    folder: 'inbox',
  });

  it('says what arrived, from whom and when, in plain words first', () => {
    expect(
      email.text.indexOf('A phishing email reached your mailbox. Please delete it.')
    ).toBeLessThan(email.text.indexOf('Verdict:'));
    expect(email.text).toContain('WHICH EMAIL');
    expect(email.text).toContain('Subject: "Invoice <b>2291</b> overdue');
    expect(email.text).toContain('From: "Accounts Team" <billing@examp1e-billing[.]test>');
    expect(email.text).toContain('Arrived: Tue, 17 Nov 2026, 09:14 UTC');
    expect(email.text).toContain('Where: In your Inbox.');
    // Which email comes before what to do
    expect(email.text.indexOf('WHICH EMAIL')).toBeLessThan(email.text.indexOf('WHAT TO DO'));
  });

  it('says what to do, what to do if they clicked, and that they need not forward it', () => {
    expect(email.text).toContain('1. Do not click any link or open any attachment in it.');
    expect(email.text).toContain('3. Delete it.');
    expect(email.text).toContain('You do not need to forward it or report it');
    expect(email.text).toContain(
      'Call the service desk on extension 4400 and change your password.'
    );
  });

  it('never carries a link from the attack, and escapes its text', () => {
    noLinks(email.html, email.text);
    expect(email.html).toContain('&lt;b&gt;2291&lt;/b&gt;');
    expect(email.html).not.toContain('<b>2291</b>');
    expect(email.text).toContain('hxxps[:]//pay[.]examp1e-billing[.]test/now');
  });

  it('shows the risk score and Confidence exactly as the report does', () => {
    for (const line of riskScoreLines(summaryRisk(summary))) {
      expect(email.text).toContain(line);
    }
    expect(email.html).toContain('Risk score: <strong>92/100</strong> (critical)');
    expect(email.html).toContain('Confidence: <strong>Very High</strong>');
  });

  it('has a subject that names the email without a link', () => {
    expect(email.subject).toMatch(/^Security warning: delete the email ".*"\. It is phishing$/);
    expect(email.subject).not.toMatch(/https?:|[\r\n]/);
  });

  it('adapts to where their copy is', () => {
    const junk = buildEmployeeWarning(context, { address: 'p@example.com', folder: 'junk' });
    expect(junk.text).toContain('Arrived: Tue, 17 Nov 2026, 09:14 UTC');
    expect(junk.text).toContain(
      'Where: Your Junk Email folder. It is still dangerous there: do not open it.'
    );
    const deleted = buildEmployeeWarning(context, { address: 'p@example.com', folder: 'deleted' });
    expect(deleted.text).toContain('Where: Your Deleted Items.');
    const other = buildEmployeeWarning(context, { address: 'p@example.com', folder: 'other' });
    expect(other.text).toContain('Where: In a folder of your mailbox other than your Inbox.');
    const unknown = buildEmployeeWarning(context, { address: 'p@example.com', folder: 'unknown' });
    expect(unknown.text).toContain('Where: In your mailbox.');
  });

  it('works without a subject or time', () => {
    const bare = buildEmployeeWarning(
      { ...context, summary: { ...summary, subject: undefined, firstDeliveryAt: undefined } },
      { address: 'p@example.com' }
    );
    expect(bare.subject).toBe('Security warning: a phishing email reached your mailbox');
    expect(bare.text).toContain('Where: In your mailbox.');
    expect(bare.text).not.toContain('Arrived:');
    expect(bare.text).not.toContain('Subject:');
  });
});

describe('removal notice', () => {
  const email = buildRemovalNotice(context);

  it('says the security team found it and moved it to Deleted Items, and that nothing is needed', () => {
    expect(email.subject).toBe('Security notice: a phishing email was removed from your mailbox');
    expect(email.text).toContain(
      'Your security team identified a phishing email in your mailbox and moved it to your Deleted Items folder.'
    );
    expect(email.text).toContain('Nothing. No action is needed.');
    expect(email.text).toContain('- Do not restore it from Deleted Items or open it there.');
  });

  it('says to contact the security team if they clicked or entered a password', () => {
    expect(email.text).toContain('IF YOU CLICKED A LINK OR ENTERED YOUR PASSWORD');
    expect(email.text).toContain('Contact your security team straight away.');
    expect(email.text).toContain(
      'Call the service desk on extension 4400 and change your password.'
    );
  });

  it('names the email without a link and escapes its text; the Subject line never repeats the lure', () => {
    expect(email.text).toContain('It had the subject "Invoice <b>2291</b> overdue');
    expect(email.text).toContain('came from "Accounts Team" <billing@examp1e-billing[.]test>.');
    noLinks(email.html, email.text);
    expect(email.html).toContain('&lt;b&gt;2291&lt;/b&gt;');
    expect(email.html).not.toContain('<b>2291</b>');
    expect(email.subject).not.toContain('Invoice');
  });

  it('works without a subject or sender', () => {
    const bare = buildRemovalNotice({
      ...context,
      summary: { ...summary, subject: undefined, senderAddress: undefined, senderName: undefined },
    });
    expect(bare.text).not.toContain('It had the subject');
    expect(bare.text).not.toContain('came from');
    expect(bare.text).toContain('moved it to your Deleted Items folder.');
  });
});

describe('distribution warning (campaign response on)', () => {
  it('tells everyone what to look for', () => {
    const email = buildDistributionWarning(context);
    expect(email.subject).toContain('is going around');
    expect(email.text).toContain('WHAT TO LOOK FOR');
    expect(email.text).toContain('First seen: Tue, 17 Nov 2026, 09:14 UTC');
    expect(email.text).toContain('From: "Accounts Team" <billing@examp1e-billing[.]test>');
    noLinks(email.html, email.text);
  });
});

describe('incident email', () => {
  const incident: CampaignIncident = {
    id: 'i1',
    campaignSignature: 'sig',
    reference: 'PHY-AAAA-BBBB-CCCC-DDDD',
    trigger: 'reports',
    status: 'open',
    summary,
    reach: mergeReach(
      undefined,
      {
        status: 'partial',
        route: 'trace',
        totals: { recipients: 3, read: 1, replied: 1, forwarded: 0 },
        recipients: [
          {
            address: 'person1@example.com',
            mailbox: 'found',
            folder: 'inbox',
            isRead: true,
            response: 'replied',
          },
          {
            address: '<b>x</b>@example.com',
            mailbox: 'found',
            folder: 'junk',
            isRead: false,
            response: 'none',
          },
          { address: 'gone@example.com', mailbox: 'not_delivered' },
        ],
        coverage: {
          mailboxesChecked: 2,
          mailboxesEligible: 3,
          eligibleIsLowerBound: false,
          recoverableChecked: 0,
          recoverableCandidates: 0,
          detailUnavailable: 0,
        },
        caveats: ['The lookup stopped at its time budget.'],
        lookedUpAt: '2026-11-17T10:00:00.000Z',
      },
      true
    ),
    reportCount: 3,
    notifiedReportCount: 0,
    notifiedRecipientCount: 0,
    createdAt: new Date('2026-11-17T10:00:00Z'),
  };
  const warning: ResponseAction = {
    id: 'a1',
    incidentId: 'i1',
    reference: 'PHY-WWWW-WWWW-WWWW-WWWW',
    type: 'send_warning',
    status: 'proposed',
    authorization: 'approve',
    scope: {
      kind: 'send_warning',
      recipients: [{ address: 'person1@example.com' }],
      distribution: false,
      skipped: { notDelivered: 1, unsafeAddress: 0, alreadyContacted: 0, overCap: 0, unlisted: 0 },
    },
    scopeHash: 'h',
    proposedAt: new Date('2026-11-17T10:00:00Z'),
    expiresAt: new Date('2026-11-17T14:00:00Z'),
  };
  const removal: ResponseAction = {
    ...warning,
    id: 'a2',
    reference: 'PHY-RRRR-RRRR-RRRR-RRRR',
    type: 'remove_messages',
    scope: {
      kind: 'remove_messages',
      mode: 'live',
      live: {
        anchor: {
          mailboxId: 'mbx-reporter',
          messageId: 'AAMkAG-reporter',
          internetMessageId: '<lure@mail.example.net>',
          senderAddress: 'billing@example.net',
          subject: 'Invoice overdue',
          subjectHash: 'hash',
          receivedAt: '2026-11-17T09:14:00.000Z',
        },
        match: 'sender_subject',
        distinctMessages: 1,
        sameMessageSpreadMinutes: 60,
        excluded: 0,
      },
      mailboxes: [],
      messageCount: 2,
      limits: { maxMailboxes: 500, maxMessages: 1000 },
      skipped: { noIdentifiers: 0, alreadyPurged: 0, overMailboxCap: 0, overMessageCap: 0 },
    },
  };
  const email = buildIncidentEmail({
    incident,
    proposed: [warning, removal],
    done: ['Sent the reporter of this report their own analysis.'],
    notes: [],
    commandsEnabled: true,
    timeZone: 'UTC',
  });

  it('counts people, not reports, when the reporters are known', () => {
    const build = (reporters: string[], reportCount: number): string =>
      buildIncidentEmail({
        incident: { ...incident, reportCount, summary: { ...incident.summary, reporters } },
        proposed: [],
        done: [],
        notes: [],
        commandsEnabled: true,
        timeZone: 'UTC',
      }).text;
    const two = ['one@example.com', 'two@example.com', 'ONE@example.com '];
    expect(build(two, 3)).toContain('2 people have reported the same');
    expect(build(two, 3)).toContain('email (3 reports in all).');
    expect(build(two, 3)).not.toContain('3 people have reported');
    expect(build(two, 2)).not.toContain('reports in all');
    expect(build(['one@example.com'], 1)).toContain('1 person has reported the same');
  });

  it('leads with the decision, then reach and actions, then the evidence', () => {
    const order = [
      '2 actions are waiting for your approval.',
      '3 report(s) of the same',
      'REACH',
      'WHAT PHISHY HAS DONE',
      'PROPOSED ACTIONS',
      'WHAT THE ATTACK IS',
      'TIMELINE',
      'RECIPIENTS',
    ];
    const positions = order.map(marker => email.text.indexOf(marker));
    expect(positions.every(p => p >= 0)).toBe(true);
    expect([...positions].sort((a, b) => a - b)).toEqual(positions);
    expect(email.text).toContain('It reached at least 2 mailbox(es): 1 opened it, 1 replied');
    expect(email.text).toContain('PARTIAL COVERAGE: checked 2 of 3 mailboxes.');
    expect(email.text).toContain(
      'First delivery: Tue, 17 Nov 2026, 09:14 UTC (from mailbox records)'
    );
  });

  it('gives each proposed action its exact reply and what it does', () => {
    expect(email.text).toContain('Reply with this line:  APPROVE WARNING PHY-WWWW-WWWW-WWWW-WWWW');
    expect(email.text).toContain('Reply with this line:  APPROVE REMOVAL PHY-RRRR-RRRR-RRRR-RRRR');
    expect(email.text).toContain('Emails a warning to 1 recipient(s), one email each');
    expect(email.text).toContain(
      "Moves 2 copy(ies) in 0 mailbox(es) to each person's Deleted Items"
    );
    expect(email.text).not.toMatch(/dry run/i);
    expect(email.text).toContain('Reply with this line:  false positive');
    expect(email.text).toContain(
      'good until Tue, 17 Nov 2026, 14:00 UTC and applies to this incident only'
    );
    expect(email.html).toContain('APPROVE WARNING PHY-WWWW-WWWW-WWWW-WWWW');
    // The command never stands on a line of its own, so a quoted copy cannot match
    expect(email.text.split('\n').some(line => /^APPROVE /.test(line.trim()))).toBe(false);
  });

  it('never offers a dry-run removal an earlier version stored', () => {
    const legacy: ResponseAction = {
      ...removal,
      scope: { ...(removal.scope as RemovalScope), mode: undefined, live: undefined },
    };
    const text = buildIncidentEmail({
      incident,
      proposed: [warning, legacy],
      done: [],
      notes: [],
      commandsEnabled: true,
      timeZone: 'UTC',
    }).text;
    expect(text).toContain('1 action is waiting for your approval.');
    expect(text).not.toContain('APPROVE REMOVAL');
  });

  it.each([
    ['no_reports', 'Nobody has reported this email yet'],
    ['not_malicious', 'reply to this email with the line "confirmed phishing"'],
    ['no_anchor', "Outlook's Forward button"],
  ] as const)('says plainly why no removal is offered (%s) and how to get one', (reason, fix) => {
    const built = buildIncidentEmail({
      incident,
      proposed: [warning],
      done: [],
      notes: [],
      commandsEnabled: true,
      timeZone: 'UTC',
      removalNotOffered: reason,
    });
    expect(built.text).toContain('REMOVAL NOT OFFERED: NO MAIL WILL BE MOVED YET');
    expect(built.text).toContain(fix);
    expect(built.html).toContain('Removal not offered: no mail will be moved yet');
    expect(built.text).not.toMatch(/dry run/i);
  });

  it('keeps each HTML command in the same paragraph as "Reply with this line:"', () => {
    for (const command of [
      'APPROVE WARNING PHY-WWWW-WWWW-WWWW-WWWW',
      'APPROVE REMOVAL PHY-RRRR-RRRR-RRRR-RRRR',
    ]) {
      expect(email.html).toMatch(
        new RegExp(`Reply with this line:&nbsp; <span[^>]*>${command}</span></p>`)
      );
    }
    // What a mail client makes of a quoted HTML copy: block elements become line breaks
    const asText = email.html
      .replace(/<(?:\/p|\/div|\/td|\/tr|\/li|br|\/h[1-6])[^>]*>/gi, '\n')
      .split(/<[^>]*>/)
      .join('')
      .replace(/&nbsp;/g, ' ');
    expect(asText.split('\n').some(line => /^\W{0,3}approve/i.test(line.trim()))).toBe(false);
  });

  it('puts the decision in the headline', () => {
    expect(email.html).toContain('2 actions are waiting for your approval');
    const off = buildIncidentEmail({
      incident,
      proposed: [warning],
      done: [],
      notes: [],
      commandsEnabled: false,
      timeZone: 'UTC',
    });
    expect(off.text).toContain('For information: approvals are off.');
  });

  it('defangs and escapes everything from the attack', () => {
    noLinks(email.html, email.text);
    expect(email.html).toContain('&lt;img src=x onerror=1&gt;');
    expect(email.html).toContain('&lt;b&gt;x&lt;/b&gt;@example.com');
    expect(email.html).not.toContain('<img src=x');
  });

  it('keeps a stable subject so updates thread under it', () => {
    expect(email.subject).toBe(incidentSubject(incident));
    expect(email.subject).toBe(
      '[Phishy incident PHY-AAAA-BBBB-CCCC-DDDD] Active phishing campaign'
    );
    // The lure's own subject stays out of the subject line (it is in the body)
    expect(email.subject).not.toContain(incident.summary.subject ?? '\u0000');
    const update = buildIncidentEmail({
      incident: { ...incident, reportCount: 9 },
      proposed: [],
      done: [],
      notes: [],
      changes: ['6 new report(s) since the last email (9 in all).'],
      commandsEnabled: true,
      timeZone: 'UTC',
    });
    expect(update.subject).toBe(`Re: ${email.subject}`);
    expect(update.text).toContain('WHAT CHANGED');
    expect(update.text).toContain('Nothing is waiting for your approval.');
    expect(update.text).toContain('None. There is nothing to approve in this email.');
    // An update leads with what changed, in both formats
    expect(update.text.indexOf('WHAT CHANGED')).toBeLessThan(
      update.text.indexOf('9 report(s) of the same')
    );
    expect(update.html.indexOf('What changed')).toBeLessThan(
      update.html.indexOf('9 report(s) of the same')
    );
  });

  it('says approvals cannot arrive when the command channel is off', () => {
    const off = buildIncidentEmail({
      incident,
      proposed: [warning],
      done: [],
      notes: [],
      commandsEnabled: false,
      timeZone: 'UTC',
    });
    expect(off.text).toContain('The email command channel is off');
  });

  it('describes an incident without blast radius honestly', () => {
    const none = buildIncidentEmail({
      incident: { ...incident, reach: emptyReach('not_enabled', 'Blast radius is not enabled.') },
      proposed: [],
      done: [],
      notes: [],
      commandsEnabled: true,
      timeZone: 'UTC',
    });
    expect(none.text).toContain('Phishy could not look up who else received it.');
    expect(none.text).toContain(
      'Blast radius is not enabled, so Phishy cannot say who else received it'
    );
  });

  describe('makes the state obvious', () => {
    const base = {
      incident,
      done: [],
      notes: [],
      timeZone: 'UTC',
    };
    const numbered = (text: string): string[] =>
      text.split('\n').filter(line => /^\d+\. /.test(line));

    it('actions waiting: says replying to this email approves, with the short form for the warning', () => {
      const first = buildIncidentEmail({ ...base, proposed: [warning], commandsEnabled: true });
      expect(first.text).toContain('1 action is waiting for your approval.');
      expect(first.text).toContain(
        'To approve, reply to this email with the line shown under "Proposed actions".'
      );
      expect(first.html).toContain(
        'To approve, reply to this email with the line shown under &quot;Proposed actions&quot;.'
      );
      expect(first.text).toContain(
        'For the warning only, a reply to this email with just the two words "approve warning" also works.'
      );
      expect(first.text).not.toContain('Use this update');
      // The false-positive option is separate, not numbered with the approvals
      expect(numbered(first.text)).toEqual(['1. Warn the people who received it']);
      expect(first.text).toContain('IF THIS IS NOT PHISHING');
      expect(first.text).toContain('Reply with this line:  false positive');
      expect(first.text).toContain('and cancels the proposed actions above.');
      expect(first.html).toMatch(
        /Reply with this line:&nbsp; <span[^>]*>false positive<\/span><\/p>/
      );

      const update = buildIncidentEmail({
        ...base,
        proposed: [warning],
        changes: ['1 new report(s) since the last email (4 in all).'],
        commandsEnabled: true,
      });
      expect(update.text).toContain(
        'Use this update: lines in earlier incident emails may have been replaced.'
      );
    });

    it('nothing waiting: says why under the headline, and the false positive is only an option', () => {
      const why =
        'The warning was already approved by soc@example.com at Tue, 17 Nov 2026, 10:05 UTC and sent to 3 people.';
      const idle = buildIncidentEmail({
        ...base,
        proposed: [],
        idleReason: why,
        commandsEnabled: true,
      });
      const lines = idle.text.split('\n');
      const headline = lines.indexOf('Nothing is waiting for your approval.');
      expect(headline).toBeGreaterThan(-1);
      expect(lines[headline + 1]).toBe(why);
      expect(idle.html).toContain(why);
      expect(idle.text).not.toContain('To approve, reply');
      expect(idle.text).toContain('None. There is nothing to approve in this email.');
      expect(numbered(idle.text)).toEqual([]);
      expect(idle.text).toContain('Reply with this line:  false positive');
      expect(idle.text).not.toContain('cancels the proposed actions');
      expect(idle.html).not.toContain('cancels the proposed actions');
      expect(idle.text).not.toContain('Mark the campaign');
    });

    it('approvals off: says so under the headline, plus why nothing is waiting', () => {
      const off = buildIncidentEmail({
        ...base,
        proposed: [],
        idleReason: 'No warning can be proposed: warnings are turned off in the configuration.',
        commandsEnabled: false,
      });
      expect(off.text).toContain('For information: approvals are off.');
      expect(off.text).toContain(
        'Phishy cannot receive approvals: the email command channel is off (PHISHY_EMAIL_COMMANDS_ENABLED).'
      );
      expect(off.text).toContain(
        'No warning can be proposed: warnings are turned off in the configuration.'
      );
      expect(off.text).not.toContain('To approve, reply');
    });

    it('offers no false positive without an Analysis ID', () => {
      const bare = buildIncidentEmail({
        ...base,
        incident: { ...incident, summary: { ...incident.summary, analysisId: undefined } },
        proposed: [],
        commandsEnabled: true,
      });
      expect(bare.text).not.toContain('false positive');
      expect(bare.text).not.toContain('IF THIS IS NOT PHISHING');
    });
  });
});
