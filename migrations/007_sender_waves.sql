-- Migration 007: Sender waves
--
-- Groups the campaigns of one wave whose subject varies per recipient, by
-- the exact sender address (campaignResponse.linkBySender). A campaign is
-- still keyed by its subject signature (UNIQUE in campaign_incidents); this
-- table records, per campaign and sender address, the malicious reports
-- Phishy counted and the incident the campaign is linked to, so reports of
-- one sender within campaignResponse.linkWindowHours count toward one
-- incident and its reach and removal cover the whole wave.
--
--   campaign_wave_members  one row per (campaign signature, sender address)
--
-- The sender address and subject are hostile values (the sender chose
-- them): stored lower case / as received, compared as data, shown
-- defanged. No message content.
--
-- Apply with:  psql "$DATABASE_URL" -f migrations/007_sender_waves.sql
--
-- NOTE: NOT auto-applied. Without it, campaign response logs one
-- instructive line and behaves exactly as with linkBySender off.
-- Needs 006. Safe to re-run.

BEGIN;

CREATE TABLE IF NOT EXISTS campaign_wave_members (
  campaign_signature VARCHAR(64) NOT NULL,
  sender_address VARCHAR(320) NOT NULL,
  -- The incident this campaign is part of; NULL until one opens
  incident_id UUID REFERENCES campaign_incidents(id) ON DELETE SET NULL,
  -- The campaign's subject as reported (hostile; at most 300 characters)
  subject VARCHAR(300),
  -- Malicious reports of this campaign from this sender, and their
  -- reporters, counted one report at a time; a sighting after a quiet gap
  -- longer than the link window starts the count again
  report_count INTEGER NOT NULL DEFAULT 0,
  reporters TEXT[] NOT NULL DEFAULT '{}',
  -- Confirmed reported copies (removal anchors) of this campaign's reports,
  -- kept so an incident opened later on the wave can still use them: the
  -- values Phishy's own lookups read (IDs, sender, subject and its hash,
  -- received time). At most 25
  anchors JSONB NOT NULL DEFAULT '[]',
  first_report_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
  last_report_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
  linked_at TIMESTAMP WITH TIME ZONE,
  -- A short claim while one invocation opens an incident for the wave, so
  -- two reports arriving at once open one incident, not two
  claim_token UUID,
  claimed_until TIMESTAMP WITH TIME ZONE,

  PRIMARY KEY (campaign_signature, sender_address)
);

CREATE INDEX IF NOT EXISTS idx_campaign_wave_members_sender
  ON campaign_wave_members(sender_address, last_report_at DESC);
CREATE INDEX IF NOT EXISTS idx_campaign_wave_members_incident
  ON campaign_wave_members(incident_id) WHERE incident_id IS NOT NULL;

COMMIT;
