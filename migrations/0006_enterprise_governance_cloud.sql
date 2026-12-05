-- Relay Post-Beta: Enterprise Governance Policy & Opt-In Managed Cloud Execution

ALTER TABLE workspaces ADD COLUMN policy_json TEXT NOT NULL DEFAULT '{}';
