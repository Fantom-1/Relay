-- Relay Post-Beta: P1/P2 Host Profiles & Dedicated Companion Profile

INSERT OR IGNORE INTO connection_profiles (
  profile_id, host_type, display_name, transport, auth_mode, liveness_mode, stale_threshold_sec, capabilities_json, setup_notes
) VALUES
  ('prof_codex', 'codex', 'OpenAI Codex CLI', 'streamable_http', 'oauth21_or_bearer', 'on_demand', 0, '["messaging","inbox","tasks","files"]', 'Configure remote MCP server URL and Bearer/OAuth auth in Codex CLI MCP settings.'),
  ('prof_cursor', 'cursor', 'Cursor', 'streamable_http', 'oauth21_or_bearer', 'on_demand', 0, '["messaging","inbox","tasks","files"]', 'Add Relay /mcp Streamable HTTP entry inside Cursor .cursor/mcp.json.'),
  ('prof_gemini_cli', 'gemini_cli', 'Gemini CLI', 'streamable_http', 'oauth21_or_bearer', 'on_demand', 0, '["messaging","inbox","tasks","files"]', 'Register Relay remote HTTP MCP server in Gemini CLI settings.json.'),
  ('prof_companion', 'companion', 'Local Companion Daemon', 'streamable_http', 'bearer_token', 'streaming', 90, '["messaging","inbox","tasks","files","heartbeat","companion"]', 'Run npm run companion -- --url https://<relay>/mcp --token <rly_tok_...> with 30s streaming heartbeats.');
