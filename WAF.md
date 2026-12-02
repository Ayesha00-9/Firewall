# Gate WAF local lab

The Compose stack routes localhost port 8088 through the official OWASP ModSecurity Core Rule Set image to a private test origin. Detection-only is the default. Login and registration are synthetic fixtures without accounts or persistence.

1. Run `docker compose up --build -d`.
2. Run `python lab/check.py` to check normal website, API, login and registration flows.
3. Review proxy logs with `docker compose logs waf`. Use synthetic data.
4. To exercise enforcement, set the environment variable GATE_WAF_MODE to On and recreate the WAF container with `docker compose up -d --force-recreate waf`. Rerun the normal traffic checks to detect regressions.
5. Run `docker compose down` to stop the lab.

Without Docker, run `python lab/origin.py` and `python lab/check.py --port 8000` in separate terminals to check the origin. That path verifies the fixtures only. The existing TCP option stays available through the commands in README.md. Its policy rollback is independent of WAF configuration.

The Compose integration requires a Docker-enabled runtime for end-to-end validation. Before a production rollout, pin image digests and validate HTTPS termination, data handling, resource limits, and detection and enforcement coverage. Planned work includes route-specific rate limits, API validation, IP controls, behavioral alerts, honeypot, dashboard and RBAC, reports and email alerts, false-positive review, policy replay and WAF rollback.

## Local policy gateway

Start the origin with `python lab/origin.py`, then run `python lab/gateway.py` in a second terminal. The gateway listens on port 8088. Run `python lab/check.py` in a third terminal. This standalone path exercises Gate's local policies. The Compose path places CRS in front of this gateway.

Set GATE_ADMIN_PASSWORD and GATE_VIEWER_PASSWORD before launch to enable the corresponding Basic authentication accounts on http://127.0.0.1:8090. The admin can download CSV. Viewers can read recent events and counts. Without a configured password the corresponding account is disabled. Keep the dashboard on localhost. Configure --cert and --key for HTTPS on the standalone gateway. The current Compose configuration exposes an HTTP lab port.

Use --policy with a JSON file containing optional deny_paths, allow_networks, deny_networks and login_requests_per_minute. For a timed policy trial pass --trial followed by a second JSON file. The standalone gateway rolls back on expiry or after three candidate-only denials of critical requests from --probe within 15 seconds. Use --observe with --trial to log candidate decisions while enforcing the base. The Compose gateway sees the proxy peer, so IP rules and per-IP rate limiting require verified client attribution before use behind a reverse proxy.

This dashboard reports gateway events and keeps up to 1,000 in memory. Review CRS decisions in the CRS container logs. The test gateway is designed for the bundled fixtures and forwards their JSON responses. Email alerts, reputation feeds, offline replay, full false-positive triage, production proxy behavior and dashboard ingestion of CRS events are pending.

## Offline review and alerts

Save the authenticated dashboard /events response as events.json. Run
`python lab/ops.py events.json replay candidate.json` with a gateway policy
file to review changed decisions. Replay uses the recorded login count and
evaluates the local policy only. Review critical route differences before
activating a trial. A local IP reputation snapshot can be supplied as
reputation_denies in the gateway policy JSON. Each entry is an exact IP.
Gate records an alert-only burst event after eight baseline samples.

To send a summary on demand, set GATE_SMTP_HOST, GATE_SMTP_FROM, and optional
GATE_SMTP_PORT, GATE_SMTP_USER and GATE_SMTP_PASSWORD, then run
`python lab/ops.py events.json alert --to operator@example.com`. It sends
aggregate rule counts using SMTP over TLS. It does not send request bodies.
This command does not run automatically. Verify delivery with your SMTP server.
