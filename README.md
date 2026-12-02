# Gate · service firewall

Gate controls new inbound TCP connections to explicitly configured services. It runs as an unprivileged Python 3.11+ process. A second listener can collect passive first-byte fingerprints without reaching a backend. The upstream address comes exclusively from operator configuration. A client cannot select another target. There is no active probing or retaliation.

## First run

From this directory run the following in separate terminals. Use an empty directory for the demo HTTP server so you do not serve private files.

```sh
python3 -m unittest -v
python3 gate.py check example.json
mkdir demo-empty
python3 -m http.server 8080 --bind 127.0.0.1 --directory demo-empty
```

```sh
python3 gate.py serve example.json >> traffic.jsonl
```

```sh
curl http://127.0.0.1:8480/
```

Expect an HTTP directory listing and a JSON decision naming local-web. Python on Windows can be invoked with py -3. Use a dedicated restricted service account and a supervisor that restarts on failure. Send stdout to a rotated journal with access limited to security operators.

## Features and extension points

| Feature and design rationale | Configuration example | Code and test in test_gate.py |
|---|---|---|
| Peer baseline. A per-source, per-service exponentially weighted mean learns interarrival times. Alert-only bursts freeze the mean to reduce rapid retraining. | Top-level baseline in example.json. Remove to disable. | baseline.py, test_baseline |
| Adaptive quarantine. Repeated base-policy denials across services start a temporary source-wide ban. Probes during quarantine cannot prolong it. | policy.adaptive in example.json. Remove to disable. | policy.py Adaptive, test_adaptive |
| Scheduled access. First matching service, CIDR and UTC hour rule wins. Windows are half-open and may cross midnight. | candidate.json. Omit hours for all-day access. | policy.py Schedule, test_schedule_and_explanation |
| Passive deception. A dedicated TCP listener hashes up to 256 bytes from its first read and closes after at most one second. This groups similar probes without storing payloads. | listeners.canary in example.json. Remove listener to disable. | gate.py Gate.handle, test_relay_and_decoy |
| Decision explanation. The engine returns a reason with each verdict. Operators can trace a decision to its rule, default, or quarantine. | Give each rule a unique id as in example.json. Logging sink is injectable. | policy.py Verdict and gate.py audit, test_schedule_and_explanation |
| Historical replay. An isolated candidate engine consumes recorded observations in order, including candidate-generated strikes. No traffic goes to upstreams. | replay example.json --trial candidate.json --events traffic.jsonl | policy.py replay, test_replay |
| Timed trial. Apply a candidate in memory on startup. At expiry the base engine resumes and open trial sessions close. Restarting with the base command also restores the base. | serve example.json --trial candidate.json --seconds 60 | gate.py serve, test_timed_rollback |

Inspector.event normalizes the kernel-supplied socket peer and attaches the listener identity and UTC time. Engine.decide accepts that immutable Event and returns a Verdict. To add a decision filter, implement apply(event, verdict) and register it in Engine.filters. Observers implement observe(event) and register in Gate.observers. Supply a callable logger(kind, **fields) to Gate to route telemetry elsewhere. The socket adapter never trusts a client-supplied source header. packets.inspect_syn is an independent offline adapter for raw IPv4 TCP SYN records, including variable header lengths and truncation checks. It skips fragments and does no checksum validation. Live enforcement uses the OS TCP stack.

## Rollout and rollback

1. Keep SSH/RDP, the current session and a recovery console on an independent management route. If the platform firewall is also changing, preserve its explicit allow for the actual management source CIDR and port. This program does not edit platform rules. Confirm a second management login before switching application traffic.
2. Bind the candidate on a spare private port. Start with exact operator CIDRs on each service and an explicit rule ID. Check the config. Verify that the observed socket peer is the intended client, especially behind NAT or a load balancer.
3. Run the following commands against ordered JSONL logs, then run the bounded trial on the spare listener. Use a copy of example.json with unused bind ports if the base process is still running.

```sh
python3 gate.py check example.json --trial candidate.json
python3 gate.py replay example.json --trial candidate.json --events traffic.jsonl
python3 gate.py serve example.json --trial candidate.json --seconds 60
```

4. Verify an authorized connection, a denied connection, expiry, and recovery. The timer resets policy within the trial process only. It cannot undo routing, OS firewall changes or backend writes. A production supervisor must launch the base command without trial flags. Persist an approved policy through version-controlled configuration replacement and a rolling restart.
5. Restrict backend ingress to the proxy. A loopback backend is still reachable by local processes. Use private networks and platform controls when local peers are untrusted. Keep the previous instance available for routing rollback.

## Containers and hosted deployments

Build with docker build -t service-gate . from this directory. Mount your config read-only. In a container, use ["0.0.0.0",8480] for the web listener, use a private backend DNS name instead of loopback for a different container, and update CIDRs to the actual trusted source network. Put the backend on a private network with no published port. Example host-side canary publication:

```sh
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --network private-apps -p 127.0.0.1:8480:8480 \
  -v "$PWD/container.json:/opt/gate/config.json:ro" service-gate serve config.json
```

Create the network and site-specific container.json before running. For replicas, use dedicated listener ports behind an L4 load balancer with source preservation and source affinity. Counters and baselines are instance-local. An upstream sees the proxy IP. A shared NAT address can quarantine many users. Validate source attribution before enabling adaptive enforcement.

## Logging and alerting

Each stdout line is JSON. Alert on decoy immediately, group fingerprint records by service and digest, and alert on sustained anomaly, overload, or connection_error rates. A fingerprint describes a read prefix and cannot identify a person. Collect stderr separately for startup errors. Monitor ready and unexpected restarts. Forward records with an external collector; no external alert destination is configured by default. Upstream failure after a policy allow generates a separate connection_error. Use restricted, rotated logs because they contain source IPs. Example triage with jq:

```sh
jq -c 'select(.kind=="decoy" or .kind=="anomaly" or .kind=="overload")' traffic.jsonl
```

## Boundaries and production qualification

This is a service-ingress control. It does not intercept arbitrary host packets, UDP, outbound connections or traffic that bypasses the configured listener. It does not authenticate users, decrypt TLS, or inspect application requests. A deny closes a TCP connection after the kernel handshake. The session deadline is an absolute lifetime including active traffic. Relay preserves TCP half-close. Bind failure closes previously acquired listeners. Upstream failure closes the client connection. Overload drops new connections; existing relays are bounded by the configured lifetime.

State resets on restart. Replay starts cold, assumes chronological records, excludes infrastructure failures and decoy samples, and reflects only traffic actually observed. Clocks must be synchronized. Capacity exhaustion can suppress learning for new peers. A blocked stdout sink can stall the event loop, including its rollback timer. Use a supervised bounded logging transport plus an independent supervisor timeout for high-assurance rollouts. Before internet-facing deployment perform source-preservation checks, slow-client/flood and resource-exhaustion tests, independent review, package/image pinning, OS-specific shutdown testing and workload throughput benchmarks. Add a platform packet backend for whole-host protection. Container build, non-Linux execution, large-scale behavior and distributed state were not validated in this delivery.

## Early rollback for critical traffic

The optional top-level rollback_guard in example.json watches a service and source CIDR during a live trial. Gate updates the trial and shadow base engines on each protected connection. Only a denial by the trial that the base would allow counts toward rollback. A monotonic sliding window counts matching denials across the configured CIDR. Use a narrow CIDR for your dedicated health-check source, and verify the actual peer address as seen by Gate.

With the demo backend running, start this loopback trial:

```sh
python3 gate.py serve example.json --trial deny-all-trial.json --seconds 60
```

Run curl http://127.0.0.1:8480/ four times from another terminal within 15 seconds. The default guard triggers on the third denied connection. The fourth reaches the backend after base policy restoration. A rollback record includes the trigger, last matching event, both decision reasons, threshold and window. The original timer still handles trials that never reach the threshold.

The guard measures policy-induced TCP denials. Monitor application responses and upstream failures separately. Remove rollback_guard to use timed rollback alone.
