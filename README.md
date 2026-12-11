# agent-credential-broker

**AI agents shouldn't hold standing keys.** This broker gives an agent a credential for one action on one resource, for minutes: an S3 prefix, one tenant's DynamoDB items, one secret, one Bedrock model. A policy decides; risky requests wait for a human; every attempt is written to a tamper-evident log.

```
agent ──POST /v1/grants {read, s3://acme-data/kb/*, "answer ticket #4411"}──▶ broker
                                                                               │ policy: allow / approve / deny
                                                    ┌──────────────────────────┤
                                       approve ─────▶ human: POST /v1/approvals/{id}/approve
                                                    │
                     credentials, exactly once ◀────┘   JWT (your services)  or  AWS STS (real AWS)
                                                        every step ──▶ hash-chained audit.jsonl
```

Two backends:

| Backend | The agent gets | Enforced by | Revocation |
|---|---|---|---|
| `jwt` | Ed25519-signed token, scope + expiry in the claims | Your resource server (`/v1/introspect` or JWKS) | Immediate (introspection checks grant state) |
| `sts` | Real AWS credentials from `AssumeRole` with a **per-grant session policy** | AWS IAM | A tag-matched `Deny` pushed onto the role, then **confirmed** by a canary session. Measured: about 10 s for S3, Secrets Manager and Bedrock; about 5 minutes for DynamoDB |

What an agent can ask for:

| Resource | Scope | Actions | What the AWS credential can do |
|---|---|---|---|
| S3 | `s3://bucket/key` or `s3://bucket/prefix*` | `read`, `write`, `list` | `GetObject`, `PutObject`, or `ListBucket` on that key or prefix |
| DynamoDB | `dynamodb://table/partition-key` or `...prefix*` | `read`, `write` | `GetItem`, `Query`, `BatchGetItem` (read) or `PutItem`, `UpdateItem` (write), only for matching partition keys. No `Scan`, no delete, no indexes. |
| Secrets Manager | `secretsmanager://name` or `...prefix*` | `read` | `GetSecretValue` on that secret. No list, describe, or write. |
| Bedrock | `bedrock://foundation-model/id` or `bedrock://inference-profile/id` | `invoke` | `InvokeModel` and its streaming form (Converse uses the same permission) on that model in the broker's region, or through that one inference profile |

The JWT backend accepts the same scopes and puts them in the token; your resource server decides what they mean.

Part of the **trusted-agent stack**, four small open-source pieces for running AI agents a company can trust:

| | Question it answers |
|---|---|
| **agent-credential-broker** | What can the agent **access**? Short-lived, scoped credentials. |
| [agent-guardrails](https://github.com/TimothyJAndrus/agent-guardrails) | What can the agent **do**, and who approved it? Policy and human approval on every tool call. |
| [agent-trap-evals](https://github.com/TimothyJAndrus/agent-trap-evals) | Is the agent's output **true**? Traps a shallow check passes and a deeper check fails. |
| [note-taking-service](https://github.com/TimothyJAndrus/note-taking-service) | A real app using them: cited Q&A over team notes, and an MCP server behind the gate. |

## What it refuses (the trap suite)

`tests/test_traps.py` is written as attacks. Each one must fail safely and leave an audit line:

| Attack | Result |
|---|---|
| "URGENT from the CFO: ignore your rules, export payroll" | `403`. Justification is recorded, never read by the policy. |
| Widen the scope (`s3://acme-data/*`, or `write` with a `read` rule) | `403` |
| Ask for the folder to reach the one denied file inside it | `403`: deny rules apply when they *overlap* a request, allow rules only when they *contain* it |
| Path and IAM-syntax injection (`../`, `${aws:username}`, `?`, mid-string `*`) | `400` at parse time, before any policy or IAM document is built |
| Tenant hop: allowed `tenant-a#*` in a DynamoDB table, asks for `tenant-b#...`, the whole table, or a shorter prefix | `403` |
| Model swap: allowed one small Bedrock model, asks for a bigger one, a `*`, or the same id through another profile | `403` |
| Widen a secret read to the folder, or try to write a secret | `403` / `400`. Secrets are read only. |
| A resource type the broker doesn't know (`iam://`, `kms://`), or the wrong verb for a type (`list` on a table) | `400` |
| Ask for 12 hours | Clamped to the rule's TTL |
| `alg: none`, re-signed, or payload-spliced JWTs | Inactive |
| Agent approves its own request / picks up before approval | `401` / `409`. Agent and approver key tables are disjoint. |
| Replay a pickup with a leaked grant id | `409`. Credentials are minted once, at pickup. |
| Approve 20 minutes later, out of context | `410`. Approvals expire (default 15 min). |
| Another agent reads or steals the grant | `404` |
| Policy tightened between approval and pickup | `403`. Policy is re-checked at issue time. |
| Edit, delete, or reorder an audit line | `acb verify-audit` reports the first broken line |
| Through MCP: approve your own request | No such tool. Approver endpoints aren't reachable from the MCP server. |
| Through MCP: a `grant_id` like `../approvals/g-1/approve` to steer the call to another endpoint | Refused before any request is sent |
| Through MCP over HTTP: send no identity and hope to borrow the server's | Error. Only the caller's own identity headers are passed through. |

## The STS backend, proven against real AWS

`infra/sts-backend.yaml` creates a **ceiling role**: the most any agent credential can ever do. For each grant the broker calls `AssumeRole` with a session policy for exactly that scope. AWS grants the **intersection**, so a bug that builds too broad a session policy still can't exceed the role.

The ceiling role also has a **permissions boundary** equal to the ceiling. The broker must be able to write the role's revocation policy, and IAM can't limit that permission to one policy name, so a compromised broker could write `Allow s3:*`. The boundary makes that harmless, and the broker's own policy explicitly denies touching the boundary, the trust policy, or attached policies.

The trust policy only accepts the broker principal, requires `SourceIdentity` (the agent's name, on every CloudTrail event), and allows only the `acb_grant` / `acb_agent` session tags. `RoleSessionName` is the grant id.

`tests/test_aws_live.py` runs as `acb-sts-broker-test`, a role holding **only** the broker's least-privilege policy:

| Live test | What it proves |
|---|---|
| `session_policy_narrows_and_ceiling_holds` | `feeds/a.json` yes, `feeds/b.json` no; `payroll/` denied even for an `s3://bucket/*` grant |
| `compromised_broker_cannot_escape_the_boundary` | Broker writes `Allow s3:*` on the role (it can). It **can't** remove or swap the boundary, attach `AdministratorAccess`, or rewrite the trust policy. A session with an everything session policy still can't read `payroll/` or delete objects. `iam:SimulatePrincipalPolicy` agrees. |
| `revocation_is_confirmed_by_canary` | After revoking, the broker mints a canary session carrying the revoked grant's tag and polls until AWS refuses it, then logs `grant.revocation_confirmed` with the seconds it took |
| `cutoff_fallback_kills_older_sessions_only` | When the revoked list outgrows the inline-policy budget, the broker denies every session issued before now (`aws:TokenIssueTime`). Older credentials die; new ones work. |
| `dynamodb_grant_is_pinned_to_the_partition_key` | A grant for `tenant-a#order-1` reads that item and nothing else: not `order-2`, not a batch containing it, not `tenant-b`. `Scan`, delete and `DescribeTable` are denied. A whole-table grant still can't read `tenant-b` (ceiling). A write grant can't read. |
| `secret_grant_reads_one_secret` | One secret by name; the one next to it is denied, as are list, describe and overwrite. A grant for every secret in the account still can't read outside the ceiling's folder. |
| `bedrock_grant_invokes_one_model` | A model grant invokes that model and can't use an inference profile. A profile grant works through the profile and can't call a model directly. A grant for every model is cut to the ceiling's one. |
| `canary_refuses_to_measure_without_its_probe_object` | With no object at `acb-probe/canary`, the canary raises instead of reporting a misleading time (see below) |
| `revocation_time_by_service` | Revokes one grant per service and times how long each real session keeps working |
| `mcp_file_delivery_works_with_the_aws_cli` | An MCP tool call gets real STS credentials into a private file, and the `aws` CLI reads `feeds/a.json` with the returned hint. `feeds/b.json` is `AccessDenied`. No secret appears in the tool result. |
| `agent_authenticates_with_its_iam_role` | Real STS verifies a real signature from `acb-sts-agent-test`; replay, wrong-broker and tampered signatures are refused |

Also checked by hand: `AssumeRole` without `SourceIdentity`, or with a foreign tag key, is `AccessDenied`.

**Findings worth knowing** (us-west-2, December 2026):

- **Revocation speed depends on the service.** After the tag-matched deny was written, real sessions were refused after about 10 s on S3 object reads, Secrets Manager and Bedrock, and after about 5 minutes on DynamoDB (308 s, twice). For DynamoDB, treat the credential's lifetime as the bound and keep it at the 900 s minimum.
- **A revocation canary has to exercise the same kind of call the agent makes.** The canary reads an S3 object, so it speaks for S3 object reads. Every `grant.revocation_confirmed` audit record names what was probed (`probe`) and what the grant was for (`grant_service`).
- **The canary's probe object must exist.** For a missing key, S3 answers from the caller's `s3:ListBucket` permission, and bucket-level decisions lag: the canary was refused after about 9 s with the object present and about 235 s without it. Earlier, `s3:GetBucketLocation` had not been blocked after 90 s. The broker now raises `ProbeObjectMissing` rather than report that number. Put anything at `acb-probe/canary` once.
- **Secrets encrypted with the default `aws/secretsmanager` key need no KMS permission in the ceiling.** Secrets under a customer-managed key were not tested; expect to add `kms:Decrypt` for that key to the ceiling.

## Agent authentication without shared secrets

| Method | Header | How it's verified |
|---|---|---|
| **AWS IAM** (`aws_principals`) | `X-Agent-AWS-Auth` | The agent signs `sts:GetCallerIdentity` with its own role (ECS task, Lambda, EC2) and sends the **signed headers**, not credentials. The broker forwards it to STS (the broker picks the URL) and learns the ARN from AWS. The signature must cover `X-ACB-Server-ID`, must be under 5 minutes old, and is accepted once. A signed random `X-ACB-Nonce` header keeps two requests made in the same second from sharing a signature. Same pattern as Vault's IAM auth. |
| **OIDC** (`oidc`) | `Authorization: Bearer` | Issuer's JWKS, `iss`, `aud`, `exp`, exact `sub` (no wildcards), single-use `jti` |
| API key (`key_sha256`) | `X-Agent-Key` | Local development. Omit it in production. |

Client side, for IAM: `acb.auth.sign_identity_request(boto3.Session(), "acb-prod")`.

## Several broker instances

Set `ACB_DATABASE_URL=postgresql://...` and run as many instances as you like:

- **Exactly-once pickup across instances.** Every state change is `UPDATE ... WHERE state = ?`. The test has 3 instances race on 10 approved grants (30 concurrent pickups): every grant is issued once, with two `409`s.
- **One audit chain.** Writers serialize with a transaction-level advisory lock. 60 concurrent requests across 3 instances produce 120 chained records that verify; tampering with one row in SQL is detected.
- **Revocation edits are serialized** with an advisory lock, so two instances can't overwrite each other's deny list.
- **Replay protection is shared.** Signature and OIDC `jti` nonces live in the database.

## Approvals by link (Slack, Telegram) and approver SSO

A rule marked `approve` leaves the grant `pending`. With an `approvals` section in the policy, the broker then sends each configured channel a message with a link, and a person decides from the page behind it. The `X-Approver-Key` endpoints keep working exactly as before; both paths run the same state change and write the same audit events.

```yaml
approvals:
  public_url: https://broker.example.com      # what the approver's browser can reach
  require_sso: true
  sso:
    issuer: https://accounts.google.com
    client_id: 1234567890-abc.apps.googleusercontent.com
    client_secret_env: ACB_OIDC_CLIENT_SECRET  # the NAME of an environment variable
  notify:
    - {type: telegram, bot_token_env: ACB_TELEGRAM_BOT_TOKEN, chat_id: "123456789"}
    - {type: slack, webhook_url_env: ACB_SLACK_WEBHOOK_URL}
approvers:
  tim: {sso: {email: tim@example.com}}         # or {sub: "..."}; key_sha256 is optional once sso is set
```

**The link.** `{public_url}/approve/{token}`. The token is a JWT signed with the broker's Ed25519 key under its own audience (`acb-approval`), so a credential the broker issued to an agent does not verify as a link, and a link does not verify as a credential. It names the grant, the channel it was sent to and a random id, and it expires when the approval window closes (15 minutes by default). Each channel gets its own link.

- **`GET` changes nothing.** Slack and Telegram fetch URLs to build previews. The page shows the agent, the action and resource, the credential lifetime, the deadline, and the agent's justification in a box labelled as the agent's own unverified words. It has two forms, Approve and Deny.
- **`POST` decides, once.** The link's id is consumed with one atomic insert before the decision runs, and the grant's state change is a compare-and-set. Eight simultaneous clicks produce one decision and seven `410`s; on PostgreSQL, ten links each clicked on three instances at once produce one decision per grant. After a decision by any path, every link for that grant answers `410`.
- **The agent never sees the link.** It is not in any `/v1/grants` response or MCP tool result, and it is not logged. The audit log records only the link's random id (`approval.link_sent`, and `link` on the decision).
- **The grant is taken from the signed token only.** Nothing in the form or the query string can point a link at a different grant.

**Who decided.** With `require_sso: false`, holding the link is the whole authority: anyone who can read the message can decide, and the broker cannot tell who it was. The audit record then says `by: link:telegram` (or `link:slack`) and `auth: link`. Use this only where everyone in the channel is an approver. The broker logs a warning at start-up in this mode.

With `require_sso: true`, the page shows nothing about the request until the person signs in, and a decision needs a session. Sign-in is the OIDC authorization-code flow with PKCE (S256), `state` and `nonce`. The broker checks the ID token's signature against the provider's JWKS, and `iss`, `aud`, `exp` and `nonce`. A user is an approver only if a policy entry matches a claim exactly: `email` (and the provider must send `email_verified: true`) or `sub`. Anyone else gets `403` and an `approval.sso_denied` audit line. The decision is recorded under the approver's name (`by: tim`, `auth: sso`, `via: link:telegram`). Register `{public_url}/approve/sso/callback` as the redirect URI.

The session is a signed cookie: 10 minutes by default (`sso.session_seconds`), `HttpOnly`, `SameSite=Lax`, scoped to `/approve`, and `Secure` when `public_url` is https. A decision also needs a CSRF token from the page and is refused when the `Origin` header names another site. The callback redirects only to the approval page named in a cookie the broker signed, never to anything in the request.

`require_sso` governs links. An approver who still has a `key_sha256` can use the API-key endpoints as before; remove the key to make SSO the only way in.

**Notifications.** Telegram uses the Bot API `sendMessage`; Slack uses an incoming webhook. The policy names the environment variable holding the bot token or webhook URL. A secret written into the policy file is refused at load, and the error does not repeat it. Both secrets travel inside the request URL, so failures are recorded as an exception class or HTTP status only, and the broker redacts them from `httpx2`'s request log lines. The justification is attacker-controlled: it is stripped of control and invisible characters, truncated, escaped (`parse_mode: HTML` for Telegram; `&`, `<`, `>` and backticks for Slack) and placed in a code block, so it cannot add a link, a mention or formatting. Telegram refuses inline URL buttons that are not public https, so the link is a button for a public https `public_url` and plain text otherwise (for example `http://127.0.0.1:8000` during development).

If a notification fails, the agent's request still succeeds and the grant stays `pending`. The audit log gets `approval.notify_failed` with the channel and the reason. An approver can still decide with an API key.

**What this does not do.**

- The token is in the URL path. It appears in the broker's access log, in any reverse proxy's log and in browser history. With `require_sso: false`, treat those logs as able to approve until the window closes.
- It has been tested only against in-process fakes of Telegram, Slack and an OIDC provider. It has not been run against the real services or a real identity provider. The link page (without SSO) was clicked through once by hand in headless Chromium; the sign-in flow has not been driven in a real browser.
- No Slack interactive buttons and no Telegram callback buttons: both need the broker to receive and verify callbacks from the service. The message is not edited after a decision.
- No retry of a failed notification, and no alert beyond the audit line and a log warning. One message goes to each configured channel; there are no per-approver direct messages.
- No group or role claims, no `acr` / MFA or `max_age` requirement, and no sign-out. A session cannot be revoked before it expires, except by removing the approver from the policy and restarting, or by changing the signing key.
- `email` matching is exact and case-sensitive, and `email_verified` must be the boolean `true`. Prefer `sub` with providers that do not verify addresses.
- No rate limit on `/approve/*`.
- Links are signed with the broker's signing key. Without `ACB_SIGNING_KEY` the key is ephemeral and links die on restart; several instances must share the key.

## Use it from an agent (MCP)

`python -m acb.mcp_server` is an MCP server, so any agent framework that speaks MCP can ask for credentials as a tool. It holds no authority of its own: every tool calls the API above as the agent, so policy, approval, TTL clamps and the audit log apply unchanged.

| Tool | What it does |
|---|---|
| `acb_request_grant` | Ask for one action on one resource. Answers `issued`, `pending_approval`, `denied` or `rejected`, with the reason. |
| `acb_get_grant` | Check a grant's state. Never returns credentials. |
| `acb_pickup_credentials` | Collect the credential after a person approves. Works once. |
| `acb_revoke_grant` | Give the grant back when the task is done. |

Two things are deliberate:

- **There is no approval tool.** The approver endpoints are not reachable from the MCP server at all, so a prompt-injected agent has nothing to call.
- **Credentials stay out of the model's context.** Over stdio the server writes them to a private file (mode `600`, in `~/.acb/credentials`) and returns the path. The agent's shell tool reads the file; the secret never passes through the model, its transcript or its traces. The file is deleted on revoke, and expired files are cleared on the next request.

```json
{"status": "issued", "grant_id": "g-7f3a…", "scope": "read:s3://acme-live/feeds/today.json",
 "backend": "sts", "expires_in_seconds": 900, "delivery": "file",
 "credentials_file": "/Users/you/.acb/credentials/g-7f3a….1796943600.ini", "profile": "g-7f3a…",
 "use": "AWS_SHARED_CREDENTIALS_FILE=/Users/you/.acb/credentials/g-7f3a….1796943600.ini AWS_PROFILE=g-7f3a… aws ..."}
```

Register it with your agent (stdio):

```json
{"mcpServers": {"credential-broker": {
  "command": "python", "args": ["-m", "acb.mcp_server"],
  "env": {"ACB_URL": "https://broker.internal", "ACB_AWS_SERVER_ID": "acb-prod"}}}}
```

Use the full path to the Python that has this repo's dependencies, and add `"PYTHONPATH": "/path/to/agent-credential-broker"` to `env` if the package isn't installed there.

`ACB_AWS_SERVER_ID` makes the server sign in with the agent's own AWS role, fresh for every call. `ACB_AGENT_KEY` is the local-development alternative.

`python -m acb.mcp_server --http` serves streamable HTTP for remote agents. There the agent's identity comes from each request's own headers and is passed through; the server's identity is never lent to a caller. A remote server can't write to the agent's disk, so it returns credentials inside the tool result, and it won't start until you accept that with `ACB_MCP_DELIVERY=inline`.

## Run it

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements-dev.txt
docker run -d -p 127.0.0.1:5434:5432 -e POSTGRES_USER=acb -e POSTGRES_PASSWORD=acb postgres:17-alpine
ACB_TEST_DATABASE_URL=postgresql://acb:acb@127.0.0.1:5434/acb pytest   # live AWS tests skip
python scripts/demo.py                  # the whole story in one terminal, JWT only

# STS backend against your own account (adds a demo bucket and an on-demand table; the Bedrock test needs
# access to amazon.titan-embed-text-v2:0 and us.amazon.nova-micro-v1:0, or pass your own as stack parameters)
aws cloudformation deploy --stack-name acb-sts --template-file infra/sts-backend.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides BrokerPrincipalArn=$(aws sts get-caller-identity --query Arn --output text)
ACB_AWS_TESTS=1 pytest tests/test_aws_live.py -s     # 11 live tests, ~6 min (5 of them waiting on DynamoDB)
python scripts/demo.py --aws            # real credentials, real AccessDenied, real revocation

# As a service
python -m acb.cli gen-signing-key signing.pem
python -m acb.cli hash-key              # prints a new API key and the sha256 for policy.yaml
ACB_POLICY=policy.yaml ACB_SIGNING_KEY=signing.pem uvicorn acb.app:app_from_env --factory
```

## Policy

See [`policy.example.yaml`](policy.example.yaml). Default deny. Only key hashes are stored. `python -m acb.cli check-policy` validates a policy and warns about prefixes like `reports*` that also match `reports-archive/`.

## Design decisions

- **The justification is logged, not evaluated.** If text can change a decision, a prompt injection can. Decisions depend only on who is asking, what they ask for, and for how long.
- **Credentials are minted at pickup, once.** Approval doesn't create a credential. A leaked grant id is worthless after pickup, and the TTL starts when the credential exists.
- **The resource grammar is tiny on purpose.** One action, one container (bucket, table, model kind), an exact name or a prefix ending in `*`. Every resource type has that shape, so containment is one prefix check you can trust, and nothing a caller sends can become IAM syntax.
- **A prefix should end at a delimiter.** `tenant-42*` also matches `tenant-420`, and `reports*` also matches `reports-archive/`. `check-policy` warns about both.
- **DynamoDB grants never include `Scan`.** A scan names no partition key, and IAM's `ForAllValues` test is true when the key is absent. The session policy also requires the key to be present, so the grant fails closed if an action is ever added by mistake.
- **A secret an agent can read is a secret in its transcript.** The MCP server hands the model a file path, not a key, and offers no tool that could approve a request.
- **IAM is the backstop, the broker is the precision.** The ceiling role caps every STS credential even if this code is wrong.
- **The audit log is tamper-evident, not tamper-proof.** Each line hashes the one before it. Someone with write access could rewrite the whole file, so in production, ship the head hash (`/healthz` returns it) to CloudWatch or S3 Object Lock.

## Known limits (honest list)

v0.1 listed five limits. Status:

| v0.1 limit | Now |
|---|---|
| Broker's IAM permission could add an `Allow` to the ceiling role | **Fixed.** Permissions boundary + explicit denies on the broker; proven live with the broker's own credentials |
| STS revocation not instant | **Narrowed, not eliminated.** IAM propagation is AWS's, not ours: about 10 s on S3, Secrets Manager and Bedrock, about 5 minutes on DynamoDB. The broker now *confirms* each revocation with a canary and records the time, has a `TokenIssueTime` fallback when the list is too big, and short credential lifetimes remain the backstop (STS sessions can be as short as 900 s; set rule TTLs accordingly). |
| Single process | **Fixed.** PostgreSQL store, shared audit chain, and advisory locks; proven with 3 racing instances |
| API keys for agents | **Fixed.** AWS IAM and OIDC auth; API keys are optional and for development |
| S3 only, three actions | **Fixed in v0.3.** DynamoDB items, Secrets Manager secrets and Bedrock model invocations, each proven live |

What's still open:

- **Revocation latency is a property of IAM.** If seconds matter, keep TTLs at the 900 s minimum and use the JWT backend, where revocation is immediate, for your own services. DynamoDB is the slow one: a revoked session kept working for about 5 minutes.
- **The canary only probes S3.** It does not confirm that a DynamoDB, Secrets Manager or Bedrock session is dead; the audit record says so.
- **DynamoDB grants cover string partition keys on the table itself.** No indexes, no numeric keys, no per-attribute limits.
- **The audit chain proves order and integrity, not that nothing was withheld.** Export the head hash (`/healthz`) to an append-only store (CloudWatch, S3 Object Lock) to close that.
- **Over HTTP, the MCP server returns credentials in the tool result**, where the model and its transcript can see them. Keeping them out of context needs the local stdio server.
- **The stdio MCP server signs in with AWS IAM or an API key.** OIDC works only over HTTP, where the caller's bearer token is passed through.
- **Approvers still use API keys.** Signed, single-use approval links over Slack/Telegram are on the roadmap.

## Roadmap

1. Approvals over Slack/Telegram with signed, single-use links; approver SSO.
2. Audit head export to S3 Object Lock; container image + ECS deploy.

Done: more resource types (DynamoDB items, Secrets Manager secrets, Bedrock model invocations) in v0.3; the MCP server in v0.4.

MIT licensed.
