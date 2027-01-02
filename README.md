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

## Approvals by button (Slack, Telegram) and approver SSO

A rule marked `approve` leaves the grant `pending`. With an `approvals` section in the policy, the broker then sends each configured channel a message with **Approve** and **Deny** buttons, and a person decides from there. The `X-Approver-Key` endpoints keep working exactly as before; both paths run the same state change and write the same audit events.

```yaml
approvals:
  public_url: https://broker.example.com      # what the approver's browser can reach
  require_sso: true
  sso:
    issuer: https://accounts.google.com
    client_id: 1234567890-abc.apps.googleusercontent.com
    client_secret_env: ACB_OIDC_CLIENT_SECRET  # the NAME of an environment variable
  notify:
    - {type: telegram, bot_token_env: ACB_TELEGRAM_BOT_TOKEN, chat_id: "123456789"}   # mode: url (default)
    - {type: slack, webhook_url_env: ACB_SLACK_WEBHOOK_URL}
approvers:
  tim: {sso: {email: tim@example.com}}         # or {sub: "..."}; key_sha256 is optional once sso is set
  oncall: {sso: {group: acb-approvers}}        # anyone the provider puts in that group
```

**The buttons.** In the default `url` mode each button opens its own link, so one message carries two links: one that can only approve and one that can only deny (the token's `act` claim, inside the signature). Opening a button shows the request and a single confirm button; opening a URL never decides, because chat apps fetch URLs to build previews. A link from the Approve button cannot be used to deny, and trying does not spend it. Nothing comes back from Telegram or Slack in this mode: the broker only sends, so it needs no webhook and no update polling, and a Telegram bot token shared with another program that long-polls `getUpdates` keeps working for both. Telegram refuses URL buttons that are not public https, so with a loopback or plain-http `public_url` the two links are written out as text instead. Two optional modes have the chat service call the broker back; see [Callback and interactive buttons](#callback-and-interactive-buttons).

**The link.** `{public_url}/approve/{token}`. The token is a JWT signed with the broker's Ed25519 key under its own audience (`acb-approval`), so a credential the broker issued to an agent does not verify as a link, and a link does not verify as a credential. It names the grant, the channel it was sent to, a random id and, for a button, the one decision it can make; it expires when the approval window closes (15 minutes by default). Each button in each channel gets its own link.

- **`GET` changes nothing.** Slack and Telegram fetch URLs to build previews. The page shows the agent, the action and resource, the credential lifetime, the deadline, and the agent's justification in a box labelled as the agent's own unverified words, then the button's one decision (a link without `act`, minted by an operator, offers both).
- **`POST` decides, once.** The link's id is consumed with one atomic insert before the decision runs, and the grant's state change is a compare-and-set. Both buttons of one message, each tapped four times at once, produce one decision and seven `410`s; on PostgreSQL, ten links each clicked on three instances at once produce one decision per grant. After a decision by any path, every link for that grant answers `410`.
- **The agent never sees the link.** It is not in any `/v1/grants` response or MCP tool result, and it is not logged. The audit log records only the links' random ids (`links` on `approval.link_sent`, and `link` on the decision).
- **The grant is taken from the signed token only.** Nothing in the form or the query string can point a link at a different grant.

**Who decided.** With `require_sso: false`, holding the link is the whole authority: anyone who can read the message can decide, and the broker cannot tell who it was. The audit record then says `by: link:telegram` (or `link:slack`) and `auth: link`. Use this only where everyone in the channel is an approver. The broker logs a warning at start-up in this mode.

With `require_sso: true`, the page shows nothing about the request until the person signs in, and a decision needs a session. Sign-in is the OIDC authorization-code flow with PKCE (S256), `state` and `nonce`. The broker checks the ID token's signature against the provider's JWKS, and `iss`, `aud`, `exp` and `nonce`. A user is an approver only if a policy entry matches a claim exactly: `email` (and the provider must send `email_verified: true`), `sub`, or `group`, which must be one entry of the ID token's groups claim (`groups`, or the name in `sso.groups_claim`). A person listed by `email` or `sub` is matched before any group, so they keep their own name. Anyone else gets `403` and an `approval.sso_denied` audit line. The decision is recorded under the approver's name and the person who signed in (`by: oncall`, `user: ola@example.com`, `auth: sso`, `via: link:telegram`). Register `{public_url}/approve/sso/callback` as the redirect URI. Each sign-in's `state` is spent on the first callback, before the code is redeemed, so a replayed callback fails even at a provider that would take a code twice.

The session is a signed cookie: 10 minutes by default (`sso.session_seconds`), `HttpOnly`, `SameSite=Lax`, scoped to `/approve`, and `Secure` when `public_url` is https. A decision also needs a CSRF token from the page and is refused when the `Origin` header names another site. The callback redirects only to the approval page named in a cookie the broker signed, never to anything in the request.

`require_sso` governs links. An approver who still has a `key_sha256` can use the API-key endpoints as before; remove the key to make SSO the only way in.

**Multi-factor sign-in.** OIDC has no single "a second factor happened" claim, so you name what your provider sends, and the broker refuses a sign-in that does not show it:

```yaml
  sso:
    issuer: https://keycloak.example.com/realms/acme
    client_id: acb-approvals
    client_secret_env: ACB_OIDC_CLIENT_SECRET
    require_amr: [otp, hwk, mfa]      # the ID token's amr list must contain at least one of these
    require_acr: [gold]               # the ID token's acr must be one of these; also sent as acr_values
    max_auth_age: 300                 # the sign-in itself must be under 5 minutes old (auth_time); sent as max_age
```

Each setting you give must hold; set one or more. `amr` and `acr` values are exact strings: `MFA` is not `mfa`, a string is not a one-item list, and the right word in the wrong claim does not count. `max_auth_age` needs `auth_time` in the token and refuses a sign-in older than the limit (plus 60 s of clock skew), so a provider session from this morning does not stand in for a fresh one. A refused sign-in gets `403` and an `approval.sso_mfa_refused` audit line with the approver's name and what the provider actually sent, which is also the easiest way to find out what your provider puts in `amr` and `acr`. A successful one writes `mfa: true` and the provider's `amr`, `acr` and `auth_time` on `approval.sso_login`, and `mfa` plus the session id on the decision. Turning MFA on invalidates sessions that were started without it. With `require_sso: true` and neither `require_amr` nor `require_acr`, the broker warns at start-up that approvers need only a password.

The broker cannot see the second factor itself. It trusts the provider's signed statement, so this is only as good as the provider's claim. Which claims providers send:

| Provider | What to require | Tried here |
|---|---|---|
| Keycloak | `require_amr: [otp]` (or `webauthn`, `hwk`) with the AMR protocol mapper on the client and a reference value on each login step. Set each step's `default.reference.maxAge` too (the test uses 3600): left at 0, a step done more than a moment before the token is issued drops out of `amr`, so an approver who takes a few seconds to type the code gets `amr: [otp]` or nothing, which CI caught. `require_acr` with Keycloak's level-of-authentication flow also works in principle | **Yes**, live, with TOTP (below) |
| Okta | `amr` in the ID token (`mfa`, `otp`, `hwk`, ...) per Okta's documentation, or an `acr` value from an authentication policy | No |
| Microsoft Entra ID | Enforce MFA with Conditional Access. Whether `amr` appears in an ID token depends on the token version; check the `approval.sso_mfa_refused` line before relying on it | No |
| Google | Google ID tokens carry neither `amr` nor `acr`. Enforce 2-Step Verification in the Google Workspace admin console instead; the broker cannot check it | No |

**Sign-out.** A signed-in approver sees a **Sign out** button on the request page (`POST /approve/sso/logout`, with the page's CSRF token and an `Origin` check). The session cookie is a signed token, so deleting it from one browser would leave any copy, in another tab or in a thief's hands, working until it expires. Sign-out instead records the session id as ended, in the same store as the replay nonces (so on PostgreSQL every instance sees it at once), and the broker refuses that session everywhere from then on, writing `approval.sso_logout`. If the provider publishes an `end_session_endpoint`, the signed-out page links to it, because the provider's own session is separate and the next sign-in may skip its password form otherwise.

**Identity providers.** Any OpenID Connect provider with a discovery document works. The issuer must be https; the one exception is a provider on a loopback address (`http://127.0.0.1:5556/dex`), for development and tests, and then every endpoint it advertises must be on that same origin.

| Provider | `issuer` | Register | Who to list |
|---|---|---|---|
| Google | `https://accounts.google.com` | A "Web application" OAuth client with the redirect URI | `email` (Google sends `email_verified`) or `sub`. Google ID tokens carry no groups. |
| Okta | `https://<your-domain>.okta.com/oauth2/default` (a custom authorization server), or `https://<your-domain>.okta.com` (the org server) | An OIDC "Web Application" with the redirect URI and the authorization-code grant | `email`, `sub`, or `group`: add a `groups` claim to the ID token (the app's Sign On tab for the org server, Claims for a custom one) with a filter for the groups you need, and add `groups` to `sso.scopes` if the claim is tied to that scope. |
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant-id>/v2.0` | An app registration (Web platform) with the redirect URI and a client secret | `sub` or `group`. Entra does not send `email_verified`, so `email` never matches. `sub` is per application: sign in once and read it from the `approval.sso_denied` audit line. "Add groups claim" under Token configuration emits group **object ids**, so list the id, not the name. |
| Dex, Keycloak, Authentik | The provider's issuer URL | A confidential client with the redirect URI | Any of the three. Dex needs `groups` in `sso.scopes` to send groups. |

```yaml
  sso:
    issuer: https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0
    client_id: 11111111-1111-1111-1111-111111111111
    client_secret_env: ACB_OIDC_CLIENT_SECRET
    scopes: [openid, email]
    groups_claim: groups        # default; Auth0-style namespaced claims (https://example.com/groups) work too
```

Things a provider can do that the broker refuses rather than guess: a multi-tenant issuer such as Entra's `common` endpoint (the discovery document names a templated issuer, which does not match), a groups claim that is a string rather than a list, and Entra's "groups overage" (more than 200 groups, sent as a link instead of a list). Each of these is a failed match, never a pass.

**Notifications.** Telegram uses the Bot API `sendMessage`; Slack uses an incoming webhook. The policy names the environment variable holding the bot token or webhook URL. A secret written into the policy file is refused at load, and the error does not repeat it. Both secrets travel inside the request URL, so failures are recorded as an exception class or HTTP status only, and the broker redacts them from `httpx2`'s request log lines. The justification is attacker-controlled: it is stripped of control and invisible characters, truncated, escaped (`parse_mode: HTML` for Telegram; `&`, `<`, `>` and backticks for Slack) and placed in a code block, so it cannot add a link, a mention or formatting. Slack gets the request as a Block Kit section plus an actions block with the two buttons (`primary` and `danger`), with the same text as the notification fallback and no link in it.

**MFA and sign-out, proven against Keycloak.** `ACB_OIDC_LIVE=1 pytest tests/test_oidc_keycloak_live.py` starts `quay.io/keycloak/keycloak:26.4` on a loopback port and creates a realm through the admin API with random passwords, a random client secret and a random TOTP seed. `tim` has a TOTP authenticator; `pat` has only a password; both are listed approvers, and the policy says `require_amr: [otp]`. The test fills in Keycloak's own login and one-time-code forms, computing each code from the seed with RFC 6238 as an authenticator app would. CI runs it on every push.

| Live test | What it proves |
|---|---|
| `totp_sign_in_meets_require_amr_and_the_decision_records_it` | Password plus a real one-time code; Keycloak's ID token says `amr: [pwd, otp]`; the approval is recorded with `mfa: true` and the session id. |
| `password_only_approver_is_refused_by_require_amr` | A listed approver who signs in with only a password (`amr: [pwd]`) gets `403` and `approval.sso_mfa_refused`; the grant stays pending. |
| `wrong_one_time_code_never_reaches_the_broker` | Keycloak keeps the user on its form; the broker sees no callback. |
| `sign_out_ends_the_session_on_the_broker_and_offers_keycloaks_sign_out` | Signed in by someone slow to type the code (the next 30 s window), still `amr: [pwd, otp]`. After sign-out, the same browser and a copy of its cookies both get `401` on the page and on the decision; the page links to Keycloak's `end_session_endpoint`, which answers. |
| `max_auth_age_makes_keycloak_ask_again_after_the_window` | The broker sends `max_age`; once it has passed, Keycloak shows its login form again instead of reusing its session. |

**Proven against a real provider.** `ACB_OIDC_LIVE=1 pytest tests/test_oidc_live.py` writes a Dex configuration with a random client secret and random passwords, starts `ghcr.io/dexidp/dex:v2.46.1` on a loopback port, and runs the broker under uvicorn. Every request is real HTTP, and Dex signs the ID tokens with keys it generates at start-up. CI runs it on every push.

| Live test | What it proves |
|---|---|
| `real_password_sign_in_then_approve` | Dex's own login form, a real code exchange with PKCE and the client secret, a JWKS-verified ID token, then the decision form with its CSRF token. The audit record has `by: tim`, `user` and the `sub` Dex issued. The link is then dead. |
| `real_user_who_is_not_listed_is_refused` | A real user with the right password but no policy entry gets `403` and `approval.sso_denied`. |
| `wrong_password_never_reaches_the_broker` | Dex keeps the user on its form; the broker sees no callback. |
| `real_group_claim_signs_in_under_the_group_approver` | Dex's groups claim (`authors`) matches a `group:` entry; the decision is recorded under the group's approver name with the person's address. |
| `real_sub_claim_matches_exactly` | The `sub` Dex issues matches a `sub:` entry; another user of the same provider does not. |
| `replayed_callback_is_refused_by_the_broker_and_the_provider` | The same callback URL a second time fails. |
| `real_id_tokens_with_the_wrong_nonce_or_audience_are_refused` | Genuine Dex tokens checked against the wrong nonce, the wrong audience, a broker clock past `exp`, and re-signed with another key under Dex's `kid`: each is refused. A wrong PKCE verifier is refused by Dex. |
| `real_browser_sign_in_then_approve` | The same flow in headless Chromium, clicking through Dex's pages. Runs when Playwright is installed (it is not in CI). |

If a notification fails, the agent's request still succeeds and the grant stays `pending`. The audit log gets `approval.notify_failed` with the channel and the reason. An approver can still decide with an API key.

### Callback and interactive buttons

Both are optional, both make the chat service call the broker, and both identify the person who pressed by their chat account rather than your identity provider. So both are refused together with `require_sso: true`, and each needs at least one approver with that account:

```yaml
approvals:
  public_url: https://broker.example.com
  notify:
    - {type: telegram, bot_token_env: ACB_TG_APPROVALS_BOT, chat_id: "123456789", mode: callback,
       webhook_secret_env: ACB_TG_WEBHOOK_SECRET}
    - {type: slack, webhook_url_env: ACB_SLACK_WEBHOOK_URL, mode: interactive,
       signing_secret_env: ACB_SLACK_SIGNING_SECRET}
approvers:
  tim: {telegram: {user_id: "123456789"}, slack: {user_id: U012AB3CD}}   # no API key needed
```

**Telegram `callback`: use a bot of its own.** The buttons carry `callback_data` (`a|<grant>|<mac>`, 61 bytes; the MAC is keyed from the broker's signing key and covers the decision, the grant and the channel) and Telegram posts each press to `{public_url}/approve/telegram/{channel}/webhook`. Telegram delivers updates either by webhook or to `getUpdates`, never both: **registering the webhook stops `getUpdates` for that bot**, so a bot token that another program long-polls (a chat assistant, a gateway) must not be used in this mode. Register it with `python -m acb.cli telegram-webhook policy.yaml telegram --set --dedicated-bot` (it refuses without `--dedicated-bot`, asks Telegram for `callback_query` updates only, and `--delete` undoes it). A press is accepted only with the webhook's secret token in `X-Telegram-Bot-Api-Secret-Token`, a valid MAC, from the configured chat, by a listed Telegram user id; then the message's single-use id is spent and the same `decide` runs. The broker answers the press and edits the message to say who decided, which removes the buttons.

**Slack `interactive`.** The buttons carry an approval token (with `act`) in `value` instead of a URL. Turn on Interactivity in the Slack app that owns the incoming webhook and set its Request URL to `{public_url}/approve/slack/{channel}/interactive`. The broker checks Slack's `v0` signature over the raw body with the app's signing secret and refuses a timestamp more than 5 minutes off, then checks the token, that the button and the token agree, and that the Slack user id is listed. The message is replaced through the interaction's `response_url`, which the broker posts to only when it is `https://hooks.slack.com/...`. Someone who is not an approver gets a private reply and spends nothing.

Both modes record `by: tim`, `auth: telegram` (or `slack`), `via: callback:telegram` (or `interactive:slack`) and the person's chat `user` id. A press from someone else is `approval.button_denied`; a bad signature, secret, MAC, chat or token is `approval.button_rejected`; a second press on a decided message is `approval.button_replayed`.

**What this does not do.**

- The token is in the URL path. It appears in the broker's access log, in any reverse proxy's log and in browser history. With `require_sso: false`, treat those logs as able to approve until the window closes.
- Sign-in has been run against one real provider: Dex, in Docker, on this machine (`tests/test_oidc_live.py`, above). Google, Okta and Entra ID have not been tried; the table above follows their documentation.
- Telegram accepted one real message with the two URL buttons (December 2026). Everything else about Telegram and Slack, including callback mode, the webhook, Slack's signatures and `response_url`, has been tested against in-process fakes only.
- In `url` mode the message is not edited after a decision; its buttons lead to a page that says the request is decided. Approving takes two taps: one to open, one to confirm.
- In callback and interactive modes the person is whoever controls the listed chat account. That is weaker than `require_sso`, which is why the two cannot be combined.
- No retry of a failed notification, and no alert beyond the audit line and a log warning. One message goes to each configured channel; there are no per-approver direct messages.
- No `acr` / MFA or `max_age` requirement, and no sign-out. A session cannot be revoked before it expires, except by removing the approver from the policy and restarting, or by changing the signing key. Group membership is read once, at sign-in.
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
ACB_OIDC_LIVE=1 pytest tests/test_oidc_live.py -v    # approver sign-in against Dex in Docker, ~10 s
python scripts/demo.py --aws            # real credentials, real AccessDenied, real revocation

# As a service
python -m acb.cli gen-signing-key signing.pem
python -m acb.cli hash-key              # prints a new API key and the sha256 for policy.yaml
ACB_POLICY=policy.yaml ACB_SIGNING_KEY=signing.pem uvicorn acb.app:app_from_env --factory
```

## Run it on ECS, with the audit head in S3 Object Lock

**The audit head export.** The hash chain shows that records were not edited or reordered, but someone who can write the log can replace it with a new chain that verifies on its own. With `ACB_AUDIT_EXPORT_BUCKET` set, the broker writes a small checkpoint to S3 each time the head has changed (checked every `ACB_AUDIT_EXPORT_INTERVAL` seconds, default 60):

```json
{"server_id": "acb-prod", "head": "9c1f…", "records": 412, "head_ts": 1796943600.118, "ts": 1796943655.402}
```

It means "record 412 of the chain had hash `9c1f…`". There is one object per head, written with `If-None-Match: *` so a second instance or a restart adds no second copy, and keys sort by time (`audit-head/20261210T120000.118Z-000000000412-<head>.json`). An S3 failure is logged and retried on the next tick; it never stops the service. `/healthz` reports `audit_export.last_export_ts`, `last_head`, `last_records` and `last_error`.

| Variable | Meaning |
|---|---|
| `ACB_AUDIT_EXPORT_BUCKET` | Turns the export on. The bucket must have Object Lock enabled. |
| `ACB_AUDIT_EXPORT_PREFIX` | Key prefix, default `audit-head/` |
| `ACB_AUDIT_EXPORT_INTERVAL` | Seconds between checks, default `60` |
| `ACB_AUDIT_EXPORT_LOCK_MODE`, `ACB_AUDIT_EXPORT_RETENTION_DAYS` | Set retention on each object (`GOVERNANCE` or `COMPLIANCE`, and days). Leave both unset to use the bucket's default retention. |

```bash
python -m acb.cli export-audit-head data/audit.jsonl --to s3://my-audit-bucket/audit-head --server-id acb-prod   # one-off
python -m acb.cli verify-audit data/audit.jsonl --against s3://my-audit-bucket/audit-head                        # exit 1 on any mismatch
python -m acb.cli verify-audit --database-url postgresql://... --against s3://my-audit-bucket/audit-head         # the PostgreSQL chain
```

`verify-audit --against` checks the chain, then checks every version of every checkpoint against it, and names the first checkpoint that does not match. `tests/test_audit_export.py` is written as attacks: the whole chain rewritten after an export, the log truncated below a checkpoint or deleted, a record edited before a checkpoint, a clean log swapped in, and a forged second version written over a checkpoint's key. Each one exits 1. Having no checkpoints at all is also a failure.

What Object Lock gives, exactly:

- **`COMPLIANCE`**: nobody, including the account root user, can delete the object version or shorten its retention until it expires. Use this in production. It also means the bucket cannot be emptied or deleted until then.
- **`GOVERNANCE`**: a principal with `s3:BypassGovernanceRetention` can delete the version or shorten its retention by asking for the bypass explicitly. Everyone else cannot. The demo template defaults to `GOVERNANCE` for 1 day so that the stack can be torn down.

The broker needs `s3:PutObject` on the prefix and nothing else when the bucket has a default retention (`s3:PutObjectRetention` only if it sets retention itself). It never needs delete or bypass, and the ECS template denies both explicitly. Verifying needs `s3:ListBucketVersions` and `s3:GetObjectVersion`; run it as an operator, not as the broker.

Limits of the export: records written after the last checkpoint (up to one interval) are not anchored yet, and `verify-audit` says how many. A broker that is stopped from exporting anchors nothing, so alert on `last_error` and on a stale `last_export_ts`. Someone holding the broker's `PutObject` can add junk checkpoints; that makes verification fail loudly, it cannot make a rewritten chain pass.

**The container.** The image runs as uid 10001 with a read-only root filesystem; `/data` is the only writable path. Nothing secret is in the image. The policy and signing key come from files (`ACB_POLICY`, `ACB_SIGNING_KEY`) or, because ECS injects secrets as environment variables, from the text itself (`ACB_POLICY_YAML`, `ACB_SIGNING_KEY_PEM`). Setting both forms of one setting is refused.

```bash
docker build -t acb .
docker run --read-only --cap-drop ALL -p 127.0.0.1:8000:8000 \
  -e ACB_POLICY_YAML="$(cat policy.yaml)" -e ACB_SIGNING_KEY_PEM="$(cat signing.pem)" acb
scripts/docker_smoke.sh     # builds, runs it read-only, requests and introspects one grant, checks the uid
scripts/postgres_smoke.sh   # the same image on PostgreSQL with TLS and a secret, across three containers
```

**ECS Fargate.** `infra/ecs.yaml` is one stack for a short live test: a VPC with two public subnets and no NAT gateway, an ALB that accepts only `AllowedCidr`, one ARM64 task (0.25 vCPU, 0.5 GB) whose security group accepts only the ALB, PostgreSQL for the broker's state, a 7-day log group, and the audit bucket (Object Lock, versioning, public access blocked, TLS only, retained when the stack is deleted). The task role holds the `BrokerPolicy` from `infra/sts-backend.yaml` plus `s3:PutObject` on the checkpoint prefix, and may assume no role except the ceiling role. The execution role can pull one ECR repository and read one SSM parameter and one secret. `sts-backend.yaml` has a new optional parameter, `ExtraBrokerPrincipalArn` (default empty), that adds the task role to the ceiling role's trust policy.

```bash
scripts/deploy_ecs.sh --profile my-profile --region us-west-2      # AllowedCidr defaults to this machine's address
ACB_AWS_TESTS=1 pytest tests/test_aws_live.py -k audit_checkpoint -s
scripts/teardown_ecs.sh --profile my-profile --region us-west-2
```

**PostgreSQL, so state outlives a task.** Grants, replay nonces and the audit chain live in RDS for PostgreSQL 17, so a replaced task carries on with the same grants and the same chain, and a deployment starts the new task before stopping the old one.

| Setting | Value |
|---|---|
| Instance | `db.t4g.micro`, single-AZ, 20 GB gp3 (`DatabaseInstanceClass`, `DatabaseAllocatedStorage`, `DatabaseMultiAz`) |
| Network | Two private subnets whose route table has only the VPC-local route. The database security group accepts 5432 from the task's security group only and has no egress; the task's group gets one egress rule, 5432 to the database. `PubliclyAccessible: false`. |
| Encryption | Storage encrypted with the account's `aws/rds` key; `rds.force_ssl = 1`, so a connection without TLS is refused |
| Certificate check | `sslmode=verify-full`: the server certificate must chain to the RDS CA bundle (`infra/certs/rds-global-bundle.pem`, copied into the image at `/etc/acb/rds-ca.pem`) and name the instance endpoint, so nothing else in the VPC can pose as the database and collect the password. A `verify-*` URL whose `sslrootcert` file is missing fails at start-up with that reason. Refresh the bundle with `scripts/update_rds_ca.sh`. |
| Credentials | `ManageMasterUserPassword`: RDS creates the password in Secrets Manager and rotates it (every 7 days by default). It never passes through the template, the deploy script or the task definition. |
| How the broker connects | `ACB_DATABASE_URL=postgresql://<endpoint>:5432/acb?sslmode=verify-full&sslrootcert=/etc/acb/rds-ca.pem` (no user or password in it) and `ACB_DATABASE_CREDENTIALS=<secret ARN>`. The broker reads the secret each time its pool opens a connection (cached 60 s), so a rotation needs no restart. The task role may `GetSecretValue` on that one secret. |
| Backups and deletion | 7 days of automated backups (`DatabaseBackupRetentionDays`). `DeletionPolicy: Snapshot`, so deleting the stack leaves a final snapshot. `DatabaseDeletionProtection` defaults to `false` for the demo; set it to `true` (or `deploy_ecs.sh --deletion-protection`) for anything real. |

Why RDS and not Aurora Serverless v2: cost. At us-west-2 list prices `db.t4g.micro` is $0.016 an hour; Aurora Serverless v2 bills at least 0.5 ACU, $0.06 an hour. Aurora can now pause at 0 ACU, but the broker's audit export reads the chain head every interval, so it would never pause. `CreateDatabase=false` (`deploy_ecs.sh --no-database`) keeps the old single-task layout: SQLite and JSONL in task storage, lost with the task.

`scripts/postgres_smoke.sh` checks this wiring locally, without AWS: PostgreSQL 17 with TLS required and a server certificate from a CA made for the run, which the brokers trust with `verify-full` (a connection that trusts only the RDS bundle, or names another host, is refused first, so the check is real), a local Secrets Manager (moto server) holding an RDS-shaped secret, and the image run read-only. Broker A issues one grant and leaves one pending, and is removed; broker B finds both, introspects A's token as active, approves and picks up the pending grant, and `verify-audit --database-url` reads one chain of 5 records across both; then the password is rotated in the database and the secret, and broker C connects with nothing but the secret. `tests/test_db_credentials.py` covers the same against a real PostgreSQL in-process, including a rotation while a pool is open. CI runs both.

`deploy_ecs.sh` creates the ECR repository if needed, builds and pushes the image, creates the Ed25519 signing key directly in Secrets Manager (`python -m acb.cli gen-signing-key-secret`: generated in memory, never written to disk or printed, never replaced if it exists), stores the policy in SSM, deploys the stack, and updates the `acb-sts` stack so the ceiling role trusts the task role. Without `--policy FILE` it writes a small demo policy in which the identity running the script is the only agent and signs in with IAM. `teardown_ecs.sh` puts the trust policy back, refuses to go on if the database has deletion protection on, deletes the stack, deletes the database's final snapshot (`--keep-db-snapshot` keeps it), empties the audit bucket with governance bypass and deletes it, then deletes the secret, the parameter and the repository. It cannot remove `COMPLIANCE`-mode objects before they expire; it says so and leaves the bucket.

Estimated cost while the stack exists, from us-west-2 list prices and not measured: about $0.07 an hour ($1.65 a day). That is the ALB at about $0.0225, three public IPv4 addresses at $0.005 each, the task at about $0.01, the database at $0.016 plus 20 GB of gp3 at $0.115 per GB-month (about $0.003 an hour), and two secrets at $0.40 a month each. Traffic, logs, backups within the database's size, and ECR are small at test volumes. A kept final snapshot costs about $0.095 per GB-month.

Not done, or not verified:

- **Deployed once without the database, for about twenty minutes, then torn down** (us-west-2, 2026-12-10). On the running task: an IAM-signed request got an STS credential that read its one object and was refused the sibling object; a request outside the policy was denied; revocation worked; the exporter wrote checkpoints, each locked GOVERNANCE for a day; and the live test confirmed the task's permissions cannot delete or overwrite a locked checkpoint. Teardown left nothing behind. Not tried: HTTPS with a certificate, COMPLIANCE mode, a task replacement, and any load.
- **The default `AllowedCidr` is one address, and that can be wrong.** If your network leaves through a NAT pool, your address changes between connections and the load balancer times out. The deploy script now says so when `/healthz` does not answer; pass `--allowed-cidr` with your provider's range.
- **The database has not been deployed.** The template passes `cfn-lint` and `aws cloudformation validate-template`, `tests/test_infra.py` checks the properties above, and `scripts/postgres_smoke.sh` runs the image against a local PostgreSQL and a local Secrets Manager. No RDS instance has been created from this template, so the RDS-managed secret, its rotation, the private subnets and a real task replacement are proven only by their local equivalents.
- **Certificate verification is proven against a local CA, not an RDS endpoint.** `verify-full` with the RDS bundle is what the template sets, and the smoke test shows the same setting refusing a wrong CA and a wrong host name, but no connection to a real RDS certificate has been made yet. That happens with the live run.
- **A rotation can fail one new connection.** For up to 60 s after RDS rotates the password, a new connection may use the cached old one; the pool retries it. Open connections are not affected.
- **Plain HTTP unless you pass `--certificate-arn`.** Credentials the broker returns cross the internet unencrypted between `AllowedCidr` and the ALB. The template refuses `0.0.0.0/0` without a certificate, but a narrow CIDR is not encryption. With a certificate you also need a DNS name that matches it; the template creates no DNS record.
- **One task, no autoscaling, no WAF, no alarms**, and nothing watches `audit_export.last_error`.
- **The image is not pinned by digest at build time** (`python:3.13-slim` is a moving tag) and is not signed. The deploy script does pin the pushed image by digest in the task definition.
- **`s3:PutObjectRetention` on explicit lock modes** and the behaviour of `If-None-Match` on a versioned, locked bucket follow the AWS documentation; the live test exercises the bucket-default path only.

## Diagrams

![Architecture: an agent, directly or through the MCP server, asks the broker; the broker reaches AWS STS and IAM, the S3 audit bucket, a chat channel with Approve and Deny buttons and an identity provider; a human approver decides](docs/diagrams/architecture.png)

More in [`docs/diagrams`](docs/diagrams/README.md): [inside the broker](docs/diagrams/architecture-broker.png), [grant, use, revoke](docs/diagrams/sequence-grant.png), [a request that needs a human](docs/diagrams/sequence-approval.png), [the grant lifecycle](docs/diagrams/state-grant.png) and [the ECS deployment](docs/diagrams/deployment.png).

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
- **The audit head export anchors the chain; it does not store it.** Checkpoints in S3 Object Lock show that a chain was rewritten or cut short after an export. Records written since the last checkpoint (up to one interval) are not anchored, and the log itself still lives with the broker.
- **The ECS template's PostgreSQL has been proven locally, not on RDS.** State now outlives a task (grants, nonces and the audit chain are in the database), but the RDS instance, its managed secret and its rotation have not been run in AWS.
- **Over HTTP, the MCP server returns credentials in the tool result**, where the model and its transcript can see them. Keeping them out of context needs the local stdio server.
- **The stdio MCP server signs in with AWS IAM or an API key.** OIDC works only over HTTP, where the caller's bearer token is passed through.
- **Without `require_sso`, an approval link is a bearer token.** Whoever can read the chat message, an access log or the browser history can decide until the window closes. The token is in the URL path. A button link can make only its one decision.
- **Telegram callback buttons need a bot of their own.** Registering the webhook stops `getUpdates` for that bot. The default URL buttons need neither.
- **Approver sign-in has been run against two real providers in Docker: Dex, and Keycloak with TOTP for MFA.** Google, Okta and Entra ID are documented but not tried. MFA is whatever the provider's signed `amr`/`acr` says; Google sends neither, so the broker cannot require MFA there. There is no rate limit on `/approve/*`.
- **Sign-out ends the broker's session, not the provider's.** The signed-out page links to the provider's `end_session_endpoint` when it has one; following it is up to the person.
- **`require_sso` governs links only.** An approver who keeps an API key can still use the key endpoints.
- **Database TLS is only as strict as `ACB_DATABASE_URL` says.** The ECS template uses `sslmode=verify-full` with the RDS CA bundle in the image, and the broker warns at start-up when a non-local URL uses anything weaker, but it does not refuse to run. The bundle is a copy: when AWS adds a CA, run `scripts/update_rds_ca.sh` and rebuild.
- **A new database connection can fail once for up to 60 seconds after a password rotation**, while the cached secret is still the old one. The next attempt reads the new secret.
- **Approving from a URL button takes two taps:** the button opens the request page, and a second press decides. Callback mode is one tap but needs a dedicated bot (Telegram) or a public interactivity URL (Slack).

## Roadmap

Done so far:

- v0.3: more resource types (DynamoDB items, Secrets Manager secrets, Bedrock model invocations).
- v0.4: the MCP server.
- v0.5: approvals by signed, single-use link over Slack and Telegram, with approver SSO; the audit head export to S3 Object Lock; the container image and the ECS template.
- v0.6: approver sign-in against a real OIDC provider (Dex in Docker), with group claims; PostgreSQL (RDS, managed and rotated secret) in the ECS template so state outlives a task; Approve and Deny buttons in Telegram and Slack in place of a plain link.

Since v0.6: the database connection verifies the server certificate (`sslmode=verify-full` against the RDS CA bundle baked into the image), with a start-up warning for weaker settings; approver MFA (`require_amr`, `require_acr`, `max_auth_age`) and sign-out that ends the session on every instance, proven live against Keycloak with TOTP.

Next: a live run of the RDS stack in AWS.

MIT licensed.
