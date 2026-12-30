# Diagrams

Six diagrams, drawn from the code. Each `.html` file is self-contained and is the source of
truth. GitHub shows the markup of an HTML file, not the drawing, so each one has a `.png`
exported from it; the pictures are at the end of this page.

| Diagram | Shows |
|---|---|
| [`architecture.html`](architecture.html) | The broker, who calls it (an agent directly or through the MCP server, a human approver) and what it reaches: AWS STS and IAM on the ceiling role, the S3 audit bucket, a chat channel (and, in callback or interactive mode, the button press it posts back), an identity provider. Zones are the agent side, the approver side and the AWS account. |
| [`architecture-broker.html`](architecture-broker.html) | Inside the broker process: the HTTP API, policy, grant store, audit log, the JWT and STS backends, approval links and the audit head export. |
| [`sequence-grant.html`](sequence-grant.html) | The main path on the STS backend when a rule says `allow`: request, `AssumeRole` with a session policy, credentials returned once, use against S3, revoke, the deny written to the role, and the canary that confirms it. |
| [`sequence-approval.html`](sequence-approval.html) | A rule that says `approve`: the grant is `pending`, Approve and Deny buttons go to chat (each a link that makes one decision), `GET` only shows, sign-in happens when `require_sso` is true, one `POST` decides, and the agent picks up the credentials. |
| [`state-grant.html`](state-grant.html) | The grant lifecycle: `pending`, `approved`, `issued`, `denied`, `revoked`, and each transition in `acb/app.py`. |
| [`deployment.html`](deployment.html) | What `infra/ecs.yaml` creates and how it relates to the ceiling role from `infra/sts-backend.yaml`: the task, PostgreSQL in private subnets, the RDS-managed secret the task reads per connection, and the config it reads at start. |

What the diagrams leave out, on purpose:

- A `deny` rule creates no grant at all (`403` and an audit line), so it is not a state.
- There is no `expired` state and no timer. A grant whose approval window has closed stays
  `pending` until someone tries to approve it; that attempt records `denied` with
  `decided_by: expired`. An issued credential that has run out stays `issued`.
- The resource server path of the JWT backend (`/v1/introspect`, JWKS) is not drawn.
- In the deployment diagram: the ECR repository, the log group, the security groups, the
  target group and listeners, the internet gateway, the subnet and route-table split, and the
  database's parameter group. With `CreateDatabase=false` there is no database node.
- No data-model diagram. The schema is one `grants` table plus a nonce table and the audit
  chain, and the column that matters (`state`) is the state diagram.

## Keeping them current

`manifest.yaml` lists each diagram, the source files it depicts, and the commit at which it was
last checked against them (`verified_commit`).

**A major change updates the affected diagram in the same pull request.** Major means: a
component, external dependency or trust boundary added or removed; a changed call, state or
transition; a new deploy target; a renamed endpoint, tool or state that a diagram names.
Refactors, tests, copy and dependency bumps are not major.

Check for drift with the `diagram_drift.py` script from the `project-diagrams` skill:

```bash
python3 diagram_drift.py .                              # OK, or which diagrams are stale and why
python3 diagram_drift.py . --mark-verified state-grant  # after checking or redrawing one
```

`STALE` means a listed source changed since `verified_commit`. Read the change. If the diagram
is still right, mark it verified; if not, redraw it from the code, re-run the checks of the
`diagram-design` skill (`self_check.py`, `verify_geometry.py`, then render and look), and mark it.

After changing any `.html` file, export its PNG again at scale 2 and commit both together
(the drift check reports `PNG` when an image is missing or older than its HTML):

```bash
python scripts/export_png.py docs/diagrams/<slug>.html docs/diagrams/<slug>.png 2
```

The diagrams use the AITeCXO profile, selected by the `.diagram-design` file at the repository
root. Nothing in them names a real account, bucket, address or person.

## The diagrams

### Architecture
![The broker, its callers and the systems it reaches](architecture.png)

### Inside the broker
![The HTTP API, policy, stores, backends, approval links and audit head export](architecture-broker.png)

### Grant, use, revoke
![An allowed request on the STS backend, from request to confirmed revocation](sequence-grant.png)

### A request that needs a human
![A pending grant, the approval link, the decision and the pickup](sequence-approval.png)

### Grant lifecycle
![The five grant states and their transitions](state-grant.png)

### ECS deployment
![What infra/ecs.yaml creates and how it relates to the ceiling role](deployment.png)
