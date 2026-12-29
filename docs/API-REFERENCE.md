# API reference

_Generated from the controllers by `scripts/gen-api-reference.mjs`. Do not edit by hand._

Every route is prefixed with `/api/v1` unless its path is shown in full (the ticket-rmm-v1
integration, under `/api/integration/v1`). There are **1143** of them across
**192** controllers.

For request and response shapes, worked examples and error codes, see
[PUBLIC-API.md](PUBLIC-API.md) — this page is the complete surface, that one is the guide.

## Authentication

Unless a route is marked **public**, it needs a signed-in session: a JWT in the
`access_token` cookie, or `Authorization: Bearer <token>`. Role, business and
capabilities are re-read from the database on every request — the token is used
for identity only, never for authorisation.

A **capability** column names the permission a Business User must hold. Platform
Admins and Business Owners are not confined by it; see
[access-control.md](access-control.md).

**Throttled** routes have a per-route rate limit on top of the global one.

---

## Actions

`apps/api/src/actions/actions.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/actions/:id` | signed in | — |
| `POST` | `/api/v1/actions/:id/cancel` | signed in | — |
| `POST` | `/api/v1/actions/:id/reconcile` | signed in, throttled | — |
| `GET` | `/api/v1/actions/catalog` | signed in | — |
| `GET` | `/api/v1/endpoints/:id/actions` | signed in | — |
| `POST` | `/api/v1/endpoints/:id/actions` | signed in, throttled | — |

## Administration

`apps/api/src/admin/admin.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/admin/platform-settings` | signed in | — |
| `PATCH` | `/api/v1/admin/platform-settings` | signed in | — |
| `GET` | `/api/v1/admin/status` | signed in | — |
| `GET` | `/api/v1/admin/unassigned-devices` | signed in | — |

## Adoption

`apps/api/src/adoption/adoption.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/adoption/deployment-keys` | signed in | — |
| `POST` | `/api/v1/adoption/deployment-keys` | signed in, throttled | — |
| `POST` | `/api/v1/adoption/deployment-keys/:id/revoke` | signed in | — |
| `GET` | `/api/v1/adoption/devices` | signed in | — |
| `POST` | `/api/v1/adoption/devices/assign` | signed in, throttled | — |
| `POST` | `/api/v1/adoption/devices/forget` | signed in, throttled | — |
| `GET` | `/api/v1/adoption/mappings` | signed in | — |
| `POST` | `/api/v1/adoption/mappings` | signed in, throttled | — |
| `DELETE` | `/api/v1/adoption/mappings/:id` | signed in | — |

## Agent auto migration adminagentautomigration

`apps/api/src/agent-auto-migration/agent-auto-migration.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/admin/agent-auto-migration` | Platform Admin | — |
| `PUT` | `/api/v1/admin/agent-auto-migration` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/agent-auto-migration/restart` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/agent-auto-migration/resume` | Platform Admin, throttled | — |

## Agent auto migration agentsigning

`apps/api/src/agent-auto-migration/agent-auto-migration.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/agent-signing/overview` | signed in | `COMPUTERS_VIEW` |

## Agent auto update

`apps/api/src/agent-auto-update/agent-auto-update.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/admin/agent-auto-update` | Platform Admin | — |
| `PUT` | `/api/v1/admin/agent-auto-update` | Platform Admin, throttled | — |

## Agent removal

`apps/api/src/agent-removal/agent-removal.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/agent-removal` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/agent-removal` | signed in, throttled | `COMPUTERS_VIEW` |

## Agent upgrade agentmigrations

`apps/api/src/agent-upgrade/agent-upgrade.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/agent-migrations` | signed in | `COMPUTERS_VIEW` |

## Agent upgrade endpoints

`apps/api/src/agent-upgrade/agent-upgrade.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/agent` | signed in | `COMPUTERS_VIEW` |
| `PUT` | `/api/v1/endpoints/:id/agent/auto-update` | signed in, throttled | `COMPUTERS_EDIT` |
| `POST` | `/api/v1/endpoints/:id/agent/migrate` | signed in, throttled | `COMPUTERS_EDIT` |
| `POST` | `/api/v1/endpoints/:id/agent/migrate/cancel` | signed in, throttled | `COMPUTERS_EDIT` |
| `POST` | `/api/v1/endpoints/:id/agent/update` | signed in, throttled | `COMPUTERS_EDIT` |

## Ai 1

`apps/api/src/ai/ai.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/ai/status` | signed in | — |
| `POST` | `/api/v1/endpoints/:id/ai/explain` | signed in, throttled | — |
| `GET` | `/api/v1/endpoints/:id/ai/policy` | signed in, throttled | — |
| `POST` | `/api/v1/endpoints/:id/ai/preview` | signed in, throttled | — |

## Ai aisettings

`apps/api/src/ai/ai.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/ai/settings` | Platform Admin | — |
| `PUT` | `/api/v1/ai/settings` | Platform Admin, throttled | — |
| `GET` | `/api/v1/ai/settings/customer-policy` | Platform Admin | — |
| `PUT` | `/api/v1/ai/settings/customer-policy/customers/:customerId` | Platform Admin, throttled | — |
| `PUT` | `/api/v1/ai/settings/customer-policy/default` | Platform Admin, throttled | — |
| `GET` | `/api/v1/ai/settings/local-endpoints` | Platform Admin | — |
| `POST` | `/api/v1/ai/settings/local-endpoints` | Platform Admin, throttled | — |
| `DELETE` | `/api/v1/ai/settings/local-endpoints/:id` | Platform Admin, throttled | — |
| `POST` | `/api/v1/ai/settings/test` | Platform Admin, throttled | — |

## Alert quality

`apps/api/src/monitoring/alert-quality.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/monitoring/alerts/:id/false-positive` | signed in | — |
| `POST` | `/api/v1/monitoring/alerts/:id/false-positive` | signed in, throttled | — |
| `GET` | `/api/v1/monitoring/quality/checks` | signed in, throttled | — |
| `GET` | `/api/v1/monitoring/quality/recommendations` | signed in | — |
| `POST` | `/api/v1/monitoring/quality/recommendations/:id/dismiss` | signed in | — |
| `GET` | `/api/v1/monitoring/quality/recommendations/:id/preview` | signed in, throttled | — |
| `GET` | `/api/v1/monitoring/quality/reports` | signed in | — |
| `GET` | `/api/v1/monitoring/quality/rules` | signed in | — |
| `POST` | `/api/v1/monitoring/quality/rules` | signed in, throttled | — |
| `GET` | `/api/v1/monitoring/quality/rules/:id` | signed in | — |
| `PATCH` | `/api/v1/monitoring/quality/rules/:id` | signed in | — |
| `POST` | `/api/v1/monitoring/quality/rules/:id/approve` | signed in | — |
| `POST` | `/api/v1/monitoring/quality/rules/:id/reject` | signed in | — |
| `POST` | `/api/v1/monitoring/quality/rules/:id/rollback` | signed in | — |
| `POST` | `/api/v1/monitoring/quality/rules/:id/simulate` | signed in, throttled | — |
| `GET` | `/api/v1/monitoring/quality/summary` | signed in | — |

## Android mdmandroid

`apps/api/src/mdm/android/android.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/mdm/android` | Platform Admin | — |
| `POST` | `/api/v1/mdm/android/enrollment-tokens` | Platform Admin, throttled | — |
| `POST` | `/api/v1/mdm/android/enterprises/:businessId/policy` | Platform Admin, throttled | — |
| `POST` | `/api/v1/mdm/android/signup` | Platform Admin, throttled | — |
| `POST` | `/api/v1/mdm/android/test` | Platform Admin, throttled | — |

## Android mdmandroidsignup

`apps/api/src/mdm/android/android.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/mdm/android/signup/callback` | public, throttled | — |

## API keys

`apps/api/src/apikeys/apikeys.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/apikeys` | signed in | — |
| `POST` | `/api/v1/apikeys` | signed in | — |
| `DELETE` | `/api/v1/apikeys/:id` | signed in | — |

## App control

`apps/api/src/app-control/app-control.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/application-control` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/application-control/apply` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/application-control/audit-mode` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/application-control/enforce` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/application-control/review` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/security/application-control` | signed in | `SECURITY_VIEW` |
| `PUT` | `/api/v1/security/application-control/rule-set` | signed in, throttled | `SECURITY_CONFIGURE` |
| `POST` | `/api/v1/security/application-control/rules` | signed in, throttled | `SECURITY_CONFIGURE` |
| `DELETE` | `/api/v1/security/application-control/rules/:ruleId` | signed in, throttled | `SECURITY_CONFIGURE` |
| `POST` | `/api/v1/security/application-control/rules/from-event` | signed in, throttled | `SECURITY_CONFIGURE` |

## App lifecycle endpointsidapplicationlifecycle

`apps/api/src/security-center/app-lifecycle.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/application-lifecycle` | signed in | `COMPUTERS_VIEW` |

## App lifecycle export

`apps/api/src/security-center/app-lifecycle-export.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/security/compliance/application-lifecycle/devices/export` | signed in, throttled | `SECURITY_VIEW` |
| `GET` | `/api/v1/security/compliance/application-lifecycle/export` | signed in, throttled | `SECURITY_VIEW` |

## App lifecycle securitycomplianceapplicationlifecycle

`apps/api/src/security-center/app-lifecycle.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/security/compliance/application-lifecycle` | signed in | `SECURITY_VIEW` |

## Apple MDM enrollment links and devices

`apps/api/src/mdm/apple/apple.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/mdm/apple/devices` | Platform Admin | — |
| `GET` | `/api/v1/mdm/apple/links` | Platform Admin | — |
| `POST` | `/api/v1/mdm/apple/links` | Platform Admin, throttled | — |
| `DELETE` | `/api/v1/mdm/apple/links/:id` | Platform Admin | — |

## Apple MDM (device-authenticated)

`apps/api/src/mdm/apple/apple.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `PUT` | `/api/v1/mdm/apple/checkin` | public, throttled | — |
| `GET` | `/api/v1/mdm/apple/enroll/:token` | public, throttled | — |
| `PUT` | `/api/v1/mdm/apple/server` | public, throttled | — |

## Audit log

`apps/api/src/audit/audit.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/audit` | signed in | `AUDIT_VIEW` |

## Audit chain

`apps/api/src/audit/audit-chain.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/audit/integrity` | signed in | — |
| `POST` | `/api/v1/audit/integrity/verify` | signed in | — |

## Authentication

`apps/api/src/auth/auth.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/auth/change-password` | signed in, throttled | — |
| `POST` | `/api/v1/auth/login` | public, throttled | — |
| `POST` | `/api/v1/auth/logout` | signed in | — |
| `GET` | `/api/v1/auth/me` | signed in | — |
| `GET` | `/api/v1/auth/mfa/enrol` | public, throttled | — |
| `POST` | `/api/v1/auth/mfa/enrol/confirm` | public, throttled | — |
| `POST` | `/api/v1/auth/mfa/enrol/setup` | public, throttled | — |
| `POST` | `/api/v1/auth/mfa/verify` | public, throttled | — |
| `GET` | `/api/v1/auth/password-policy` | signed in | — |
| `GET` | `/api/v1/auth/profile` | signed in | — |
| `PATCH` | `/api/v1/auth/profile` | signed in | — |
| `POST` | `/api/v1/auth/step-up` | signed in, throttled | — |
| `GET` | `/api/v1/auth/step-up` | signed in | — |

## Auto remediation

`apps/api/src/auto-remediation/auto-remediation.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/automation/remediation-attempts/alert/:alertId` | signed in | — |
| `GET` | `/api/v1/automation/remediation-rules` | signed in | — |
| `POST` | `/api/v1/automation/remediation-rules` | signed in, throttled | — |
| `GET` | `/api/v1/automation/remediation-rules/:id` | signed in | — |
| `POST` | `/api/v1/automation/remediation-rules/:id/mode` | signed in | — |
| `POST` | `/api/v1/automation/remediation-rules/:id/revoke` | signed in | — |
| `POST` | `/api/v1/automation/remediation-settings` | signed in, throttled | — |

## Automation

`apps/api/src/automation/automation.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/automation/schedules` | signed in | — |
| `POST` | `/api/v1/automation/schedules` | signed in, throttled | — |
| `GET` | `/api/v1/automation/schedules/:id` | signed in | — |
| `POST` | `/api/v1/automation/schedules/:id/pause` | signed in | — |
| `POST` | `/api/v1/automation/schedules/:id/resume` | signed in | — |
| `POST` | `/api/v1/automation/schedules/:id/revoke` | signed in | — |
| `POST` | `/api/v1/automation/schedules/preview` | signed in, throttled | — |

## Backups backups

`apps/api/src/backups/backups.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/backups` | signed in | — |
| `GET` | `/api/v1/backups/assets/:id` | signed in | — |
| `PUT` | `/api/v1/backups/assets/:id/link` | signed in, throttled | — |
| `PUT` | `/api/v1/backups/objectives` | signed in, throttled | — |

## Backups backupsconnections

`apps/api/src/backups/backups.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/backups/connections` | Platform Admin | — |
| `POST` | `/api/v1/backups/connections` | Platform Admin, throttled | — |
| `POST` | `/api/v1/backups/connections/:id/revoke` | Platform Admin | — |
| `POST` | `/api/v1/backups/connections/:id/rotate` | Platform Admin, throttled | — |

## Backups backupspush

`apps/api/src/backups/backups.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/backups/push` | public, throttled | — |

## Blackout

`apps/api/src/blackouts/blackout.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/patching/blackouts` | signed in | — |
| `POST` | `/api/v1/patching/blackouts` | signed in, throttled | — |
| `POST` | `/api/v1/patching/blackouts/:id/end` | signed in, throttled | — |

## Businesses

`apps/api/src/businesses/businesses.controller.ts` — mounted at `/businesses` and `/customers`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/businesses` | signed in | — |
| `POST` | `/api/v1/businesses` | signed in | — |
| `GET` | `/api/v1/businesses/:id` | signed in | — |
| `PATCH` | `/api/v1/businesses/:id` | signed in | — |
| `DELETE` | `/api/v1/businesses/:id` | signed in | — |
| `PATCH` | `/api/v1/businesses/:id/archive` | signed in | — |
| `GET` | `/api/v1/businesses/:id/users` | signed in | `USERS_VIEW` |
| `POST` | `/api/v1/businesses/:id/users` | signed in | `USERS_MANAGE` |
| `DELETE` | `/api/v1/businesses/:id/users/:userId` | signed in | `USERS_MANAGE` |
| `PATCH` | `/api/v1/businesses/:id/users/:userId/active` | signed in | `USERS_MANAGE` |
| `PATCH` | `/api/v1/businesses/:id/users/:userId/capabilities` | signed in | `USERS_MANAGE` |
| `POST` | `/api/v1/businesses/:id/users/:userId/reset-access` | signed in | `USERS_MANAGE` |
| `GET` | `/api/v1/businesses/capability-catalog` | signed in | — |
| `GET` | `/api/v1/customers` | signed in | — |
| `POST` | `/api/v1/customers` | signed in | — |
| `GET` | `/api/v1/customers/:id` | signed in | — |
| `PATCH` | `/api/v1/customers/:id` | signed in | — |
| `DELETE` | `/api/v1/customers/:id` | signed in | — |
| `PATCH` | `/api/v1/customers/:id/archive` | signed in | — |
| `GET` | `/api/v1/customers/:id/users` | signed in | `USERS_VIEW` |
| `POST` | `/api/v1/customers/:id/users` | signed in | `USERS_MANAGE` |
| `DELETE` | `/api/v1/customers/:id/users/:userId` | signed in | `USERS_MANAGE` |
| `PATCH` | `/api/v1/customers/:id/users/:userId/active` | signed in | `USERS_MANAGE` |
| `PATCH` | `/api/v1/customers/:id/users/:userId/capabilities` | signed in | `USERS_MANAGE` |
| `POST` | `/api/v1/customers/:id/users/:userId/reset-access` | signed in | `USERS_MANAGE` |
| `GET` | `/api/v1/customers/capability-catalog` | signed in | — |

## Chat chatinbox

`apps/api/src/chat/chat.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/chat/inbox` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/chat/inbox/read` | signed in, throttled | `COMPUTERS_VIEW` |

## Chat endpointsidchat

`apps/api/src/chat/chat.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/chat` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/chat/conversations` | signed in, throttled | `CHAT_SEND` |
| `GET` | `/api/v1/endpoints/:id/chat/conversations/:cid` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/chat/conversations/:cid/ack` | signed in, throttled | `CHAT_SEND` |
| `POST` | `/api/v1/endpoints/:id/chat/conversations/:cid/attachments` | signed in, throttled | `CHAT_SEND` |
| `GET` | `/api/v1/endpoints/:id/chat/conversations/:cid/attachments/:aid` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/chat/conversations/:cid/end` | signed in | `CHAT_SEND` |
| `POST` | `/api/v1/endpoints/:id/chat/conversations/:cid/messages` | signed in, throttled | `CHAT_SEND` |

## Client updates

`apps/api/src/client-updates/client-updates.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/client-updates/computers` | signed in | — |
| `GET` | `/api/v1/client-updates/computers/:endpointId/policy` | signed in | — |
| `GET` | `/api/v1/client-updates/policy` | signed in | — |
| `PUT` | `/api/v1/client-updates/policy` | signed in | — |
| `PUT` | `/api/v1/client-updates/policy/agent-mode` | signed in | — |
| `DELETE` | `/api/v1/client-updates/policy/groups/:groupId` | signed in | — |
| `DELETE` | `/api/v1/client-updates/policy/sites/:siteId` | signed in | — |

## Collaboration

`apps/api/src/collaboration/collaboration.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/handoff-notes` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/handoff-notes` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/handoff-notes/:noteId/revisions` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/endpoints/:id/handoff-notes/mentionable` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/endpoints/:id/presence` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/presence` | signed in, throttled | `COMPUTERS_VIEW` |
| `DELETE` | `/api/v1/endpoints/:id/presence` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/monitoring/alerts/:id/handoff-notes` | signed in | `ALERTS_VIEW` |
| `POST` | `/api/v1/monitoring/alerts/:id/handoff-notes` | signed in, throttled | `ALERTS_VIEW` |
| `POST` | `/api/v1/monitoring/alerts/:id/handoff-notes/:noteId/revisions` | signed in, throttled | `ALERTS_VIEW` |
| `GET` | `/api/v1/monitoring/alerts/:id/handoff-notes/mentionable` | signed in, throttled | `ALERTS_VIEW` |

## Confirm policy

`apps/api/src/security-controls/confirm-policy.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/security/confirm-policy` | signed in | — |
| `PUT` | `/api/v1/security/confirm-policy` | signed in, throttled | — |

## Connect admin

`apps/api/src/connect/connect-admin.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/admin/connect/connections` | Platform Admin | — |
| `POST` | `/api/v1/admin/connect/connections` | Platform Admin, throttled | — |
| `GET` | `/api/v1/admin/connect/connections/:id` | Platform Admin | — |
| `POST` | `/api/v1/admin/connect/connections/:id/activate` | Platform Admin, throttled | — |
| `GET` | `/api/v1/admin/connect/connections/:id/asset-links` | Platform Admin | — |
| `POST` | `/api/v1/admin/connect/connections/:id/asset-links/decide` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/check-status` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/disconnect` | Platform Admin | — |
| `POST` | `/api/v1/admin/connect/connections/:id/grant` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/pair-code` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/pause` | Platform Admin | — |
| `POST` | `/api/v1/admin/connect/connections/:id/quick-connect` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/reject` | Platform Admin | — |
| `POST` | `/api/v1/admin/connect/connections/:id/resume` | Platform Admin | — |
| `POST` | `/api/v1/admin/connect/connections/:id/retry-failed` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/revoke` | Platform Admin | — |
| `POST` | `/api/v1/admin/connect/connections/:id/rotate-keys` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/rotation` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/sync-issues/:issueId/review` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/sync-now` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/test` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/verify-identity` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/invitations` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/kill-switch/engage` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/kill-switch/release` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/quick-connect/callback` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/quick-connect/decide` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/quick-connect/review` | Platform Admin, throttled | — |
| `GET` | `/api/v1/admin/connect/status` | Platform Admin | — |

## Connect directory

`apps/api/src/connect/connect-directory.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/admin/connect/connections/:id/customers` | Platform Admin | — |
| `POST` | `/api/v1/admin/connect/connections/:id/customers/apply` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/customers/authority` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/customers/grants` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/customers/grants/revoke` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/customers/offers` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/customers/preview` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/customers/resolve` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/customers/settings` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/customers/unlink` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/permissions` | Platform Admin, throttled | — |

## Connect public

`apps/api/src/connect/connect-public.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/connect/.well-known/agit8or-connect` | public, throttled | — |
| `GET` | `/api/v1/connect/agit8or-connect/qc-authorize` | public, throttled | — |
| `GET` | `/api/v1/connect/v1/capabilities` | public, throttled | — |
| `GET` | `/api/v1/connect/v1/connections/:connectionId/jwks` | public, throttled | — |
| `GET` | `/api/v1/connect/v1/customer-directory` | public, throttled | — |
| `POST` | `/api/v1/connect/v1/events` | public, throttled | — |
| `GET` | `/api/v1/connect/v1/health` | public, throttled | — |
| `POST` | `/api/v1/connect/v1/pairing/requests` | public, throttled | — |
| `POST` | `/api/v1/connect/v1/pairing/requests/:requestId/status` | public, throttled | — |
| `POST` | `/api/v1/connect/v1/qc/exchange` | public, throttled | — |
| `POST` | `/api/v1/connect/v1/qc/probe` | public, throttled | — |
| `POST` | `/api/v1/connect/v1/test` | public, throttled | — |
| `POST` | `/api/v1/connect/v1/token` | public, throttled | — |

## Connect tickets

`apps/api/src/connect/connect-tickets.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/admin/connect/connections/:id/alerts` | Platform Admin | — |
| `POST` | `/api/v1/admin/connect/connections/:id/alerts/revert` | Platform Admin, throttled | — |
| `POST` | `/api/v1/admin/connect/connections/:id/alerts/switch` | Platform Admin, throttled | — |

## Containment

`apps/api/src/containment/containment.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/containment` | signed in | — |
| `GET` | `/api/v1/containment/banner` | signed in | — |
| `POST` | `/api/v1/containment/pauses` | signed in | — |
| `POST` | `/api/v1/containment/pauses/:id/clear` | signed in | — |

## Customer report branding

`apps/api/src/reports/branding/customer-report-branding.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/report-branding/customers/:customerId` | signed in | — |
| `PUT` | `/api/v1/report-branding/customers/:customerId/logo` | signed in, throttled | — |
| `DELETE` | `/api/v1/report-branding/customers/:customerId/logo` | signed in | — |
| `PUT` | `/api/v1/report-branding/customers/:customerId/name` | signed in, throttled | — |

## Dashboard

`apps/api/src/dashboard/dashboard.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/dashboard` | signed in | — |
| `GET` | `/api/v1/dashboard/map` | signed in | — |
| `GET` | `/api/v1/dashboard/overview` | signed in | — |
| `GET` | `/api/v1/dashboard/platform` | signed in | — |

## Device control

`apps/api/src/device-control/device-control.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/device-control` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/processes/stop` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/services/control` | signed in, throttled | `COMPUTERS_VIEW` |

## Device feeds

`apps/api/src/device-feeds/device-feeds.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/device-class-suggestion` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/endpoints/:id/network-facts` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/endpoints/:id/protection-summary` | signed in | `COMPUTERS_VIEW` |

## Device views devicegroups

`apps/api/src/device-views/device-views.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/device-groups` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/device-groups` | signed in, throttled | `COMPUTERS_EDIT` |
| `PATCH` | `/api/v1/device-groups/:id` | signed in, throttled | `COMPUTERS_EDIT` |
| `DELETE` | `/api/v1/device-groups/:id` | signed in, throttled | `COMPUTERS_EDIT` |

## Device views deviceviews

`apps/api/src/device-views/device-views.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/device-views` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/device-views` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/device-views/:id` | signed in | `COMPUTERS_VIEW` |
| `PATCH` | `/api/v1/device-views/:id` | signed in, throttled | `COMPUTERS_VIEW` |
| `DELETE` | `/api/v1/device-views/:id` | signed in, throttled | `COMPUTERS_VIEW` |

## Device views endpointsbulk

`apps/api/src/device-views/device-views.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/endpoints/bulk` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/bulk/export.csv` | signed in, throttled | `COMPUTERS_VIEW` |

## Diagnostics

`apps/api/src/diagnostics/diagnostics.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/diagnostics/technician/helper.cmd` | signed in | `COMPUTERS_CONNECT` |
| `GET` | `/api/v1/diagnostics/technician/latest` | signed in | `COMPUTERS_CONNECT` |
| `POST` | `/api/v1/diagnostics/technician/report` | public, throttled | — |
| `GET` | `/api/v1/endpoints/:id/diagnostics` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/endpoints/:id/diagnostics/report` | signed in | `COMPUTERS_VIEW` |

## Automatic snapshot schedule

`apps/api/src/diagnostics-catalog/diagnostics-catalog.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/admin/snapshot-schedule` | Platform Admin | — |
| `PUT` | `/api/v1/admin/snapshot-schedule` | Platform Admin, throttled | — |

## Diagnostics catalog

`apps/api/src/diagnostics-catalog/diagnostics-catalog.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/diagnostics/catalog` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/diagnostics/runs` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/endpoints/:id/diagnostics/runs` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/endpoints/:id/diagnostics/runs/:runId` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/endpoints/:id/diagnostics/snapshots/:key` | signed in | `COMPUTERS_VIEW` |

## Client downloads

`apps/api/src/downloads/downloads.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/downloads` | signed in | — |
| `GET` | `/api/v1/downloads/rustdesk/configured` | signed in | — |
| `GET` | `/api/v1/downloads/rustdesk/plain` | signed in | — |
| `GET` | `/api/v1/downloads/rustdesk/setup.cmd` | signed in | — |

## Duplicates 0

`apps/api/src/endpoints/duplicates.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/device-duplicates` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/device-duplicates/:id/confirm` | signed in, throttled | `COMPUTERS_REMOVE` |
| `POST` | `/api/v1/device-duplicates/:id/dismiss` | signed in, throttled | `COMPUTERS_EDIT` |
| `GET` | `/api/v1/endpoints/:id/duplicates` | signed in | `COMPUTERS_VIEW` |

## Duplicates admindeviceduplicates

`apps/api/src/endpoints/duplicates.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/admin/device-duplicates/scan` | Platform Admin, throttled | — |

## Effective permissions

`apps/api/src/effective-permissions/effective-permissions.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/admin/effective-permissions` | signed in, throttled | — |
| `GET` | `/api/v1/admin/effective-permissions/matrix` | signed in, throttled | — |
| `GET` | `/api/v1/admin/effective-permissions/people` | signed in | — |

## Effective policy

`apps/api/src/patching/effective-policy.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/effective-patch-policy` | signed in | `COMPUTERS_VIEW` |

## Email email

`apps/api/src/email/email.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/email/recipients` | signed in | — |
| `POST` | `/api/v1/email/recipients` | signed in, throttled | — |
| `DELETE` | `/api/v1/email/recipients/:id` | signed in | — |
| `POST` | `/api/v1/email/recipients/:id/resend` | signed in, throttled | — |
| `GET` | `/api/v1/email/status` | signed in | — |
| `POST` | `/api/v1/email/verify` | public, throttled | — |

## Email emailsettings

`apps/api/src/email/email.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/email/settings` | Platform Admin | — |
| `PUT` | `/api/v1/email/settings` | Platform Admin, throttled | — |
| `POST` | `/api/v1/email/settings/test` | Platform Admin, throttled | — |

## Endpoints admininventorystate

`apps/api/src/endpoints/endpoints.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/admin/inventory-state` | Platform Admin | — |
| `PUT` | `/api/v1/admin/inventory-state` | Platform Admin, throttled | — |

## Endpoints endpoints

`apps/api/src/endpoints/endpoints.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints` | signed in | `COMPUTERS_ADD` |
| `GET` | `/api/v1/endpoints/:id` | signed in | `COMPUTERS_VIEW` |
| `PATCH` | `/api/v1/endpoints/:id` | signed in | `COMPUTERS_EDIT` |
| `POST` | `/api/v1/endpoints/:id/accept-device-secret` | signed in, throttled | `COMPUTERS_EDIT` |
| `GET` | `/api/v1/endpoints/:id/access` | signed in | `USERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/access` | signed in | `USERS_MANAGE` |
| `PATCH` | `/api/v1/endpoints/:id/access-mode` | signed in | `COMPUTERS_EDIT` |
| `DELETE` | `/api/v1/endpoints/:id/access/:userId` | signed in | `USERS_MANAGE` |
| `POST` | `/api/v1/endpoints/:id/aliases` | signed in | `COMPUTERS_EDIT` |
| `DELETE` | `/api/v1/endpoints/:id/aliases/:aliasId` | signed in | `COMPUTERS_EDIT` |
| `PATCH` | `/api/v1/endpoints/:id/archive` | signed in | `COMPUTERS_REMOVE` |
| `PUT` | `/api/v1/endpoints/:id/billing-exclusion` | signed in, throttled | `COMPUTERS_EDIT` |
| `GET` | `/api/v1/endpoints/:id/commands/:commandId` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/connect` | signed in, throttled | — |
| `GET` | `/api/v1/endpoints/:id/connect.cmd` | signed in, throttled | — |
| `POST` | `/api/v1/endpoints/:id/event-log` | signed in, throttled | `COMPUTERS_EVENT_LOGS` |
| `GET` | `/api/v1/endpoints/:id/event-log/latest` | signed in | `COMPUTERS_EVENT_LOGS` |
| `GET` | `/api/v1/endpoints/:id/inventory` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/inventory/refresh` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/endpoints/:id/password` | signed in, throttled | `COMPUTERS_EDIT` |
| `PATCH` | `/api/v1/endpoints/:id/password` | signed in | `COMPUTERS_EDIT` |
| `POST` | `/api/v1/endpoints/:id/reinstall-agent` | signed in, throttled | `COMPUTERS_EDIT` |
| `PATCH` | `/api/v1/endpoints/:id/restore` | signed in | `COMPUTERS_REMOVE` |
| `POST` | `/api/v1/endpoints/:id/rotate-credential` | signed in | `COMPUTERS_EDIT` |
| `POST` | `/api/v1/endpoints/:id/rotate-device-secret` | signed in, throttled | `COMPUTERS_EDIT` |
| `DELETE` | `/api/v1/endpoints/:id/rotate-device-secret` | signed in, throttled | `COMPUTERS_EDIT` |
| `POST` | `/api/v1/endpoints/:id/tags` | signed in | `COMPUTERS_EDIT` |
| `DELETE` | `/api/v1/endpoints/:id/tags/:tag` | signed in | `COMPUTERS_EDIT` |
| `GET` | `/api/v1/endpoints/connected` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/grants/redeem` | public, throttled | — |
| `GET` | `/api/v1/endpoints/list` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/endpoints/list/export.csv` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/endpoints/mine` | signed in | — |
| `POST` | `/api/v1/endpoints/trmm/link` | signed in, throttled | `COMPUTERS_EDIT` |
| `GET` | `/api/v1/endpoints/trmm/resolve` | signed in, throttled | `COMPUTERS_VIEW` |

## Endpoint enrolment

`apps/api/src/enrollment/enrollment.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/enrollment/agent-removed` | public, throttled | — |
| `POST` | `/api/v1/enrollment/chat/poll` | public, throttled | — |
| `POST` | `/api/v1/enrollment/chat/reply` | public, throttled | — |
| `POST` | `/api/v1/enrollment/claim` | public, throttled | — |
| `POST` | `/api/v1/enrollment/command-result` | public, throttled | — |
| `POST` | `/api/v1/enrollment/confirm-rotation` | public, throttled | — |
| `POST` | `/api/v1/enrollment/diagnostic-result` | public, throttled | — |
| `POST` | `/api/v1/enrollment/event-collect` | public, throttled | — |
| `POST` | `/api/v1/enrollment/heartbeat` | public, throttled | — |
| `POST` | `/api/v1/enrollment/monitor-report` | public, throttled | — |
| `POST` | `/api/v1/enrollment/rotate-secret` | public, throttled | — |
| `POST` | `/api/v1/enrollment/rotate-secret/confirm` | public, throttled | — |
| `GET` | `/api/v1/enrollment/tokens` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/enrollment/tokens` | signed in | `COMPUTERS_ADD` |
| `DELETE` | `/api/v1/enrollment/tokens/:id` | signed in | `COMPUTERS_REMOVE` |
| `GET` | `/api/v1/enrollment/tokens/:id/status` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/enrollment/worker/poll` | public, throttled | — |

## Event collection

`apps/api/src/event-log-collection/event-collection.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/event-logs/collection` | signed in, throttled | `COMPUTERS_EVENT_LOGS` |
| `PUT` | `/api/v1/event-logs/collection` | signed in, throttled | `COMPUTERS_EVENT_LOGS` |

## Event log search

`apps/api/src/event-log-search/event-log-search.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/event-logs/search` | signed in, throttled | `COMPUTERS_EVENT_LOGS` |
| `GET` | `/api/v1/event-logs/search/export` | signed in, throttled | `COMPUTERS_EVENT_LOGS` |

## File transfer

`apps/api/src/remote-ops/file-transfer.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/files` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/endpoints/:id/files/:tid` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/files/:tid/cancel` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/files/:tid/chunks` | signed in, throttled | `COMPUTERS_FILES_UPLOAD` |
| `GET` | `/api/v1/endpoints/:id/files/:tid/chunks/:seq` | signed in, throttled | `COMPUTERS_FILES_DOWNLOAD` |
| `POST` | `/api/v1/endpoints/:id/files/:tid/received` | signed in, throttled | `COMPUTERS_FILES_DOWNLOAD` |
| `POST` | `/api/v1/endpoints/:id/files/downloads` | signed in, throttled | `COMPUTERS_FILES_DOWNLOAD` |
| `POST` | `/api/v1/endpoints/:id/files/uploads` | signed in, throttled | `COMPUTERS_FILES_UPLOAD` |

## Health

`apps/api/src/health/health.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/healthz` | signed in | — |

## Install detect

`apps/api/src/install-detect/install-detect.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/install-observations` | signed in, throttled | — |
| `GET` | `/api/v1/install-detection/settings` | Platform Admin | — |
| `PUT` | `/api/v1/install-detection/settings` | Platform Admin, throttled | — |

## Integration admin

`apps/api/src/integration/integration-admin.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/admin/integration/mappings` | Platform Admin | — |
| `POST` | `/api/v1/admin/integration/mappings/organizations` | Platform Admin | — |
| `DELETE` | `/api/v1/admin/integration/mappings/organizations/:id` | Platform Admin | — |
| `POST` | `/api/v1/admin/integration/mappings/technicians` | Platform Admin | — |
| `DELETE` | `/api/v1/admin/integration/mappings/technicians/:id` | Platform Admin | — |
| `GET` | `/api/v1/admin/integration/overview` | Platform Admin, throttled | — |
| `GET` | `/api/v1/admin/integration/peers` | Platform Admin | — |
| `GET` | `/api/v1/admin/integration/peers/:id/capabilities` | Platform Admin, throttled | — |

## Integration apiintegrationv integration

`apps/api/src/integration/integration.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/integration/v1/capabilities` | signed peer (ticket-rmm-v1) | — |
| `POST` | `/api/integration/v1/jobs` | signed peer (ticket-rmm-v1) | — |
| `GET` | `/api/integration/v1/jobs/:job_id` | signed peer (ticket-rmm-v1) | — |
| `GET` | `/api/integration/v1/jobs/:job_id/events` | signed peer (ticket-rmm-v1) | — |

## Integration apiintegrationv integrationactions

`apps/api/src/integration/integration.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/integration/v1/action-proposals` | signed peer (ticket-rmm-v1) | — |
| `GET` | `/api/integration/v1/action-proposals/:job_id` | signed peer (ticket-rmm-v1) | — |
| `GET` | `/api/integration/v1/action-proposals/:job_id/events` | signed peer (ticket-rmm-v1) | — |

## Integration apiintegrationvalerts

`apps/api/src/integration/integration.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/integration/v1/alerts/:alert_id` | signed peer (ticket-rmm-v1) | — |
| `POST` | `/api/integration/v1/alerts/:alert_id/ticket` | signed peer (ticket-rmm-v1) | — |
| `GET` | `/api/integration/v1/alerts/events` | signed peer (ticket-rmm-v1) | — |

## Integration status

`apps/api/src/integration/integration-status.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/integrations/status` | signed in, throttled | — |

## Inventory peer

`apps/api/src/integration/inventory-peer.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/integration/v1/inventory/events` | signed peer (ticket-rmm-v1) | — |
| `GET` | `/api/integration/v1/inventory/snapshots` | signed peer (ticket-rmm-v1) | — |
| `GET` | `/api/integration/v1/inventory/snapshots/:snapshot_id` | signed peer (ticket-rmm-v1) | — |

## Inventory snapshots

`apps/api/src/inventory/inventory-snapshots.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/inventory/snapshots` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/inventory/snapshots` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/inventory/snapshots/:id` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/inventory/snapshots/:id/members.csv` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/inventory/snapshots/:id/verify` | signed in, throttled | `COMPUTERS_VIEW` |

## Invite accept

`apps/api/src/auth/invite-accept.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/auth/invite/accept` | public, throttled | — |
| `POST` | `/api/v1/auth/invite/mfa/confirm` | public, throttled | — |
| `POST` | `/api/v1/auth/invite/mfa/setup` | public, throttled | — |

## Kb hold

`apps/api/src/kb-holds/kb-hold.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/patching/kb-holds` | signed in | — |
| `POST` | `/api/v1/patching/kb-holds` | signed in, throttled | — |
| `GET` | `/api/v1/patching/kb-holds/:id/affected` | signed in, throttled | — |
| `POST` | `/api/v1/patching/kb-holds/:id/end` | signed in, throttled | — |

## Launch

`apps/api/src/integration/launch.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/integration-launches/:id` | signed in | — |
| `POST` | `/api/v1/integration-launches/:id/open` | signed in, throttled | — |

## Launcher

`apps/api/src/launcher/launcher.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/launcher/report` | public, throttled | — |
| `POST` | `/api/v1/launcher/token` | signed in | — |
| `PATCH` | `/api/v1/launcher/token/:id/revoke` | signed in | `COMPUTERS_CONNECT` |
| `GET` | `/api/v1/launcher/validate` | public, throttled | — |

## Linux maintenance

`apps/api/src/linux-maintenance/linux-maintenance.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/linux-maintenance` | signed in, throttled | — |
| `POST` | `/api/v1/linux-maintenance/assignments` | signed in, throttled | — |
| `DELETE` | `/api/v1/linux-maintenance/assignments/:id` | signed in, throttled | — |
| `GET` | `/api/v1/linux-maintenance/calendar` | signed in, throttled | — |
| `GET` | `/api/v1/linux-maintenance/policies` | signed in, throttled | — |
| `POST` | `/api/v1/linux-maintenance/policies` | signed in, throttled | — |
| `PUT` | `/api/v1/linux-maintenance/policies/:id` | signed in, throttled | — |
| `POST` | `/api/v1/linux-maintenance/policies/:id/delete` | signed in, throttled | — |
| `POST` | `/api/v1/linux-maintenance/policies/:id/sign` | signed in, throttled | — |
| `GET` | `/api/v1/linux-maintenance/templates` | signed in | — |
| `PUT` | `/api/v1/linux-maintenance/timezone` | signed in, throttled | — |

## Linux overview

`apps/api/src/linux-overview/linux-overview.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/linux-overview/calendar` | signed in, throttled | — |
| `GET` | `/api/v1/linux-overview/notices` | signed in, throttled | — |
| `GET` | `/api/v1/linux-overview/report` | signed in, throttled | — |
| `GET` | `/api/v1/linux-overview/summary` | signed in, throttled | — |

## Linux packages

`apps/api/src/linux-updates/linux-packages.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/linux-packages` | signed in | — |
| `GET` | `/api/v1/endpoints/:id/linux-packages/history` | signed in | — |
| `POST` | `/api/v1/endpoints/:id/linux-packages/preview` | signed in, throttled | — |
| `POST` | `/api/v1/endpoints/:id/linux-packages/refresh` | signed in, throttled | — |
| `POST` | `/api/v1/endpoints/:id/linux-packages/scan` | signed in, throttled | — |
| `POST` | `/api/v1/linux-packages/preview-many` | signed in, throttled | — |
| `GET` | `/api/v1/linux-packages/transactions` | signed in, throttled | — |
| `GET` | `/api/v1/linux-packages/transactions/:id` | signed in | — |
| `POST` | `/api/v1/linux-packages/transactions/:id/download` | signed in, throttled | — |
| `POST` | `/api/v1/linux-packages/transactions/:id/install` | signed in, throttled | — |
| `POST` | `/api/v1/linux-packages/transactions/:id/retry` | signed in, throttled | — |
| `POST` | `/api/v1/linux-packages/transactions/:id/verify` | signed in, throttled | — |

## Linux reboot 0

`apps/api/src/linux-updates/linux-reboot.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/linux-reboot` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/linux-reboot` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/linux-services/restart` | signed in, throttled | `COMPUTERS_VIEW` |

## Linux reboot linuxupdates linuxrebootdevice

`apps/api/src/linux-updates/linux-reboot.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/linux-updates/reboot-check` | public, throttled | — |

## Linux reboot linuxupdates linuxrollout

`apps/api/src/linux-updates/linux-reboot.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/linux-updates/deployments` | signed in | — |
| `POST` | `/api/v1/linux-updates/deployments` | signed in, throttled | — |
| `GET` | `/api/v1/linux-updates/deployments/:id` | signed in | — |
| `POST` | `/api/v1/linux-updates/deployments/:id/advance` | signed in, throttled | — |
| `POST` | `/api/v1/linux-updates/deployments/:id/cancel` | signed in, throttled | — |
| `POST` | `/api/v1/linux-updates/deployments/:id/pause` | signed in, throttled | — |
| `POST` | `/api/v1/linux-updates/deployments/:id/resume` | signed in, throttled | — |
| `GET` | `/api/v1/linux-updates/reboot-policy` | signed in | — |
| `PUT` | `/api/v1/linux-updates/reboot-policy` | signed in, throttled | — |
| `GET` | `/api/v1/linux-updates/reboots` | signed in, throttled | — |
| `POST` | `/api/v1/linux-updates/reboots/:id/resolve` | signed in, throttled | — |

## Linux updates 0

`apps/api/src/linux-updates/linux-updates.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/linux-updates` | signed in | — |
| `POST` | `/api/v1/endpoints/:id/linux-updates/forget-key` | signed in, throttled | — |
| `POST` | `/api/v1/linux-updates/decisions` | signed in, throttled | — |
| `GET` | `/api/v1/linux-updates/pending` | signed in, throttled | — |
| `POST` | `/api/v1/linux-updates/revoke` | signed in, throttled | — |
| `GET` | `/api/v1/linux-updates/rule-templates` | signed in | — |
| `GET` | `/api/v1/linux-updates/rules` | signed in | — |
| `PUT` | `/api/v1/linux-updates/rules` | signed in, throttled | — |

## Linux updates linuxupdates

`apps/api/src/linux-updates/linux-updates.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/linux-updates/scan` | public, throttled | — |

## Local admin

`apps/api/src/local-admin/local-admin.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/businesses/:id/local-admin-policy` | signed in | `COMPUTERS_VIEW` |
| `PUT` | `/api/v1/businesses/:id/local-admin-policy` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/endpoints/:id/local-admin` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/local-admin/reveal` | signed in, throttled | `COMPUTERS_LOCAL_ADMIN_REVEAL` |
| `POST` | `/api/v1/endpoints/:id/local-admin/rotate` | signed in, throttled | `COMPUTERS_VIEW` |

## Mdm

`apps/api/src/mdm/mdm.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/mobile-devices` | signed in | `MOBILE_VIEW` |
| `GET` | `/api/v1/mobile-devices/:id` | signed in | `MOBILE_VIEW` |
| `GET` | `/api/v1/mobile-devices/:id/commands` | signed in | `MOBILE_VIEW` |
| `POST` | `/api/v1/mobile-devices/:id/commands` | signed in, throttled | `MOBILE_ACT` |
| `GET` | `/api/v1/mobile-devices/setup` | signed in | `MOBILE_VIEW` |

## Mdm correlation

`apps/api/src/mdm-correlation/mdm-correlation.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/mdm-correlation` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/mdm-correlation/:matchId/confirm` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/mdm-correlation/:matchId/dismiss` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/mdm-correlation/review` | signed in | `COMPUTERS_VIEW` |

## Mdm setup

`apps/api/src/mdm/setup/mdm-setup.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/mdm/setup` | Platform Admin | — |
| `PUT` | `/api/v1/mdm/setup/android/quota` | Platform Admin | — |
| `PUT` | `/api/v1/mdm/setup/android/service-account` | Platform Admin, throttled | — |
| `DELETE` | `/api/v1/mdm/setup/android/service-account` | Platform Admin | — |
| `PUT` | `/api/v1/mdm/setup/apple/device-ca` | Platform Admin, throttled | — |
| `DELETE` | `/api/v1/mdm/setup/apple/device-ca` | Platform Admin | — |
| `PUT` | `/api/v1/mdm/setup/apple/profile-signer` | Platform Admin, throttled | — |
| `DELETE` | `/api/v1/mdm/setup/apple/profile-signer` | Platform Admin | — |
| `PUT` | `/api/v1/mdm/setup/apple/push-certificate` | Platform Admin, throttled | — |
| `DELETE` | `/api/v1/mdm/setup/apple/push-certificate` | Platform Admin | — |
| `POST` | `/api/v1/mdm/setup/apple/push-certificate/replace` | Platform Admin, throttled | — |
| `GET` | `/api/v1/mdm/setup/apple/push-csr` | Platform Admin | — |
| `POST` | `/api/v1/mdm/setup/apple/push-key` | Platform Admin, throttled | — |
| `DELETE` | `/api/v1/mdm/setup/apple/push-key` | Platform Admin | — |
| `POST` | `/api/v1/mdm/setup/apple/push-request` | Platform Admin, throttled | — |
| `PUT` | `/api/v1/mdm/setup/apple/signing-route` | Platform Admin, throttled | — |
| `PUT` | `/api/v1/mdm/setup/apple/vendor` | Platform Admin, throttled | — |
| `DELETE` | `/api/v1/mdm/setup/apple/vendor` | Platform Admin | — |
| `PUT` | `/api/v1/mdm/setup/checklist` | Platform Admin, throttled | — |

## Metrics

`apps/api/src/metrics/metrics.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/metrics` | signed in | `COMPUTERS_VIEW` |

## Multi-factor authentication

`apps/api/src/mfa/mfa.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/mfa/recovery/verify` | signed in, throttled | — |
| `GET` | `/api/v1/mfa/status` | signed in | — |
| `DELETE` | `/api/v1/mfa/totp` | signed in, throttled | — |
| `POST` | `/api/v1/mfa/totp/confirm` | signed in, throttled | — |
| `POST` | `/api/v1/mfa/totp/setup` | signed in | — |

## Monitoring

`apps/api/src/monitoring/monitoring.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/monitoring/alerts` | signed in | — |
| `GET` | `/api/v1/monitoring/alerts/:id` | signed in | — |
| `POST` | `/api/v1/monitoring/alerts/:id/acknowledge` | signed in | — |
| `POST` | `/api/v1/monitoring/alerts/:id/resolve` | signed in | — |
| `GET` | `/api/v1/monitoring/connect-tickets` | signed in | — |
| `POST` | `/api/v1/monitoring/endpoints/:endpointId/alerts/clear` | signed in | — |
| `GET` | `/api/v1/monitoring/endpoints/:id` | signed in | — |
| `GET` | `/api/v1/monitoring/notify-policy` | signed in | — |
| `PUT` | `/api/v1/monitoring/notify-policy` | signed in | — |
| `GET` | `/api/v1/monitoring/rules` | signed in | — |
| `POST` | `/api/v1/monitoring/rules` | signed in | — |
| `PATCH` | `/api/v1/monitoring/rules/:id` | signed in | — |
| `DELETE` | `/api/v1/monitoring/rules/:id` | signed in | — |
| `POST` | `/api/v1/monitoring/rules/profiles` | signed in | — |
| `POST` | `/api/v1/monitoring/rules/profiles/preview` | signed in | — |
| `POST` | `/api/v1/monitoring/rules/recommended` | signed in | — |
| `POST` | `/api/v1/monitoring/rules/templates` | signed in | — |
| `GET` | `/api/v1/monitoring/summary` | signed in | — |
| `GET` | `/api/v1/monitoring/suppressions` | signed in | — |
| `POST` | `/api/v1/monitoring/suppressions` | signed in | — |
| `POST` | `/api/v1/monitoring/suppressions/:id/revoke` | signed in | — |
| `GET` | `/api/v1/monitoring/ticket-policy` | signed in | — |
| `PUT` | `/api/v1/monitoring/ticket-policy` | signed in | — |
| `DELETE` | `/api/v1/monitoring/ticket-policy` | signed in | — |

## Msa

`apps/api/src/msa/msa.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/msa/readiness` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/msa/readiness/:endpointId` | signed in | `COMPUTERS_VIEW` |

## Msa cutover runs

`apps/api/src/msa/msa-cutover-runs.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/msa/cutover-runs` | signed in | — |
| `POST` | `/api/v1/msa/cutover-runs` | signed in, throttled | — |
| `GET` | `/api/v1/msa/cutover-runs/:runId` | signed in | — |
| `POST` | `/api/v1/msa/cutover-runs/:runId/advance` | signed in, throttled | — |
| `POST` | `/api/v1/msa/cutover-runs/:runId/confirm` | signed in, throttled | — |
| `POST` | `/api/v1/msa/cutover-runs/:runId/halt` | signed in, throttled | — |
| `POST` | `/api/v1/msa/cutover-runs/:runId/rollback` | signed in, throttled | — |

## Msa grant msaagent

`apps/api/src/msa/msa-grant.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/msa/agent/poll` | public, throttled | — |
| `POST` | `/api/v1/msa/agent/report` | public, throttled | — |

## Msa grant msagrants

`apps/api/src/msa/msa-grant.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/msa/grants/endpoint/:endpointId` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/msa/grants/keys` | Platform Admin | — |
| `POST` | `/api/v1/msa/grants/keys` | Platform Admin, throttled | — |
| `POST` | `/api/v1/msa/grants/test/:endpointId` | Platform Admin, throttled | — |

## Msa managed

`apps/api/src/msa/msa-managed.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/msa/managed/:endpointId` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/msa/managed/:endpointId/confirm` | Platform Admin, throttled | — |
| `POST` | `/api/v1/msa/managed/:endpointId/cutover` | Platform Admin, throttled | — |
| `POST` | `/api/v1/msa/managed/:endpointId/rollback` | Platform Admin, throttled | — |
| `POST` | `/api/v1/msa/managed/grants/:grantId/reveal` | Platform Admin, throttled | — |

## Msa sessions

`apps/api/src/msa/msa-sessions.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/msa/sessions/active` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/msa/sessions/connect/:endpointId` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/msa/sessions/endpoint/:endpointId` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/msa/sessions/grants/:grantId` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/msa/sessions/grants/:grantId/connect.cmd` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/msa/sessions/grants/:grantId/revoke` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/msa/sessions/revoke` | signed in, throttled | `COMPUTERS_VIEW` |

## Navigation

`apps/api/src/navigation/navigation.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/me/navigation` | signed in, throttled | — |
| `POST` | `/api/v1/me/navigation/favorites` | signed in, throttled | — |
| `DELETE` | `/api/v1/me/navigation/favorites/:id` | signed in, throttled | — |
| `PUT` | `/api/v1/me/navigation/preferences` | signed in, throttled | — |
| `POST` | `/api/v1/me/navigation/recent` | signed in, throttled | — |

## Network monitors

`apps/api/src/network-monitors/network-monitors.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/network-monitors` | signed in | — |
| `POST` | `/api/v1/network-monitors` | signed in, throttled | — |
| `PATCH` | `/api/v1/network-monitors/:id` | signed in, throttled | — |
| `DELETE` | `/api/v1/network-monitors/:id` | signed in, throttled | — |
| `POST` | `/api/v1/network-monitors/:id/check` | signed in, throttled | — |
| `GET` | `/api/v1/network-monitors/settings` | signed in | — |
| `PUT` | `/api/v1/network-monitors/settings` | signed in, throttled | — |

## Notes

`apps/api/src/notes/notes.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/notes` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/notes` | signed in | `COMPUTERS_EDIT` |
| `PATCH` | `/api/v1/notes/:id` | signed in | `COMPUTERS_EDIT` |
| `DELETE` | `/api/v1/notes/:id` | signed in | `COMPUTERS_EDIT` |
| `POST` | `/api/v1/notes/:id/comments` | signed in | `COMPUTERS_EDIT` |

## Nvd key

`apps/api/src/security-center/feeds/nvd-key.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `PUT` | `/api/v1/security/vulnerability-feeds/nvd/key` | Platform Admin, throttled | — |
| `DELETE` | `/api/v1/security/vulnerability-feeds/nvd/key` | Platform Admin, throttled | — |

## Offboarding

`apps/api/src/offboarding/offboarding.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/access-review` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/offboarding` | signed in | — |
| `POST` | `/api/v1/offboarding` | signed in | — |
| `GET` | `/api/v1/offboarding/:id` | signed in | — |
| `POST` | `/api/v1/offboarding/:id/rotations/:endpointId/attest` | signed in, throttled | `COMPUTERS_EDIT` |
| `GET` | `/api/v1/offboarding/disclosed-credentials` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/offboarding/pending-rotations` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/offboarding/preview` | signed in | — |
| `POST` | `/api/v1/offboarding/rotate-disclosed` | signed in, throttled | `COMPUTERS_EDIT` |

## Onboarding

`apps/api/src/onboarding/onboarding.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/onboarding` | signed in, throttled | — |
| `GET` | `/api/v1/onboarding/:businessId` | signed in, throttled | — |
| `PUT` | `/api/v1/onboarding/:businessId/dismissed` | signed in, throttled | — |
| `POST` | `/api/v1/onboarding/:businessId/reset` | signed in, throttled | — |
| `PUT` | `/api/v1/onboarding/:businessId/steps/:step/skipped` | signed in, throttled | — |

## Passkeys

`apps/api/src/passkeys/passkeys.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/auth/passkeys` | signed in | — |
| `DELETE` | `/api/v1/auth/passkeys/:id` | signed in | — |
| `POST` | `/api/v1/auth/passkeys/login` | public, throttled | — |
| `POST` | `/api/v1/auth/passkeys/login/options` | public, throttled | — |
| `POST` | `/api/v1/auth/passkeys/register` | signed in, throttled | — |
| `POST` | `/api/v1/auth/passkeys/register/options` | signed in, throttled | — |
| `POST` | `/api/v1/auth/step-up/passkey` | signed in, throttled | — |
| `POST` | `/api/v1/auth/step-up/passkey/options` | signed in, throttled | — |

## Patching

`apps/api/src/patching/patching.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/patch-notices` | signed in | — |
| `GET` | `/api/v1/endpoints/:id/patch-policy` | signed in | — |
| `PUT` | `/api/v1/endpoints/:id/patch-policy` | signed in, throttled | — |
| `GET` | `/api/v1/endpoints/:id/patches` | signed in | — |
| `POST` | `/api/v1/endpoints/:id/patches/install` | signed in, throttled | — |
| `GET` | `/api/v1/patching/candidates` | signed in | — |
| `GET` | `/api/v1/patching/deployments` | signed in | — |
| `POST` | `/api/v1/patching/deployments` | signed in, throttled | — |
| `GET` | `/api/v1/patching/deployments/:id` | signed in | — |
| `POST` | `/api/v1/patching/deployments/:id/cancel` | signed in | — |
| `POST` | `/api/v1/patching/deployments/:id/pause` | signed in | — |
| `POST` | `/api/v1/patching/deployments/:id/resume` | signed in | — |
| `POST` | `/api/v1/patching/deployments/:id/rings/:ring/request` | signed in, throttled | — |
| `GET` | `/api/v1/patching/feature-upgrades` | signed in | — |
| `POST` | `/api/v1/patching/feature-upgrades` | signed in, throttled | — |
| `GET` | `/api/v1/patching/feature-upgrades/eligibility` | signed in, throttled | — |
| `GET` | `/api/v1/patching/policies` | signed in | — |
| `POST` | `/api/v1/patching/policies` | signed in, throttled | — |
| `GET` | `/api/v1/patching/policies/:id` | signed in | — |
| `POST` | `/api/v1/patching/policies/:id/revoke` | signed in | — |
| `PUT` | `/api/v1/patching/policies/:id/user-notice` | signed in, throttled | — |
| `GET` | `/api/v1/patching/preflight` | signed in | — |
| `GET` | `/api/v1/patching/references` | signed in, throttled | — |
| `GET` | `/api/v1/patching/series` | signed in | — |
| `POST` | `/api/v1/patching/series` | signed in, throttled | — |
| `POST` | `/api/v1/patching/series/:id/retire` | signed in | — |
| `POST` | `/api/v1/patching/window-preview` | signed in, throttled | — |

## Pending approvals

`apps/api/src/pending-approvals/pending-approvals.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/approvals/pending` | signed in, throttled | — |

## Period summary

`apps/api/src/reports/period-summary.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/reports/period-summary` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/reports/period-summary/export.json` | signed in, throttled | `COMPUTERS_VIEW` |

## Period summary peer

`apps/api/src/integration/period-summary-peer.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/integration/v1/computers/:endpoint_id/changes` | signed peer (ticket-rmm-v1) | — |
| `GET` | `/api/integration/v1/organizations/:organization_id/period-summary` | signed peer (ticket-rmm-v1) | — |

## Policy expiry

`apps/api/src/policy-expiry/policy-expiry.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/policy-reviews` | signed in | — |
| `POST` | `/api/v1/policy-reviews/:kind/:id/reviewed` | signed in, throttled | — |

## Proxmox 0

`apps/api/src/proxmox/proxmox.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/endpoints/:id/proxmox/discover` | signed in, throttled | — |
| `GET` | `/api/v1/proxmox/clusters` | signed in, throttled | — |
| `GET` | `/api/v1/proxmox/clusters/:id` | signed in | — |
| `POST` | `/api/v1/proxmox/clusters/:id/backup-policy` | signed in, throttled | — |
| `POST` | `/api/v1/proxmox/clusters/:id/rollouts` | signed in, throttled | — |
| `POST` | `/api/v1/proxmox/ct-txns/:id/install` | signed in, throttled | — |
| `GET` | `/api/v1/proxmox/guests/:id` | signed in | — |
| `POST` | `/api/v1/proxmox/guests/:id/ct-policy` | signed in, throttled | — |
| `POST` | `/api/v1/proxmox/guests/:id/link` | signed in, throttled | — |
| `POST` | `/api/v1/proxmox/guests/:id/preview` | signed in, throttled | — |
| `POST` | `/api/v1/proxmox/guests/:id/restart` | signed in, throttled | — |
| `POST` | `/api/v1/proxmox/guests/:id/scan` | signed in, throttled | — |
| `POST` | `/api/v1/proxmox/guests/:id/snapshot` | signed in, throttled | — |
| `GET` | `/api/v1/proxmox/rollouts/:id` | signed in | — |
| `POST` | `/api/v1/proxmox/rollouts/:id/advance` | signed in, throttled | — |
| `POST` | `/api/v1/proxmox/rollouts/:id/cancel` | signed in, throttled | — |
| `POST` | `/api/v1/proxmox/rollouts/:id/resume` | signed in, throttled | — |

## Proxmox proxmox

`apps/api/src/proxmox/proxmox.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/proxmox/ct-scan` | public, throttled | — |
| `POST` | `/api/v1/proxmox/discovery` | public, throttled | — |

## Psa endpointsidtickets

`apps/api/src/psa/psa.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/tickets` | signed in | — |
| `POST` | `/api/v1/endpoints/:id/tickets` | signed in, throttled | — |
| `POST` | `/api/v1/endpoints/:id/tickets/draft` | signed in, throttled | — |

## Psa psaconnectors

`apps/api/src/psa/psa.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/psa/connectors` | signed in | — |
| `PUT` | `/api/v1/psa/connectors` | signed in, throttled | — |
| `DELETE` | `/api/v1/psa/connectors` | signed in, throttled | — |

## Public (unauthenticated)

`apps/api/src/public/public.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/public/install/:platform` | public | — |
| `GET` | `/api/v1/public/install/linux/:token` | public | — |
| `GET` | `/api/v1/public/install/mac/:token` | public | — |
| `GET` | `/api/v1/public/install/posix/bootstrap.sh` | public | — |
| `GET` | `/api/v1/public/install/posix/info` | public | — |
| `GET` | `/api/v1/public/install/posix/params/:platform` | public | — |
| `GET` | `/api/v1/public/install/rem0te-tray.exe` | public | — |
| `GET` | `/api/v1/public/install/win/:token` | public | — |
| `GET` | `/api/v1/public/install/windows-params.json` | public | — |
| `GET` | `/api/v1/public/install/windows.msi` | public, throttled | — |
| `GET` | `/api/v1/public/install/windows/bootstrap.ps1` | public | — |
| `GET` | `/api/v1/public/rustdesk-config` | public | — |

## Public API (API-key authenticated)

`apps/api/src/public-api/public-api.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/pub/v1/businesses` | public | — |
| `POST` | `/api/v1/pub/v1/businesses` | public | — |
| `GET` | `/api/v1/pub/v1/businesses/:id` | public | — |
| `GET` | `/api/v1/pub/v1/companies` | public | — |
| `POST` | `/api/v1/pub/v1/companies` | public | — |
| `GET` | `/api/v1/pub/v1/companies/:id` | public | — |
| `GET` | `/api/v1/pub/v1/computers` | public | — |
| `GET` | `/api/v1/pub/v1/computers/:id` | public | — |
| `POST` | `/api/v1/pub/v1/enrollment/tokens` | public | — |
| `GET` | `/api/v1/pub/v1/enrollment/tokens` | public | — |
| `GET` | `/api/v1/pub/v1/inventory/snapshots` | public | — |
| `GET` | `/api/v1/pub/v1/inventory/snapshots/:id` | public | — |
| `GET` | `/api/v1/pub/v1/security/compliance` | public | — |
| `GET` | `/api/v1/pub/v1/security/customers` | public | — |
| `GET` | `/api/v1/pub/v1/security/devices/:id/findings` | public | — |
| `POST` | `/api/v1/pub/v1/security/devices/:id/reassess` | public, throttled | — |
| `GET` | `/api/v1/pub/v1/security/devices/:id/scores` | public | — |
| `GET` | `/api/v1/pub/v1/security/exceptions` | public | — |
| `GET` | `/api/v1/pub/v1/security/findings` | public | — |
| `POST` | `/api/v1/pub/v1/security/findings/:id/remediation-requests` | public, throttled | — |
| `GET` | `/api/v1/pub/v1/security/policies` | public | — |
| `GET` | `/api/v1/pub/v1/security/remediation-requests/:id` | public | — |
| `GET` | `/api/v1/pub/v1/security/scores` | public | — |
| `GET` | `/api/v1/pub/v1/security/vulnerabilities` | public | — |
| `GET` | `/api/v1/pub/v1/security/vulnerabilities/devices` | public | — |
| `GET` | `/api/v1/pub/v1/users` | public | — |
| `POST` | `/api/v1/pub/v1/users/invite` | public, throttled | — |
| `GET` | `/api/v1/pub/v1/whoami` | public | — |

## Public url adminpublicaddress

`apps/api/src/platform/public-url.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/admin/public-address` | signed in | — |
| `PUT` | `/api/v1/admin/public-address` | signed in, throttled | — |
| `POST` | `/api/v1/admin/public-address/check` | signed in, throttled | — |

## Public url publicaddressprobe

`apps/api/src/platform/public-url.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/public/address-probe/:nonce` | public, throttled | — |

## Quick Connect

`apps/api/src/quick-connect/quick-connect.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/quick-connect/connect` | signed in | `QUICK_CONNECT` |
| `GET` | `/api/v1/quick-connect/sessions` | signed in | `QUICK_CONNECT` |
| `POST` | `/api/v1/quick-connect/sessions/:id/end` | signed in | `QUICK_CONNECT` |
| `GET` | `/api/v1/quick-connect/status` | signed in | — |

## Quick Connect (public)

`apps/api/src/quick-connect/quick-connect-public.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/public/quick-connect` | public | — |
| `GET` | `/api/v1/public/quick-connect/download/:os` | public | — |

## Remote access

`apps/api/src/remote-access/remote-access.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/remote-access/policy` | signed in | — |
| `PUT` | `/api/v1/remote-access/policy` | signed in, throttled | — |
| `DELETE` | `/api/v1/remote-access/policy/:id` | signed in, throttled | — |

## Remote health

`apps/api/src/remote-health/remote-health.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/remote-health` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/remote-health/relay` | signed in | `COMPUTERS_VIEW` |

## Removable storage

`apps/api/src/removable-storage/removable-storage.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/removable-storage` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/removable-storage` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/removable-storage/restore` | signed in, throttled | `COMPUTERS_VIEW` |

## Report branding

`apps/api/src/reports/branding/report-branding.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/report-branding` | Platform Admin | — |
| `PUT` | `/api/v1/report-branding/logo` | Platform Admin, throttled | — |
| `DELETE` | `/api/v1/report-branding/logo` | Platform Admin | — |
| `PUT` | `/api/v1/report-branding/name` | Platform Admin, throttled | — |

## Report schedules

`apps/api/src/reports/report-schedules.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/reports/schedules` | signed in | — |
| `POST` | `/api/v1/reports/schedules` | signed in, throttled | — |
| `PATCH` | `/api/v1/reports/schedules/:id` | signed in, throttled | — |
| `DELETE` | `/api/v1/reports/schedules/:id` | signed in | — |
| `GET` | `/api/v1/reports/schedules/:id/deliveries` | signed in, throttled | — |

## Reports

`apps/api/src/reports/reports.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/reports/agent-coverage` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/reports/agent-coverage/export.csv` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/reports/alert-frequency` | signed in | `ALERTS_VIEW` |
| `GET` | `/api/v1/reports/alert-frequency/export.csv` | signed in, throttled | `ALERTS_VIEW` |
| `GET` | `/api/v1/reports/endpoint-health` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/reports/endpoint-health/export.csv` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/reports/offline-time` | signed in | `ALERTS_VIEW` |
| `GET` | `/api/v1/reports/offline-time/export.csv` | signed in, throttled | `ALERTS_VIEW` |
| `GET` | `/api/v1/reports/patch-compliance` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/reports/patch-compliance/export.csv` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/reports/software-compliance` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/reports/software-compliance/export.csv` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/reports/warranty` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/reports/warranty/export.csv` | signed in, throttled | `COMPUTERS_VIEW` |

## Restart windows

`apps/api/src/restart-windows/restart-windows.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/restart-windows/businesses/:businessId` | signed in | — |
| `PUT` | `/api/v1/restart-windows/businesses/:businessId` | signed in, throttled | — |
| `DELETE` | `/api/v1/restart-windows/businesses/:businessId` | signed in | — |
| `PUT` | `/api/v1/restart-windows/businesses/:businessId/groups/:groupId` | signed in, throttled | — |
| `DELETE` | `/api/v1/restart-windows/businesses/:businessId/groups/:groupId` | signed in | — |
| `GET` | `/api/v1/restart-windows/computers/:endpointId` | signed in | — |
| `PUT` | `/api/v1/restart-windows/computers/:endpointId` | signed in, throttled | — |
| `DELETE` | `/api/v1/restart-windows/computers/:endpointId` | signed in | — |
| `POST` | `/api/v1/restart-windows/computers/bulk` | signed in, throttled | — |

## Retention

`apps/api/src/retention/retention.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/admin/retention` | signed in | — |

## Revision3

`apps/api/src/integration/revision3.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/integration/v1/computers/:endpoint_id/summary` | signed peer (ticket-rmm-v1) | — |
| `POST` | `/api/integration/v1/diagnostics/requests` | signed peer (ticket-rmm-v1) | — |
| `GET` | `/api/integration/v1/diagnostics/requests/:request_id` | signed peer (ticket-rmm-v1) | — |
| `GET` | `/api/integration/v1/diagnostics/requests/:request_id/events` | signed peer (ticket-rmm-v1) | — |
| `POST` | `/api/integration/v1/fixes` | signed peer (ticket-rmm-v1) | — |
| `GET` | `/api/integration/v1/fixes/:request_id` | signed peer (ticket-rmm-v1) | — |
| `GET` | `/api/integration/v1/fixes/:request_id/events` | signed peer (ticket-rmm-v1) | — |
| `POST` | `/api/integration/v1/handoffs` | signed peer (ticket-rmm-v1) | — |
| `POST` | `/api/integration/v1/remote/launch` | signed peer (ticket-rmm-v1) | — |

## Revocations

`apps/api/src/actions/revocations.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/public/approval/revocations.json` | public | — |

## Rollouts

`apps/api/src/admin/rollouts.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/admin/rollouts` | signed in | — |
| `POST` | `/api/v1/admin/rollouts` | signed in | — |
| `GET` | `/api/v1/admin/rollouts/:id` | signed in | — |
| `POST` | `/api/v1/admin/rollouts/:id/cancel` | signed in | — |
| `POST` | `/api/v1/admin/rollouts/:id/pause` | signed in | — |
| `POST` | `/api/v1/admin/rollouts/:id/start` | signed in | — |
| `GET` | `/api/v1/admin/rollouts/endpoints/:endpointId/history` | signed in | — |
| `POST` | `/api/v1/admin/rollouts/jobs/:jobId/cancel` | signed in | — |
| `GET` | `/api/v1/admin/rollouts/pilot-groups` | signed in | — |
| `POST` | `/api/v1/admin/rollouts/pilot-groups` | signed in | — |
| `GET` | `/api/v1/admin/rollouts/pin` | signed in | — |
| `PATCH` | `/api/v1/admin/rollouts/pin` | signed in | — |

## Saved filters

`apps/api/src/reports/saved-filters.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/reports/saved-filters` | signed in, throttled | — |
| `POST` | `/api/v1/reports/saved-filters` | signed in, throttled | — |
| `DELETE` | `/api/v1/reports/saved-filters/:id` | signed in, throttled | — |

## Script library

`apps/api/src/script-library/script-library.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/scripts` | signed in | — |
| `POST` | `/api/v1/scripts` | signed in, throttled | — |
| `GET` | `/api/v1/scripts/:id` | signed in | — |
| `POST` | `/api/v1/scripts/:id/delete` | signed in, throttled | — |
| `GET` | `/api/v1/scripts/:id/diff` | signed in | — |
| `POST` | `/api/v1/scripts/:id/flags` | signed in, throttled | — |
| `POST` | `/api/v1/scripts/:id/flags/:flagId/resolve` | signed in, throttled | — |
| `POST` | `/api/v1/scripts/:id/versions` | signed in, throttled | — |
| `GET` | `/api/v1/scripts/:id/versions/:version` | signed in | — |
| `POST` | `/api/v1/scripts/:id/versions/:version/review` | signed in, throttled | — |
| `POST` | `/api/v1/scripts/:id/versions/:version/submit` | signed in | — |
| `POST` | `/api/v1/scripts/:id/versions/:version/withdraw` | signed in | — |

## Script run

`apps/api/src/script-run/script-run.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/script-runs` | signed in, throttled | — |
| `GET` | `/api/v1/script-runs/allowlist/orphans` | signed in, throttled | — |
| `POST` | `/api/v1/script-runs/allowlist/orphans/:allowlistId/revoke` | signed in, throttled | — |
| `GET` | `/api/v1/script-runs/versions/:versionId` | signed in | — |
| `POST` | `/api/v1/script-runs/versions/:versionId/allowlist` | signed in, throttled | — |
| `POST` | `/api/v1/script-runs/versions/:versionId/allowlist/revoke` | signed in, throttled | — |
| `POST` | `/api/v1/script-runs/versions/:versionId/review-attestation` | signed in, throttled | — |
| `POST` | `/api/v1/script-runs/versions/:versionId/review-attestation/record` | signed in, throttled | — |

## Search

`apps/api/src/search/search.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/search` | signed in, throttled | — |

## Security

`apps/api/src/admin/security.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/admin/security/audit` | signed in, throttled | — |
| `GET` | `/api/v1/admin/security/config` | signed in | — |
| `PATCH` | `/api/v1/admin/security/config` | signed in | — |
| `GET` | `/api/v1/admin/security/fail2ban` | signed in | — |
| `POST` | `/api/v1/admin/security/fail2ban/ban` | signed in, throttled | — |
| `GET` | `/api/v1/admin/security/fail2ban/ignore` | signed in | — |
| `POST` | `/api/v1/admin/security/fail2ban/ignore` | signed in, throttled | — |
| `DELETE` | `/api/v1/admin/security/fail2ban/ignore/:ip` | signed in, throttled | — |
| `POST` | `/api/v1/admin/security/fail2ban/install` | signed in, throttled | — |
| `GET` | `/api/v1/admin/security/fail2ban/jail/:jail/config` | signed in | — |
| `PATCH` | `/api/v1/admin/security/fail2ban/jail/:jail/config` | signed in, throttled | — |
| `POST` | `/api/v1/admin/security/fail2ban/unban` | signed in, throttled | — |
| `POST` | `/api/v1/admin/security/findings/:id/accept` | signed in, throttled | — |
| `DELETE` | `/api/v1/admin/security/findings/:id/accept` | signed in, throttled | — |
| `GET` | `/api/v1/admin/security/findings/acceptances` | signed in | — |
| `GET` | `/api/v1/admin/security/os-updates` | signed in | — |
| `POST` | `/api/v1/admin/security/os-updates/run` | signed in, throttled | — |
| `GET` | `/api/v1/admin/security/os-updates/status` | signed in | — |
| `GET` | `/api/v1/admin/security/posture` | signed in, throttled | — |
| `GET` | `/api/v1/admin/security/tls` | signed in | — |

## Security compliance

`apps/api/src/security-center/security-compliance.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/security/compliance/customers` | signed in | `SECURITY_VIEW` |
| `GET` | `/api/v1/security/compliance/devices` | signed in | `SECURITY_VIEW` |
| `GET` | `/api/v1/security/compliance/devices/export` | signed in, throttled | `SECURITY_VIEW` |
| `GET` | `/api/v1/security/compliance/findings` | signed in | `SECURITY_VIEW` |
| `GET` | `/api/v1/security/compliance/findings/export` | signed in, throttled | `SECURITY_VIEW` |
| `GET` | `/api/v1/security/compliance/summary` | signed in | `SECURITY_VIEW` |

## Security controls

`apps/api/src/security-controls/security-controls.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/security-controls/alert-suppressions` | signed in | — |
| `POST` | `/api/v1/security-controls/alert-suppressions/:id/revoke` | signed in | — |
| `GET` | `/api/v1/security-controls/alerts` | signed in | — |
| `GET` | `/api/v1/security-controls/catalog` | signed in | — |
| `PATCH` | `/api/v1/security-controls/endpoints/:id/device-class` | signed in | — |
| `POST` | `/api/v1/security-controls/endpoints/:id/device-class/accept-suggestion` | signed in | — |
| `GET` | `/api/v1/security-controls/inspect` | signed in | — |
| `GET` | `/api/v1/security-controls/maintenance-exceptions` | signed in | — |
| `POST` | `/api/v1/security-controls/maintenance-exceptions` | signed in | — |
| `POST` | `/api/v1/security-controls/maintenance-exceptions/:id/decision` | signed in | — |
| `POST` | `/api/v1/security-controls/maintenance-exceptions/:id/revoke` | signed in | — |
| `GET` | `/api/v1/security-controls/pauses` | signed in | — |
| `POST` | `/api/v1/security-controls/pauses/:id/clear` | signed in | — |
| `GET` | `/api/v1/security-controls/policy` | signed in | — |
| `PUT` | `/api/v1/security-controls/policy` | signed in | — |
| `PUT` | `/api/v1/security-controls/policy/business/:businessId` | signed in | — |
| `GET` | `/api/v1/security-controls/presets` | signed in | — |
| `PUT` | `/api/v1/security-controls/presets/:id` | signed in | — |
| `DELETE` | `/api/v1/security-controls/presets/:id` | signed in | — |
| `POST` | `/api/v1/security-controls/presets/:id/clone` | signed in | — |
| `POST` | `/api/v1/security-controls/presets/:id/preview` | signed in | — |
| `POST` | `/api/v1/security-controls/presets/:id/reset` | signed in | — |
| `PATCH` | `/api/v1/security-controls/technician-devices/:id/managed` | signed in | — |
| `POST` | `/api/v1/security-controls/temporary-access` | signed in | — |
| `GET` | `/api/v1/security-controls/temporary-access` | signed in | — |
| `POST` | `/api/v1/security-controls/temporary-access/:id/activate` | signed in | — |
| `POST` | `/api/v1/security-controls/temporary-access/:id/decision` | signed in | — |
| `POST` | `/api/v1/security-controls/temporary-access/:id/revoke` | signed in | — |
| `GET` | `/api/v1/security-controls/trust-changes` | signed in | — |
| `POST` | `/api/v1/security-controls/trust-changes/:id/decision` | signed in | — |
| `GET` | `/api/v1/security-controls/upgrade-preview` | signed in | — |

## Security exceptions

`apps/api/src/security-center/security-exceptions.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/security/exceptions` | signed in | `SECURITY_VIEW` |
| `POST` | `/api/v1/security/exceptions` | signed in, throttled | `SECURITY_CONFIGURE` |
| `POST` | `/api/v1/security/exceptions/:id/revoke` | signed in, throttled | `SECURITY_CONFIGURE` |

## Security findings

`apps/api/src/security-center/security-findings.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/security-findings` | signed in | `COMPUTERS_VIEW` |

## Security kev history

`apps/api/src/security-center/security-kev-history.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/security-vulnerabilities/kev-history` | signed in | `COMPUTERS_VIEW` |

## Security policies

`apps/api/src/security-center/security-policies.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/security/policies` | signed in | `SECURITY_VIEW` |
| `POST` | `/api/v1/security/policies` | signed in, throttled | `SECURITY_CONFIGURE` |
| `GET` | `/api/v1/security/policies/:id` | signed in | `SECURITY_VIEW` |
| `POST` | `/api/v1/security/policies/:id/assignments` | signed in, throttled | `SECURITY_CONFIGURE` |
| `POST` | `/api/v1/security/policies/:id/revisions` | signed in, throttled | `SECURITY_CONFIGURE` |
| `GET` | `/api/v1/security/policies/:id/revisions/:number/export` | signed in | `SECURITY_VIEW` |
| `POST` | `/api/v1/security/policies/assignments/:assignmentId/remove` | signed in, throttled | `SECURITY_CONFIGURE` |
| `GET` | `/api/v1/security/policies/catalog` | signed in | `SECURITY_VIEW` |
| `GET` | `/api/v1/security/policies/compliance` | signed in | `SECURITY_VIEW` |
| `GET` | `/api/v1/security/policies/devices/:endpointId/effective` | signed in | `SECURITY_VIEW` |

## Security policy rollouts

`apps/api/src/security-center/security-policy-rollouts.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/security/policy-rollouts` | signed in | `SECURITY_VIEW` |
| `POST` | `/api/v1/security/policy-rollouts` | signed in, throttled | `SECURITY_CONFIGURE` |
| `GET` | `/api/v1/security/policy-rollouts/:id` | signed in | `SECURITY_VIEW` |
| `POST` | `/api/v1/security/policy-rollouts/:id/approve` | signed in, throttled | `SECURITY_CONFIGURE` |
| `POST` | `/api/v1/security/policy-rollouts/:id/decline` | signed in, throttled | `SECURITY_CONFIGURE` |
| `POST` | `/api/v1/security/policy-rollouts/:id/rollback` | signed in, throttled | `SECURITY_CONFIGURE` |
| `POST` | `/api/v1/security/policy-rollouts/:id/widen` | signed in, throttled | `SECURITY_CONFIGURE` |
| `POST` | `/api/v1/security/policy-rollouts/preview` | signed in, throttled | `SECURITY_CONFIGURE` |

## Security remediation requests

`apps/api/src/security-center/security-remediation-requests.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/security/remediation-requests` | signed in | `SECURITY_CONFIGURE` |
| `POST` | `/api/v1/security/remediation-requests/:id/dismiss` | signed in, throttled | `SECURITY_CONFIGURE` |

## Security reports

`apps/api/src/security-center/security-reports.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/security/compliance/report/pdf` | signed in, throttled | `SECURITY_VIEW` |

## Security score bands

`apps/api/src/security-center/security-score-bands.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/security-score/band-changes` | signed in | `COMPUTERS_VIEW` |

## Security score weights

`apps/api/src/security-center/security-score-weights.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/security/score-weights` | signed in | `SECURITY_VIEW` |
| `PUT` | `/api/v1/security/score-weights` | signed in, throttled | `SECURITY_CONFIGURE` |

## Security scores

`apps/api/src/security-center/security-scores.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/security-score` | signed in | `COMPUTERS_VIEW` |

## Security share

`apps/api/src/integration/security-share.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/security-share` | signed in | `SECURITY_VIEW` |
| `POST` | `/api/v1/endpoints/:id/security-share` | signed in, throttled | `SECURITY_VIEW` |

## Security vulnerabilities endpointsidsecurityvulnerabilities

`apps/api/src/security-center/security-vulnerabilities.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/security-vulnerabilities` | signed in | `COMPUTERS_VIEW` |

## Security vulnerabilities securitycompliancevulnerabilities

`apps/api/src/security-center/security-vulnerabilities.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/security/compliance/vulnerabilities` | signed in | `SECURITY_VIEW` |
| `GET` | `/api/v1/security/compliance/vulnerabilities/cve/:cve` | signed in | `SECURITY_VIEW` |
| `GET` | `/api/v1/security/compliance/vulnerabilities/devices` | signed in | `SECURITY_VIEW` |
| `GET` | `/api/v1/security/compliance/vulnerabilities/devices/export` | signed in, throttled | `SECURITY_VIEW` |
| `GET` | `/api/v1/security/compliance/vulnerabilities/export` | signed in, throttled | `SECURITY_VIEW` |
| `GET` | `/api/v1/security/compliance/vulnerabilities/kev-changes` | signed in | `SECURITY_VIEW` |

## Security vulnerabilities securityvulnerabilityfeeds

`apps/api/src/security-center/security-vulnerabilities.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/security/vulnerability-feeds` | Platform Admin | — |
| `PUT` | `/api/v1/security/vulnerability-feeds/:feed` | Platform Admin, throttled | — |

## Security webhooks

`apps/api/src/security-webhooks/security-webhooks.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/security/webhooks` | signed in | `SECURITY_CONFIGURE` |
| `POST` | `/api/v1/security/webhooks` | signed in, throttled | `SECURITY_CONFIGURE` |
| `PATCH` | `/api/v1/security/webhooks/:id` | signed in, throttled | `SECURITY_CONFIGURE` |
| `DELETE` | `/api/v1/security/webhooks/:id` | signed in, throttled | `SECURITY_CONFIGURE` |
| `GET` | `/api/v1/security/webhooks/:id/deliveries` | signed in | `SECURITY_CONFIGURE` |
| `POST` | `/api/v1/security/webhooks/:id/deliveries/:deliveryId/resend` | signed in, throttled | `SECURITY_CONFIGURE` |
| `POST` | `/api/v1/security/webhooks/:id/test` | signed in, throttled | `SECURITY_CONFIGURE` |

## Session recordings

`apps/api/src/session-recordings/session-recordings.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/session-recordings` | signed in | `RECORDINGS_VIEW` |
| `GET` | `/api/v1/session-recordings/:id` | signed in | `RECORDINGS_VIEW` |
| `DELETE` | `/api/v1/session-recordings/:id` | signed in, throttled | `RECORDINGS_VIEW` |
| `GET` | `/api/v1/session-recordings/:id/download` | signed in, throttled | `RECORDINGS_VIEW` |
| `POST` | `/api/v1/session-recordings/:id/playback` | signed in, throttled | `RECORDINGS_VIEW` |
| `GET` | `/api/v1/session-recordings/:id/segments/:seq` | signed in, throttled | `RECORDINGS_VIEW` |
| `POST` | `/api/v1/session-recordings/devices/:endpointId/forget-key` | signed in, throttled | `RECORDINGS_VIEW` |
| `GET` | `/api/v1/session-recordings/devices/:endpointId/key` | signed in | `RECORDINGS_VIEW` |

## Session recording settings

`apps/api/src/session-recordings/session-recordings.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/session-recording-settings` | signed in | — |
| `PUT` | `/api/v1/session-recording-settings` | signed in, throttled | — |
| `PUT` | `/api/v1/session-recording-settings/default` | signed in, throttled | — |

## Session recording uploads (device-authenticated)

`apps/api/src/session-recordings/session-recordings.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/tray/recordings/end` | public, throttled | — |
| `POST` | `/api/v1/tray/recordings/segment` | public, throttled | — |
| `POST` | `/api/v1/tray/recordings/start` | public, throttled | — |

## Support sessions

`apps/api/src/sessions/sessions.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/sessions` | signed in | `SESSIONS_VIEW` |
| `POST` | `/api/v1/sessions` | signed in | `COMPUTERS_CONNECT` |
| `GET` | `/api/v1/sessions/:id` | signed in | `SESSIONS_VIEW` |
| `PATCH` | `/api/v1/sessions/:id/cancel` | signed in | `COMPUTERS_CONNECT` |
| `PATCH` | `/api/v1/sessions/:id/complete` | signed in | `COMPUTERS_CONNECT` |
| `POST` | `/api/v1/sessions/:id/events` | signed in | `COMPUTERS_CONNECT` |
| `GET` | `/api/v1/sessions/attempts` | signed in | `SESSIONS_VIEW` |
| `GET` | `/api/v1/sessions/stats` | signed in | `SESSIONS_VIEW` |
| `POST` | `/api/v1/sessions/telemetry` | public, throttled | — |

## Setup

`apps/api/src/setup/setup.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/setup/status` | Platform Admin, throttled | — |
| `PUT` | `/api/v1/setup/steps/:step/skip` | Platform Admin, throttled | — |

## Sites businessesbusinessIdsites

`apps/api/src/sites/sites.controller.ts` — mounted at `/businesses/:businessId/sites` and `/customers/:businessId/sites`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/businesses/:businessId/sites` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/businesses/:businessId/sites` | signed in | `COMPUTERS_EDIT` |
| `GET` | `/api/v1/businesses/:businessId/sites/:id` | signed in | `COMPUTERS_VIEW` |
| `PATCH` | `/api/v1/businesses/:businessId/sites/:id` | signed in | `COMPUTERS_EDIT` |
| `DELETE` | `/api/v1/businesses/:businessId/sites/:id` | signed in | `COMPUTERS_REMOVE` |
| `GET` | `/api/v1/customers/:businessId/sites` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/customers/:businessId/sites` | signed in | `COMPUTERS_EDIT` |
| `GET` | `/api/v1/customers/:businessId/sites/:id` | signed in | `COMPUTERS_VIEW` |
| `PATCH` | `/api/v1/customers/:businessId/sites/:id` | signed in | `COMPUTERS_EDIT` |
| `DELETE` | `/api/v1/customers/:businessId/sites/:id` | signed in | `COMPUTERS_REMOVE` |

## Sites sites

`apps/api/src/sites/sites.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/sites` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/sites/:id` | signed in | `COMPUTERS_VIEW` |
| `PATCH` | `/api/v1/sites/:id` | signed in | `COMPUTERS_EDIT` |
| `DELETE` | `/api/v1/sites/:id` | signed in | `COMPUTERS_REMOVE` |

## Software

`apps/api/src/software/software.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/endpoints/:id/software/:entryId/:operation` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/endpoints/:id/software/catalog` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/software/curated-install` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/software/remove-program` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/software/winget-install` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/software/catalog` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/software/catalog` | signed in, throttled | `COMPUTERS_EDIT` |
| `GET` | `/api/v1/software/catalog/:id` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/software/catalog/:id` | signed in, throttled | `COMPUTERS_EDIT` |
| `POST` | `/api/v1/software/catalog/:id/archive` | signed in, throttled | `COMPUTERS_EDIT` |
| `GET` | `/api/v1/software/curated` | signed in | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/software/deployments` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/software/deployments` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/software/deployments/:id` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/software/deployments/:id/cancel` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/software/deployments/:id/pause` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/software/deployments/:id/resume` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/software/deployments/:id/rings/:ring/request` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/software/manifest-preview` | signed in, throttled | `COMPUTERS_EDIT` |
| `POST` | `/api/v1/software/winget/catalog` | signed in, throttled | `COMPUTERS_EDIT` |
| `POST` | `/api/v1/software/winget/catalog/bulk` | signed in, throttled | `COMPUTERS_EDIT` |
| `GET` | `/api/v1/software/winget/packages` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/software/winget/refresh` | signed in, throttled | `COMPUTERS_EDIT` |

## Sso authsso

`apps/api/src/sso/sso.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/auth/sso/:id/jwks.json` | public, throttled | — |
| `POST` | `/api/v1/auth/sso/:id/link` | signed in, throttled | — |
| `GET` | `/api/v1/auth/sso/:id/start` | public, throttled | — |
| `POST` | `/api/v1/auth/sso/backchannel-logout` | public, throttled | — |
| `GET` | `/api/v1/auth/sso/callback` | public, throttled | — |
| `GET` | `/api/v1/auth/sso/identities` | signed in | — |
| `DELETE` | `/api/v1/auth/sso/identities/:id` | signed in | — |
| `GET` | `/api/v1/auth/sso/mode` | signed in | — |
| `GET` | `/api/v1/auth/sso/providers` | public, throttled | — |
| `GET` | `/api/v1/auth/sso/step-up` | signed in | — |
| `POST` | `/api/v1/auth/sso/step-up` | signed in, throttled | — |

## Sso identity

`apps/api/src/sso/sso-identity.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `PUT` | `/api/v1/sso/break-glass/:userId` | signed in | — |
| `GET` | `/api/v1/sso/enforcement` | signed in | — |
| `PUT` | `/api/v1/sso/enforcement/:scope` | signed in | — |
| `GET` | `/api/v1/sso/link-suggestions` | signed in | — |
| `POST` | `/api/v1/sso/link-suggestions/:id/confirm` | signed in, throttled | — |
| `POST` | `/api/v1/sso/link-suggestions/:id/dismiss` | signed in | — |

## Sso ssoproviders

`apps/api/src/sso/sso.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/sso/providers` | signed in | — |
| `POST` | `/api/v1/sso/providers` | signed in | — |
| `PATCH` | `/api/v1/sso/providers/:id` | signed in | — |
| `DELETE` | `/api/v1/sso/providers/:id` | signed in | — |
| `POST` | `/api/v1/sso/providers/:id/client-key` | signed in | — |
| `POST` | `/api/v1/sso/providers/:id/mappings` | signed in | — |
| `DELETE` | `/api/v1/sso/providers/:id/mappings/:mappingId` | signed in | — |
| `POST` | `/api/v1/sso/providers/:id/test` | signed in, throttled | — |

## Subject links

`apps/api/src/psa/subject-links.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/ticket-links` | signed in | — |
| `POST` | `/api/v1/endpoints/:id/ticket-links` | signed in, throttled | — |
| `DELETE` | `/api/v1/endpoints/:id/ticket-links/:linkId` | signed in, throttled | — |

## Support invitations (public)

`apps/api/src/support-invitations/support-invitations.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/public/support-invitations/accept` | public, throttled | — |
| `POST` | `/api/v1/public/support-invitations/open` | public, throttled | — |

## Support invitations

`apps/api/src/support-invitations/support-invitations.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/support-invitations` | signed in | `QUICK_CONNECT` |
| `POST` | `/api/v1/support-invitations` | signed in, throttled | `QUICK_CONNECT` |
| `POST` | `/api/v1/support-invitations/:id/connect` | signed in, throttled | `QUICK_CONNECT` |
| `POST` | `/api/v1/support-invitations/:id/revoke` | signed in | `QUICK_CONNECT` |

## Support requests publicsupport

`apps/api/src/support-requests/support-requests.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/public/support/intake/:slug` | public, throttled | — |
| `POST` | `/api/v1/public/support/intake/:slug` | public, throttled | — |
| `GET` | `/api/v1/public/support/status/:token` | public, throttled | — |
| `POST` | `/api/v1/public/support/status/:token/cancel` | public, throttled | — |

## Support requests supportrequests

`apps/api/src/support-requests/support-requests.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/support-requests` | signed in, throttled | — |
| `GET` | `/api/v1/support-requests` | signed in | `SUPPORT_REQUESTS` |
| `GET` | `/api/v1/support-requests/:id` | signed in | `SUPPORT_REQUESTS` |
| `GET` | `/api/v1/support-requests/:id/attachments/:aid` | signed in | `SUPPORT_REQUESTS` |
| `POST` | `/api/v1/support-requests/:id/cancel` | signed in | `SUPPORT_REQUESTS` |
| `POST` | `/api/v1/support-requests/:id/claim` | signed in | `SUPPORT_REQUESTS` |
| `POST` | `/api/v1/support-requests/:id/complete` | signed in | `SUPPORT_REQUESTS` |
| `POST` | `/api/v1/support-requests/:id/handoff` | signed in | `SUPPORT_REQUESTS` |
| `GET` | `/api/v1/support-requests/:id/handoff-candidates` | signed in | `SUPPORT_REQUESTS` |
| `POST` | `/api/v1/support-requests/:id/release` | signed in | `SUPPORT_REQUESTS` |
| `GET` | `/api/v1/support-requests/intake` | signed in | — |
| `PATCH` | `/api/v1/support-requests/intake` | signed in | — |

## Tasks

`apps/api/src/tasks/tasks.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/tasks` | signed in | — |
| `GET` | `/api/v1/tasks` | signed in | — |
| `GET` | `/api/v1/tasks/mine` | signed in | — |

## Technicians

`apps/api/src/technicians/technicians.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/technicians/access-requests` | signed in | — |
| `GET` | `/api/v1/technicians/approvals` | signed in | — |
| `POST` | `/api/v1/technicians/approvals/:id` | signed in | — |
| `GET` | `/api/v1/technicians/assignments` | signed in | — |
| `POST` | `/api/v1/technicians/assignments` | signed in | — |
| `POST` | `/api/v1/technicians/assignments/:id/revoke` | signed in | — |
| `PATCH` | `/api/v1/technicians/businesses/:businessId/approval-required` | signed in | — |
| `GET` | `/api/v1/technicians/groups` | signed in | — |
| `POST` | `/api/v1/technicians/groups` | signed in | — |
| `PATCH` | `/api/v1/technicians/groups/:id` | signed in | — |
| `DELETE` | `/api/v1/technicians/groups/:id` | signed in | — |
| `POST` | `/api/v1/technicians/groups/:id/members` | signed in | — |
| `DELETE` | `/api/v1/technicians/groups/:id/members/:userId` | signed in | — |
| `GET` | `/api/v1/technicians/me` | signed in | — |
| `GET` | `/api/v1/technicians/overview` | signed in | — |
| `GET` | `/api/v1/technicians/people` | signed in | — |
| `GET` | `/api/v1/technicians/people/:userId/effective` | signed in | — |
| `PATCH` | `/api/v1/technicians/people/:userId/platform-permissions` | signed in | — |
| `GET` | `/api/v1/technicians/vocabulary` | signed in | — |

## Template preview

`apps/api/src/automation/template-preview.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/automation/schedules/:id/preview` | signed in, throttled | — |
| `POST` | `/api/v1/templates/preview` | signed in, throttled | — |

## Tenants

`apps/api/src/tenants/tenants.controller.ts` — mounted at `/platform` and `/tenants`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/platform` | signed in | — |
| `GET` | `/api/v1/platform/:id` | signed in | — |
| `PATCH` | `/api/v1/platform/:id` | signed in | — |
| `PATCH` | `/api/v1/platform/:id/branding` | signed in | — |
| `PATCH` | `/api/v1/platform/:id/branding/logo` | Platform Admin | — |
| `PATCH` | `/api/v1/platform/:id/settings` | signed in | — |
| `GET` | `/api/v1/tenants` | signed in | — |
| `GET` | `/api/v1/tenants/:id` | signed in | — |
| `PATCH` | `/api/v1/tenants/:id` | signed in | — |
| `PATCH` | `/api/v1/tenants/:id/branding` | signed in | — |
| `PATCH` | `/api/v1/tenants/:id/branding/logo` | Platform Admin | — |
| `PATCH` | `/api/v1/tenants/:id/settings` | signed in | — |

## Terminal endpointsidterminal

`apps/api/src/remote-ops/terminal.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/terminal` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/terminal` | signed in, throttled | `COMPUTERS_TERMINAL` |
| `GET` | `/api/v1/endpoints/:id/terminal/sessions/:sid` | signed in, throttled | `COMPUTERS_TERMINAL` |
| `POST` | `/api/v1/endpoints/:id/terminal/sessions/:sid/end` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/terminal/sessions/:sid/input` | signed in, throttled | `COMPUTERS_TERMINAL` |
| `POST` | `/api/v1/endpoints/:id/terminal/sessions/:sid/keepalive` | signed in, throttled | `COMPUTERS_TERMINAL` |
| `GET` | `/api/v1/endpoints/:id/terminal/sessions/:sid/transcript` | signed in, throttled | `COMPUTERS_TERMINAL` |

## Terminal remoteagent

`apps/api/src/remote-ops/terminal.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/remote/agent/files/begin` | public, throttled | — |
| `POST` | `/api/v1/remote/agent/files/finish` | public, throttled | — |
| `POST` | `/api/v1/remote/agent/files/pull` | public, throttled | — |
| `POST` | `/api/v1/remote/agent/files/push` | public, throttled | — |
| `POST` | `/api/v1/remote/agent/poll` | public, throttled | — |
| `POST` | `/api/v1/remote/agent/terminal/output` | public, throttled | — |

## Terminal remoteopssettings

`apps/api/src/remote-ops/terminal.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/remote-ops/settings/:businessId` | signed in | — |
| `PUT` | `/api/v1/remote-ops/settings/:businessId` | signed in, throttled | — |

## Third party patching

`apps/api/src/third-party-patching/third-party-patching.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/software/third-party` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/software/third-party/:curatedId/update` | signed in, throttled | `COMPUTERS_VIEW` |
| `GET` | `/api/v1/software/third-party` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/software/third-party/:curatedId/update` | signed in, throttled | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/software/third-party/deferrals` | signed in, throttled | `PATCHING_APPROVE` |
| `POST` | `/api/v1/software/third-party/deferrals/:id/end` | signed in, throttled | `PATCHING_APPROVE` |
| `POST` | `/api/v1/software/third-party/settings` | signed in, throttled | `PATCHING_APPROVE` |

## Timeline

`apps/api/src/integration/timeline.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/timeline` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/timeline/generate` | signed in, throttled | `COMPUTERS_EDIT` |

## Tray chat page (/assist)

`apps/api/src/tray/tray.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/assist/api/attachments` | public, throttled | — |
| `GET` | `/api/v1/assist/api/attachments/:aid` | public, throttled | — |
| `POST` | `/api/v1/assist/api/end` | public, throttled | — |
| `POST` | `/api/v1/assist/api/messages` | public, throttled | — |
| `POST` | `/api/v1/assist/api/receipts` | public, throttled | — |
| `POST` | `/api/v1/assist/api/start` | public, throttled | — |
| `GET` | `/api/v1/assist/api/state` | public, throttled | — |
| `GET` | `/api/v1/assist/assist.css` | public, throttled | — |
| `GET` | `/api/v1/assist/assist.js` | public, throttled | — |
| `GET` | `/api/v1/assist/chat` | public, throttled | — |
| `GET` | `/api/v1/assist/open` | public, throttled | — |

## Chat recording

`apps/api/src/tray/tray.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/chat-recording` | signed in | — |
| `PUT` | `/api/v1/chat-recording` | signed in, throttled | — |
| `PUT` | `/api/v1/chat-recording/platform` | signed in, throttled | — |

## Tray on a computer

`apps/api/src/tray/tray.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/tray` | signed in | `COMPUTERS_VIEW` |

## Tray (device-authenticated)

`apps/api/src/tray/tray.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `POST` | `/api/v1/tray/chat-code` | public, throttled | — |
| `POST` | `/api/v1/tray/notice` | public, throttled | — |
| `POST` | `/api/v1/tray/pair` | public, throttled | — |
| `POST` | `/api/v1/tray/self-help/begin` | public, throttled | — |
| `POST` | `/api/v1/tray/self-help/result` | public, throttled | — |
| `POST` | `/api/v1/tray/status` | public, throttled | — |
| `POST` | `/api/v1/tray/support-requests` | public, throttled | — |

## Updates

`apps/api/src/admin/update.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/admin/update/app-version` | signed in | — |
| `GET` | `/api/v1/admin/update/changelog` | signed in | — |
| `GET` | `/api/v1/admin/update/check` | signed in | — |
| `GET` | `/api/v1/admin/update/progress` | signed in | — |
| `GET` | `/api/v1/admin/update/rustdesk` | signed in | — |
| `POST` | `/api/v1/admin/update/rustdesk` | signed in | — |
| `GET` | `/api/v1/admin/update/rustdesk-server` | signed in | — |
| `POST` | `/api/v1/admin/update/rustdesk-server` | signed in | — |
| `POST` | `/api/v1/admin/update/rustdesk/:endpointId/cancel` | signed in | — |
| `GET` | `/api/v1/admin/update/version` | signed in | — |
| `GET` | `/api/v1/admin/update/versions` | signed in | — |

## Update trust adminupdatetrust

`apps/api/src/update-trust/update-trust.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/admin/update-trust` | signed in | — |
| `PUT` | `/api/v1/admin/update-trust/mode` | signed in | — |
| `GET` | `/api/v1/admin/update-trust/standard-agents` | signed in | — |

## Update trust publicupdates

`apps/api/src/update-trust/update-trust.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/public/updates/metadata/:file` | public | — |
| `GET` | `/api/v1/public/updates/posix/:file` | public | — |
| `GET` | `/api/v1/public/updates/targets/*path` | public | — |

## Update uninstall

`apps/api/src/update-uninstall/update-uninstall.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/update-uninstall` | signed in | `COMPUTERS_VIEW` |
| `POST` | `/api/v1/endpoints/:id/update-uninstall` | signed in, throttled | `COMPUTERS_VIEW` |

## Users

`apps/api/src/users/users.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/users` | signed in | `USERS_VIEW` |
| `PATCH` | `/api/v1/users/:userId` | signed in | `USERS_MANAGE` |
| `DELETE` | `/api/v1/users/:userId` | signed in | `USERS_MANAGE` |
| `PATCH` | `/api/v1/users/:userId/activate` | signed in | `USERS_MANAGE` |
| `PATCH` | `/api/v1/users/:userId/business` | signed in | `USERS_MANAGE` |
| `PATCH` | `/api/v1/users/:userId/capabilities` | signed in | `USERS_MANAGE` |
| `PATCH` | `/api/v1/users/:userId/level` | signed in | `USERS_MANAGE` |
| `POST` | `/api/v1/users/:userId/mfa/reset` | signed in | `USERS_MANAGE` |
| `PATCH` | `/api/v1/users/:userId/platform-admin` | signed in | — |
| `POST` | `/api/v1/users/:userId/reset-password` | signed in | `USERS_MANAGE` |
| `PATCH` | `/api/v1/users/:userId/suspend` | signed in | `USERS_MANAGE` |
| `GET` | `/api/v1/users/find` | signed in | — |
| `GET` | `/api/v1/users/me/mfa-status` | signed in | — |
| `GET` | `/api/v1/users/platform-admins` | signed in | — |

## Vuln apps endpointsidsecurityvulnerabilitiesthirdparty

`apps/api/src/security-center/vuln-apps.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/security-vulnerabilities/third-party` | signed in | `COMPUTERS_VIEW` |

## Vuln apps securitycompliancethirdpartyvulnerabilities

`apps/api/src/security-center/vuln-apps.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/security/compliance/third-party-vulnerabilities` | signed in | `SECURITY_VIEW` |
| `GET` | `/api/v1/security/compliance/third-party-vulnerabilities/devices/export` | signed in, throttled | `SECURITY_VIEW` |
| `GET` | `/api/v1/security/compliance/third-party-vulnerabilities/export` | signed in, throttled | `SECURITY_VIEW` |

## Vuln exceptions

`apps/api/src/security-center/vuln-exceptions.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/security/vulnerability-exceptions` | signed in | `SECURITY_VIEW` |
| `POST` | `/api/v1/security/vulnerability-exceptions` | signed in, throttled | `SECURITY_CONFIGURE` |
| `POST` | `/api/v1/security/vulnerability-exceptions/:id/revoke` | signed in, throttled | `SECURITY_CONFIGURE` |

## Warranty endpointsidwarranty

`apps/api/src/warranty/warranty.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/endpoints/:id/warranty` | signed in | `COMPUTERS_VIEW` |
| `PUT` | `/api/v1/endpoints/:id/warranty` | signed in, throttled | `COMPUTERS_EDIT` |
| `POST` | `/api/v1/endpoints/:id/warranty/lookup` | signed in, throttled | `COMPUTERS_EDIT` |

## Warranty warrantysettings

`apps/api/src/warranty/warranty.controller.ts`

| Method | Path | Access | Capability |
|---|---|---|---|
| `GET` | `/api/v1/warranty/settings` | Platform Admin | — |
| `PUT` | `/api/v1/warranty/settings/:vendor` | Platform Admin, throttled | — |

