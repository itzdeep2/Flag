# FLAG — Staff Operations System

A staff-only backend for the FLAG Hack Club CTF event. The original FLAG landing page is preserved. The two new dashboards are **reviewer** and **admin**. There is deliberately **no hacker-facing account/submission system yet**; admins can manually add test hacker profiles, projects and purchase records until that is designed.

This is a standalone Cloudflare Worker with D1. It does **not** run Cloudflare Pages Functions or use an admin password.

## What's included

| Area | Reviewer | Admin |
| --- | --- | --- |
| Hack Club Auth login | Yes | Yes |
| Review queue and claim (30-min expiry) | Yes | Yes |
| Project details, links, reasoned decisions | Yes | Yes |
| Flag project for fraud squad | Yes | Yes |
| Resolve fraud-review cases | No | Yes |
| See own review history and review-a-thon leaderboard | Yes | Yes |
| See all staff decisions | No | Yes |
| Roll back most recent decision and reverse associated coin grant | No | Yes |
| Search hackers and view project/coin/purchase history | No | Yes |
| Manual coin additions/removals (audited) | No | Yes |
| Create/manage shop products and inventory | No | Yes |
| Record purchases, fulfill orders, cancel and refund | No | Yes |
| Grant/revoke staff access and start/stop review-a-thons | No | Yes |
| Audit log | No | Yes |

**Note:** the reviewer dashboard was designed separately from Terra. Only high-level workflow concepts (queue, claim, decision, stats, leaderboard) were used. No Terra assets or private API records are included.

## Setup (Cloudflare Workers + D1)

Read [HACKCLUB_AUTH_SETUP.md](HACKCLUB_AUTH_SETUP.md) for the exact app configuration and deployment steps. The new callback is `/auth/hackclub/callback`. Existing databases must apply migration `0002_hackclub_auth.sql` before the new Worker is deployed. Do not delete the database or rerun the first migration manually.

## Staff permissions

- Bootstrap your own admin with `ADMIN_EMAILS` or `ADMIN_SLACK_IDS` in runtime configuration. No credentials are included in this ZIP.
- Staff Access lets an admin grant, change and disable access by verified email or Slack member ID. If both identifiers match enabled grants, an admin grant takes precedence. Disable both grants if both were assigned and you want to revoke access entirely. Bootstrap grants must be edited in Cloudflare settings.
- `/admin`: admins only. `/reviewer`: reviewers and admins. Signed-in non-staff and reviewers trying to access admin pages return to `/`. Anonymous staff-page visitors first go through Hack Club Auth.
- Unauthenticated/unauthorized API calls receive 401/403. The server checks the live local grants on every protected request. Identity claims are refreshed at login; sessions last eight hours and old sessions are invalidated on new sign-in. Provider tokens are not retained.
- Existing Slack-ID grants are carried forward by migration, but all old Slack sessions are invalidated. Existing projects, orders, ledger entries and review history are preserved. Reviewers must sign in with Hack Club Auth before their staff profile is active again.
- The normal-user dashboard is not implemented. Ordinary signed-in users land on the public homepage.

## 6. Current workflow

1. **Admin → Hackers:** create a temporary hacker record, as the hacker-facing login isn't designed yet.
2. **Admin → Projects:** create a project and associate it with a hacker. Status begins as `in_review`.
3. **Reviewer → Review Queue:** claim a project, inspect links, decide `approved`, `needs_changes`, `rejected`, or `fraud_review`. The reviewer must leave a note. Approved projects award the configured amount of coins.
4. **Admin → Projects / Staff Decisions:** see all statuses and decisions, resolve fraud, or roll back the latest decision. Coin grants associated with the rolled-back decision are reversed in the ledger, **not deleted**.
5. **Admin → Hackers:** search a hacker and see all their projects, order history and every coin source. You may manually credit/debit with a recorded reason.
6. **Admin → Shop Inventory:** create or edit products, prices and quantities.
7. **Admin → Fulfillment:** enter a purchase for testing/admin use, see what was bought, mark fulfilled, or cancel and refund it. There is **no checkout for users yet**.
8. **Admin → Review-a-thon:** start a dated competition, then reviewers can see their rankings.

### Important limitations

- The hacker-facing registration, submission form, and public shop are **not built**; don't publish a checkout URL for hackers yet.
- No shipping-address collection or shipping label integration. Fulfillment notes are operational comments, not a place to store sensitive personal address data.
- No automated GitHub repo analysis, Hackatime proof, fraud scoring, or private Slack bot messaging. The reviewer uses project links and notes entered by staff.
- The default `REVIEW_COINS=20` is an example policy; choose the event's actual reward rules before accepting real submissions.
- For higher-volume production usage, consider request idempotency keys, rate limits, extra transaction guarantees for coin transfers, admin MFA/access restrictions, backup policy and additional audit verification.

## 7. Tests

```bash
node tests/smoke.mjs
```

Uses Node.js 22+ built-in `node:sqlite`; no npm packages needed for this smoke test. It checks roles, claim, approval, rollback, coin balances, shop orders and fulfillment.

## Repository structure

```text
Flag/
├── public/
│   ├── index.html              # Original landing page
│   ├── assets/
│   ├── script.js
│   ├── style.css
│   └── staff/
│       ├── login.html
│       ├── ui.css
│       ├── app.js
│       ├── reviewer/index.html
│       └── admin/index.html
├── migrations/0001_init.sql
├── tests/smoke.mjs
├── worker.js
├── wrangler.jsonc
└── README.md
```

This is an **independent original implementation** for FLAG, using ideas learned from public Stardance source structure and the user's own Terra reference. No Stardance source files or private Terra records were copied.
