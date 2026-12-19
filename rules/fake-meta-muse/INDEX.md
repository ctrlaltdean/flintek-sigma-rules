Fake Meta Muse - iOS App Store Session Hijack Campaign
Last updated: 2026-12-19

This folder's rules detect the shared phishing/session-hijack backend used by
fake iOS apps impersonating Meta's Muse AI agent (and, in a prior/related wave,
Meta Ads Manager / Business Suite). The apps pass App Store review as harmless
tools, then a remote config flag flips them into a fake-but-functionally-real
Facebook login that steals the authenticated session post-2FA.

## dns_queries.yml

Network indicator (DNS query, exact match only):
- support-url.fly.dev

## proxy_requests.yml

Network indicator (HTTP Host header / TLS SNI, exact match only):
- support-url.fly.dev

## Non-network application identifiers (iOS App Store bundle IDs)

These are iOS App Store bundle identifiers, NOT network indicators. They are
not hunt-able in DNS/proxy/firewall logs; use them for MDM/EMM app-inventory
checks or App Store listing monitoring instead.

Verified by direct packet capture (husseinsaleh.com) calling support-url.fly.dev
with their own per-app token:
- com.elinorfairmont.museagentchatads  (Muse Agent - Advertisers, App Store ID 6847224885)
- com.dragon.agenprofit                (Agen AI - Profit Tracker, App Store ID 6847704125)

Attributed to the same backend via the researcher's live tracker grouping
(secondary confidence, not individually re-confirmed in the article's packet
capture excerpts):
- com.businesspopup.pilot              (Business Manager Pilot AI, App Store ID 6846834418)
- com.muse.companion                   (Muse: AI Agent - AI Assistant, App Store ID 6845205537)
- com.nine.mice.assistant              (Muse Ai Prompt Helper: Agent, App Store ID 6835834389)

Additional bundle IDs on the same December 2026 tracker wave, also stated by
the tracker to mostly call support-url.fly.dev:
- com.adsmanagerfunnel.studio          (Campaigns AI Ads Studio Suite, App Store ID 6846499178)
- com.adsgreativerot.ationaI            (Business Ads Creative AI, App Store ID 6847263470)
- com.dragon.stockflowdesk             (Agen AI - Stock Manager, App Store ID 6847204962)
- com.rentaldesk.business              (Campaign Ads Manager AI, App Store ID 6846212037)
- com.plus.ads                         (Ads Suite Manage, App Store ID 6772144632)
- cachicam.dimadipen.manchotuke        (Ads Manager Metrics, App Store ID 6845093997)

Explicitly NOT part of this campaign (tracker's stated exception - an
unrelated Apple-Pay subscription scam, not the session-hijack login kit):
- com.ai.psychic.app                   (Muse Ai Prompt Helper: AI Chat, App Store ID 6751411493)

## Caveat - do not use

Fly.io edge IPs 66.241.125.189 and 2a09:8280:1::1e3:78bb:0, reported by
husseinsaleh.com as the IPs the backend answered from, are Fly.io's own
shared anycast/edge infrastructure serving many unrelated customers. They are
deliberately excluded from these rules and must not be used as network IOCs -
blocking them would collaterally block legitimate Fly.io traffic. Only the
hostname support-url.fly.dev is attacker-specific.

## Sources

- https://husseinsaleh.com/2026/12/17/fake-meta-muse-ai-apps-steal-facebook-accounts/
- https://husseinsaleh.com/fake-meta-apps-tracker/
- https://thehackernews.com/2026/12/five-fake-meta-muse-apps-on-apples-app.html
- https://cyber.hendryadrian.com/article/22200/researcher-says-five-fake-meta-muse-apps-stole-facebook-sessions-despite-2fa
