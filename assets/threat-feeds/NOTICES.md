# Bundled threat-intelligence feed snapshots

Snapshot date: 2026-12-08 UTC. These compressed snapshots exist only so a new
installation has offline starter data. Space Net Monitor refreshes the upstream
URLs after startup and replaces each source independently. Local connection data
is never uploaded to these providers.

| Feed | Upstream | License / terms |
| --- | --- | --- |
| abuse.ch Feodo Tracker botnet C2 IPs | https://feodotracker.abuse.ch/downloads/ipblocklist.txt | CC0 according to the abuse.ch Terms of Use, section 3.4 |
| Spamhaus DROP IPv4 | https://www.spamhaus.org/drop/drop.txt | Free for commercial and non-commercial use; credit The Spamhaus Project and retain the date/copyright text in the data |
| Spamhaus DROP IPv6 | https://www.spamhaus.org/drop/dropv6.txt | Free for commercial and non-commercial use; credit The Spamhaus Project and retain the date/copyright text in the data |
| IPsum consensus IPs, level 4+ | https://raw.githubusercontent.com/stamparm/ipsum/master/levels/4.txt | The Unlicense / public domain |
| phishunt active phishing feed | https://phishunt.io/feed.txt | CC0 1.0 |
| TweetFeed community IOC domains | https://api.tweetfeed.live/v1/blocklist/domains.txt | CC0; community-reported indicators are best used as watchlist/enrichment signals |
| TweetFeed community IOC IPs | https://api.tweetfeed.live/v1/blocklist/ips.txt | CC0; community-reported indicators are best used as watchlist/enrichment signals |

OpenPhish (https://openphish.com/feed.txt) remains available as a refresh-only
recommended feed but is deliberately not bundled: its community-feed terms are
limited to personal/academic/independent use and do not grant redistribution
rights for an embedded snapshot.

Feeds are best-effort suspicion/reputation data, not proof that an endpoint is
currently malicious. False positives and stale entries are possible.
