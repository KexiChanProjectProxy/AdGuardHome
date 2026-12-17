# DNS routing

DNS routing selects the upstream servers for each request with rules in the style of the [sing-box DNS rules][sing-box-dns-rule].
It's configured in the `dns.routing` object of `AdGuardHome.yaml` and has no web interface.
When `enabled` is `true`, it replaces `upstream_dns` and `upstream_dns_file`, which are ignored.

```yaml
dns:
  routing:
    enabled: true
    geosite: /opt/AdGuardHome/GeoSite.dat
    geoip: /opt/AdGuardHome/geoip.metadb
    upstream_groups:
      - tag: direct
        upstreams:
          - 223.5.5.5
          - 119.29.29.29
      - tag: proxy
        upstreams_file: /opt/AdGuardHome/proxy.upstream
      - tag: lan
        upstreams: [192.168.1.1]
    rule_sets:
      - tag: geosite-cn
        type: remote
        url: https://example.com/rule-set/geosite-cn.srs
        update_interval: 24h
      - tag: my-domains
        type: local
        path: /opt/AdGuardHome/my-domains.json
      - tag: ads
        type: inline
        rules:
          - domain_keyword: [doubleclick]
    rules:
      - rule_set: ads
        action: reject
      - domain_suffix: [lan, home.arpa]
        upstream: lan
      - rule_set: [geosite-cn, my-domains]
        upstream: direct
      - geosite: [cn, apple@cn]
        upstream: direct
      - type: logical
        mode: and
        rules:
          - source_geoip: cn
          - query_type: [A, AAAA]
        upstream: direct
    final: proxy
```

## Matching

The rules are matched from top to bottom, and the first matching rule decides what happens to the request.
If no rule matches, the request goes to the `final` upstream group.

The request is matched before it's sent upstream, so the rules can't match the addresses in the response.
`ip_cidr` isn't allowed in the rules, and in the rule sets it's only used as described for `rule_set_ip_cidr_match_source`.

A client with its own upstreams in the client settings uses them instead of the routing.
The internal requests of AdGuard Home itself, such as the ones for updating the filter lists, use the `final` group.

## Upstream groups

Each group has a unique `tag` and its upstream servers in `upstreams`, `upstreams_file`, or both, in the same format as `upstream_dns`.
The `[/domain/]upstream` syntax works within a group, but every group must have at least one upstream without a domain.
All groups use `dns.upstream_mode`, `dns.bootstrap_dns`, and `dns.fallback_dns`.

All groups share the general DNS cache.
A cached response is used for the same question regardless of the group the request is routed to.
If the rules route the same domain to different groups depending on the client, one client can get the cached response from another client's group.

The proactive cache refresh routes the refreshed requests again with the client address unknown, so the rules matching the client don't match there.

## Rules

A default rule has the following items.
The list items can also be written as a single value.

| item | matches |
|---|---|
| `domain` | the full domain name |
| `domain_suffix` | the domain and its subdomains, or only the subdomains if the suffix starts with a dot |
| `domain_keyword` | a substring of the domain name |
| `domain_regex` | a Go regular expression for the domain name |
| `adguard_domain` | AdGuard-style domain rules such as `\|\|example.org^` |
| `geosite` | a GeoSite list in the mihomo format: `cn`, `category-ads-all@ads`, `!cn` |
| `source_ip_cidr` | the client address |
| `source_ip_is_private` | non-public client addresses |
| `source_geoip` | the country of the client address: `cn`, `!cn` |
| `query_type` | the query type, by name such as `AAAA` or by number |
| `network` | the transport of the request: `udp` (plain UDP, DoQ) or `tcp` (plain TCP, DoT, DoH) |
| `rule_set` | the rules of the rule sets with these tags |
| `rule_set_ip_cidr_match_source` | makes `ip_cidr` in the rule sets match the client address |
| `invert` | inverts the result |

As in sing-box, the items are combined like this:

```
(domain || domain_suffix || domain_keyword || domain_regex || adguard_domain || geosite) &&
(source_ip_cidr || source_ip_is_private || source_geoip) &&
query_type && network && rule_set
```

A rule set with a single default rule is merged into the rule that refers to it, so its domain items are combined with the rule's own domain items with OR, and its source items with the rule's source items.
A rule set with several rules matches if any of its rules matches.
A remote rule set that hasn't been downloaded yet matches nothing.

A logical rule has `type: logical`, `mode: and` or `mode: or`, and `rules`, which are rules without actions.

The action of a top-level rule is either `route`, the default, which sends the request to the group in `upstream`, or `reject`, which responds with `REFUSED`.

## Rule sets

| type | source |
|---|---|
| `inline` | the `rules` in the configuration, with the default rule items above except the rule set and geo ones |
| `local` | the file at `path` |
| `remote` | the file at `url`, downloaded through AdGuard Home's own HTTP client and updated every `update_interval` (24h by default) |

The `format` of a file is `binary` for the sing-box `.srs` files, up to version 5, or `source` for the sing-box JSON ones.
If it's not set, it's taken from the `.srs` or `.json` extension of the path or of the URL path.

The rule set items that a DNS server can't match, such as `process_name`, `port`, or `wifi_ssid`, never match, so the rules containing them never match unless inverted.

A remote rule set is saved to `data/dnsroute/` in the working directory.
On start, the saved copy is used and downloaded again only if it's older than `update_interval`.
A failed download is retried in 5 minutes, or in up to 30 minutes if a copy is already loaded.

## Geo databases

`geosite` is the path to a `GeoSite.dat` file in the v2ray format, as used by mihomo.
A list name can have attributes, such as `category-ads-all@ads`, matching only the domains with all of them, and a `!` prefix to negate the match.

`geoip` is the path to a `GeoIP.dat` file in the v2ray format, or to an MMDB file of the MaxMind GeoIP2 or GeoLite2 Country, `sing-geoip`, or `Meta-geoip0` (mihomo's `geoip.metadb`) type.
It's only used for `source_geoip`.

The geo databases are read on start and when the DNS settings change; they aren't updated automatically.

[sing-box-dns-rule]: https://sing-box.sagernet.org/configuration/dns/rule/
