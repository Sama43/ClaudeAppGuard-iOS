import Foundation

/// Generates sing-box 1.14.4 TUN + IPv4-only FakeIP configs for iOS NEPacketTunnelProvider.
///
/// Addressing (strictly disjoint so FakeIP NEVER collides with TUN or DNS!):
/// - TUN IPv4: 172.19.0.1/30 (DNS: 172.19.0.2)
/// - TUN IPv6: fdfe:dcba:9876::1/126 (captured ONLY so sing-box rejects all IPv6 packets — zero bypass)
/// - FakeIP pool: 198.18.0.0/15 (IPv4 only, persisted in cache.db)
///
/// End-to-end IPv6 prevention & zero direct-connect leak:
/// - Every AAAA DNS query gets an empty NOERROR answer (global & split modes) + dns.strategy = ipv4_only.
/// - Every IPv6 packet entering TUN is immediately rejected (TCP RST / ICMPv6 unreachable) so nothing leaks over 5G IPv6.
/// - Protected Claude/Auth domains use IPv4-only FakeIP (198.18.0.0/15) so even SNI-less, non-80/443, ECH, or
///   post-restart traffic can NEVER fall through to direct.
/// - Before dialing the proxy outbound, both protected traffic (dns_remote) and watchdog probes (dns_probe)
///   resolve domains to IPv4 literals (strategy: ipv4_only), forcing dual-stack proxies to egress strictly over IPv4.
enum TunnelSingBoxConfigGenerator {

    static let claudeDomainSuffixes: [String] = [
        // Official Claude & Claude Duet (iOS com.anthropic.aibo / duet.claude.ai / claude.ai/duet)
        "claude.ai",
        "anthropic.com",
        "anthropic.ai",
        "anthropic.dev",
        "anthropicusercontent.com",
        "claude.com",
        "claude.site",
        "claudecode.com",
        "claudeduet.com",
        "claudeduet.ai",
        "claude.gg",
        "claude-assets.com",
        "claudeusercontent.com",
        "claudemcpclient.com",
        // Voice mode & real-time audio/streaming
        "livekit.cloud",
        "livekit.io",
        "elevenlabs.io",
        // Cloudflare / bot protection
        "cloudflare.com",
        "cloudflare-ech.com",
        "challenges.cloudflare.com",
        "cloudflareinsights.com",
        "arkoselabs.com",
        "hcaptcha.com",
        // Feature flags, telemetry, billing & auth
        "statsig.com",
        "statsigapi.net",
        "statsigcdn.com",
        "featuregates.org",
        "featureassets.org",
        "prodregistryv2.org",
        "intercom.io",
        "intercomcdn.com",
        "sentry.io",
        "datadoghq.com",
        "segment.io",
        "segment.com",
        "launchdarkly.com",
        "stripe.com",
        "stripe.network",
        "revenuecat.com",
        "stytch.com",
        "auth0.com",
        "workos.com"
    ]

    /// Anthropic AS399358 IP ranges so even pre-VPN cached DNS or SNI-less traffic never goes direct.
    static let anthropicIpv4Cidrs: [String] = [
        "160.79.104.0/21"
    ]
    static let anthropicIpv6Cidrs: [String] = [
        "2607:6bc0::/48"
    ]
    static let anthropicIpCidrs: [String] = anthropicIpv4Cidrs + anthropicIpv6Cidrs

    static let authHelperDomainSuffixes: [String] = [
        "accounts.google.com",
        "oauth2.googleapis.com",
        "apis.google.com",
        "googleapis.com",
        "gstatic.com",
        "googleusercontent.com",
        "google.com",
        "accounts.youtube.com",
        "youtube.com",
        "ytimg.com",
        "ggpht.com",
        "recaptcha.net",
        "pki.goog",
        "g.co",
        "goo.gl",
        "withgoogle.com",
        "gvt1.com",
        "gvt2.com",
        "google-analytics.com",
        "googletagmanager.com",
        "firebaseapp.com",
        "firebaseio.com",
        "web.app",
        "appleid.apple.com",
        "idmsa.apple.com",
        "appleid.cdn-apple.com"
    ]

    /// Generates a non-TUN probe-only config for isolated single-node speed testing in main app.
    static func generateStandaloneProbe(node: ProxyNode, corePort: Int) throws -> String {
        var proxyOutbound = try decodeOutbound(node)
        proxyOutbound["tag"] = "proxy"
        proxyOutbound.removeValue(forKey: "domain_strategy")
        proxyOutbound["domain_resolver"] = [
            "server": "dns_bootstrap",
            "strategy": "ipv4_only"
        ]

        let root: [String: Any] = [
            "log": ["level": "info", "timestamp": false],
            "dns": [
                "servers": [
                    ["tag": "dns_remote", "type": "https", "server": "1.1.1.1", "server_port": 443, "path": "/dns-query", "detour": "proxy"],
                    ["tag": "dns_bootstrap", "type": "udp", "server": "223.5.5.5", "server_port": 53]
                ],
                "final": "dns_remote",
                "strategy": "ipv4_only"
            ],
            "inbounds": [
                ["type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": corePort]
            ],
            "outbounds": [proxyOutbound],
            "route": [
                "rules": [
                    // Resolve hostnames to IPv4 literals through the node so standalone speed tests ALWAYS egress over IPv4.
                    ["inbound": ["mixed-in"], "action": "resolve", "server": "dns_remote", "strategy": "ipv4_only"],
                    ["inbound": ["mixed-in"], "outbound": "proxy"]
                ],
                "final": "proxy",
                "default_domain_resolver": "dns_bootstrap"
            ]
        ]
        return try encodeJson(root)
    }

    /// Generates the iOS PacketTunnel sing-box 1.14.4 config (either Blackhole Kill-Switch or Protected mode).
    static func generateTunnelConfig(
        node: ProxyNode,
        probePort: Int,
        settings: VpnGuardSettings,
        cacheURL: URL,
        proxyTag: String
    ) throws -> String {
        var proxyOutbound = try decodeOutbound(node)
        proxyOutbound["tag"] = proxyTag
        proxyOutbound.removeValue(forKey: "domain_strategy")
        proxyOutbound["domain_resolver"] = [
            "server": "dns_local",
            "strategy": "ipv4_only"
        ]

        let targetDomains = settings.includeAuthHelperDomains
            ? (claudeDomainSuffixes + authHelperDomainSuffixes)
            : claudeDomainSuffixes

        // DNS servers:
        // - dns_remote: 1.1.1.1 DoH over fail-closed guard (zero local ISP DNS leak; blocked when sealed)
        // - dns_probe: 1.1.1.1 DoH over proxyTag so Exit IP Watchdog resolves hostnames to IPv4 even while guard is sealed
        // - dns_local: fast domestic DNS (IPv4-only via dns.strategy) for non-Claude apps in split mode
        // - dns_fakeip: IPv4-only 198.18.0.0/15 pool persisted in cache.db so Claude traffic NEVER leaks direct
        let dnsServers: [[String: Any]] = [
            [
                "tag": "dns_remote",
                "type": "https",
                "server": "1.1.1.1",
                "server_port": 443,
                "path": "/dns-query",
                "detour": "guard"
            ],
            [
                "tag": "dns_probe",
                "type": "https",
                "server": "1.1.1.1",
                "server_port": 443,
                "path": "/dns-query",
                "detour": proxyTag
            ],
            [
                "tag": "dns_local",
                "type": "udp",
                "server": "223.5.5.5",
                "server_port": 53
            ],
            [
                "tag": "dns_fakeip",
                "type": "fakeip",
                "inet4_range": "198.18.0.0/15"
            ]
        ]

        var dnsRules: [[String: Any]] = []
        if settings.globalMode {
            // Suppress AAAA + HTTPS/SVCB globally: disables IPv6 and prevents ECH/ipv4hint/ipv6hint/QUIC bypass.
            dnsRules.append([
                "query_type": ["AAAA", "HTTPS", "SVCB"],
                "action": "predefined",
                "rcode": "NOERROR"
            ])
            dnsRules.append([
                "query_type": ["A"],
                "server": "dns_fakeip"
            ])
        } else {
            // IPv6 disabled end-to-end: answer ALL AAAA queries empty so NO app (and never Claude/Cloudflare/SDKs)
            // receives IPv6 addresses or triggers direct IPv6 leaks on 5G cellular.
            dnsRules.append([
                "query_type": ["AAAA"],
                "action": "predefined",
                "rcode": "NOERROR"
            ])
            // Suppress HTTPS/SVCB for Claude/Auth domains so iOS NSURLSession cannot bypass via ipv6hint/ipv4hint/ECH/h3.
            dnsRules.append([
                "domain_suffix": targetDomains,
                "query_type": ["HTTPS", "SVCB"],
                "action": "predefined",
                "rcode": "NOERROR"
            ])
            // Claude/Auth A queries use IPv4-only FakeIP (zero local ISP DNS leak, guaranteed fail-closed even after restarts).
            dnsRules.append([
                "domain_suffix": targetDomains,
                "query_type": ["A"],
                "server": "dns_fakeip"
            ])
            // Any non-A record queries for Claude/Auth go strictly via remote 1.1.1.1 DoH over guard.
            dnsRules.append([
                "domain_suffix": targetDomains,
                "server": "dns_remote"
            ])
        }

        var routeRules: [[String: Any]] = [
            // Hijack DNS port 53 immediately before sniff so DNS queries never wait on protocol sniffing.
            ["port": [53], "action": "hijack-dns"],
            // IPv6 disabled end-to-end: immediately reject EVERY IPv6 packet entering TUN (TCP RST / ICMPv6 unreachable)
            // so zero IPv6 traffic can ever leak direct over Chinese 5G IPv6 or bypass split rules.
            ["inbound": ["tun-in"], "ip_version": 6, "action": "reject"],
            // Sniff HTTP/HTTPS/QUIC ports (80/443) with full 300ms budget so pre-VPN cached IPs & OAuth/Claude TLS SNI
            // are always caught, while non-web domestic ports bypass sniff completely.
            ["port": [80, 443], "action": "sniff", "timeout": "300ms"],
            ["protocol": "dns", "action": "hijack-dns"],
            // Local probe inbound: resolve any hostname to IPv4 via dns_probe BEFORE dialing proxyTag so dual-stack
            // proxies (e.g. HiNet) ALWAYS exit over IPv4 and never flip to IPv6 during Exit IP Watchdog probes.
            ["inbound": ["mixed-in"], "action": "resolve", "server": "dns_probe", "strategy": "ipv4_only"],
            ["inbound": ["mixed-in"], "outbound": proxyTag]
        ]

        let routeFinal: String
        if settings.globalMode {
            // Global mode: reject UDP 443 QUIC and resolve every domain to an IPv4 literal over guard before dialing.
            routeRules.append(["network": "udp", "port": [443], "action": "reject"])
            routeRules.append(["action": "resolve", "server": "dns_remote", "strategy": "ipv4_only"])
            routeFinal = "guard"
        } else {
            let guardIpv4Cidrs = ["198.18.0.0/15"] + anthropicIpv4Cidrs
            // Split mode: reject UDP 443 QUIC for Claude/Auth/FakeIP/Anthropic so TLS falls back cleanly to TCP.
            routeRules.append(["network": "udp", "port": [443], "domain_suffix": targetDomains, "action": "reject"])
            routeRules.append(["network": "udp", "port": [443], "ip_cidr": guardIpv4Cidrs, "action": "reject"])
            // Resolve Claude/Auth domains to real IPv4 literals via 1.1.1.1 DoH over guard BEFORE handing to proxyTag,
            // forcing dual-stack remote proxies to egress strictly over IPv4.
            routeRules.append(["domain_suffix": targetDomains, "action": "resolve", "server": "dns_remote", "strategy": "ipv4_only"])
            // Route all Claude/Auth domains, FakeIP range, and Anthropic IPv4 ranges strictly through fail-closed guard.
            routeRules.append(["domain_suffix": targetDomains, "outbound": "guard"])
            routeRules.append(["ip_cidr": guardIpv4Cidrs, "outbound": "guard"])
            routeFinal = "direct"
        }

        let dnsConfig: [String: Any] = [
            "servers": dnsServers,
            "rules": dnsRules,
            "final": settings.globalMode ? "dns_remote" : "dns_local",
            "strategy": "ipv4_only"
        ]

        let root: [String: Any] = [
            "experimental": ["cache_file": ["enabled": true, "path": cacheURL.path, "store_fakeip": true]],
            "log": ["level": "info", "timestamp": false],
            "dns": dnsConfig,
            "inbounds": [
                [
                    "type": "tun",
                    "tag": "tun-in",
                    "interface_name": "utun0",
                    "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                    "mtu": 4064,
                    "auto_route": false,
                    "stack": "gvisor"
                ],
                [
                    "type": "mixed",
                    "tag": "mixed-in",
                    "listen": "127.0.0.1",
                    "listen_port": probePort
                ]
            ],
            "outbounds": [
                proxyOutbound,
                ["type": "block", "tag": "sealed"],
                ["type": "selector", "tag": "guard", "outbounds": ["sealed", proxyTag],
                 "default": "sealed", "interrupt_exist_connections": true],
                ["type": "direct", "tag": "direct"]
            ],
            "route": [
                "rules": routeRules,
                "final": routeFinal,
                "default_domain_resolver": "dns_local"
            ]
        ]

        return try encodeJson(root)
    }

    private static func decodeOutbound(_ node: ProxyNode) throws -> [String: Any] {
        guard let data = node.singBoxOutboundJson.data(using: .utf8),
              let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw NSError(domain: "TunnelConfig", code: 1, userInfo: [NSLocalizedDescriptionKey: "节点 outbound JSON 无效"])
        }
        return obj
    }

    private static func encodeJson(_ root: [String: Any]) throws -> String {
        let data = try JSONSerialization.data(withJSONObject: root)
        return String(data: data, encoding: .utf8) ?? "{}"
    }
}
