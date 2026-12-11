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
        "claude.dev",
        "claude.site",
        "clau.de",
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
        // Anti-fraud / risk scoring (Sift Science — MUST NEVER direct-connect from CN!)
        "siftscience.com",
        "sift.com",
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
        "datadoghq.eu",
        "ddog-gov.com",
        "browser-intake-datadoghq.com",
        "browser-intake-us3-datadoghq.com",
        "browser-intake-us5-datadoghq.com",
        "browser-intake-ap1-datadoghq.com",
        "browser-intake-ap2-datadoghq.com",
        "browser-intake-datadoghq.eu",
        "browser-intake-ddog-gov.com",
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
    /// Google Cloud (AS396982 / GOOGL-2) IPv4 blocks used by Anthropic / Claude Duet raw-IP WebRTC STUN/TURN
    /// voice servers (e.g. 34.186.249.240:3478 & :443) and GCP telemetry/fraud endpoints.
    /// Zero Chinese domestic apps host on these GCP ranges, so split-mode domestic traffic stays unaffected.
    static let claudeGcpVoiceIpv4Cidrs: [String] = [
        "34.0.0.0/9",
        "34.128.0.0/10",
        "35.184.0.0/13",
        "35.192.0.0/12",
        "35.208.0.0/12",
        "35.224.0.0/12",
        "35.240.0.0/13"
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
    static func generateStandaloneProbe(node: ProxyNode, frontNode: ProxyNode? = nil, corePort: Int) throws -> String {
        let chain = try buildOutboundChain(
            landing: node,
            frontNode: frontNode,
            landingTag: "proxy",
            bootstrapDnsTag: "dns_bootstrap"
        )
        var outbounds: [[String: Any]] = [chain.landing]
        if let front = chain.front {
            outbounds.append(front)
        }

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
            "outbounds": outbounds,
            "route": [
                "rules": [
                    // Resolve hostnames to IPv4 literals through the landing node so standalone speed tests ALWAYS egress over IPv4.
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
        frontNode: ProxyNode? = nil,
        probePort: Int,
        settings: VpnGuardSettings,
        cacheURL: URL,
        proxyTag: String
    ) throws -> String {
        let chain = try buildOutboundChain(
            landing: node,
            frontNode: frontNode,
            landingTag: proxyTag,
            bootstrapDnsTag: "dns_local"
        )
        let proxyOutbound = chain.landing
        let frontOutbound = chain.front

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
            let guardIpv4Cidrs = ["198.18.0.0/15"] + anthropicIpv4Cidrs + claudeGcpVoiceIpv4Cidrs
            // Split mode: reject UDP 443 QUIC for Claude/Auth/FakeIP/Anthropic/GCP so TLS/TURN falls back cleanly to TCP.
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

        // CRITICAL ANTI-LEAK INVARIANT:
        // `guard` selector ONLY contains ["sealed", proxyTag (landing)] — `frontOutbound` is NEVER in `guard`,
        // NEVER in `route.rules`, and NEVER in `route.final`. If front cannot reach landing, connections fail closed
        // and NEVER fall back to exiting via the front node!
        var outbounds: [[String: Any]] = [proxyOutbound]
        if let frontOutbound {
            outbounds.append(frontOutbound)
        }
        outbounds.append(["type": "block", "tag": "sealed"])
        outbounds.append([
            "type": "selector",
            "tag": "guard",
            "outbounds": ["sealed", proxyTag],
            "default": "sealed",
            "interrupt_exist_connections": true
        ])
        outbounds.append(["type": "direct", "tag": "direct"])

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
            "outbounds": outbounds,
            "route": [
                "rules": routeRules,
                "final": routeFinal,
                "default_domain_resolver": "dns_local"
            ]
        ]

        return try encodeJson(root)
    }

    private static func buildOutboundChain(
        landing: ProxyNode,
        frontNode: ProxyNode?,
        landingTag: String,
        bootstrapDnsTag: String
    ) throws -> (landing: [String: Any], front: [String: Any]?) {
        if let requiredFrontId = landing.frontProxyNodeId {
            guard let resolvedFront = frontNode, resolvedFront.id == requiredFrontId else {
                throw NSError(domain: "TunnelConfig", code: 2, userInfo: [
                    NSLocalizedDescriptionKey: "已绑定前置代理缺失或已删除，已拒绝直连落地节点（零泄露保护）"
                ])
            }
        }

        var landingOutbound = try decodeOutbound(landing)
        landingOutbound["tag"] = landingTag
        landingOutbound.removeValue(forKey: "domain_strategy")

        guard let front = frontNode else {
            landingOutbound.removeValue(forKey: "detour")
            landingOutbound["domain_resolver"] = [
                "server": bootstrapDnsTag,
                "strategy": "ipv4_only"
            ]
            return (landingOutbound, nil)
        }

        guard front.id != landing.id else {
            throw NSError(domain: "TunnelConfig", code: 3, userInfo: [
                NSLocalizedDescriptionKey: "前置代理不能指向落地节点自身（禁止循环链式代理）"
            ])
        }
        guard front.frontProxyNodeId == nil else {
            throw NSError(domain: "TunnelConfig", code: 4, userInfo: [
                NSLocalizedDescriptionKey: "暂不支持多层嵌套前置代理，请选择未绑定前置的节点作为前置代理"
            ])
        }

        let frontTag = "front-\(landingTag)"
        var frontOutbound = try decodeOutbound(front)
        frontOutbound["tag"] = frontTag
        frontOutbound.removeValue(forKey: "detour")
        frontOutbound.removeValue(forKey: "domain_strategy")
        frontOutbound["domain_resolver"] = [
            "server": bootstrapDnsTag,
            "strategy": "ipv4_only"
        ]

        // Strict one-way detour: landing dials strictly through frontTag; frontTag is never routable directly.
        landingOutbound["detour"] = frontTag
        landingOutbound.removeValue(forKey: "domain_resolver")
        return (landingOutbound, frontOutbound)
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
