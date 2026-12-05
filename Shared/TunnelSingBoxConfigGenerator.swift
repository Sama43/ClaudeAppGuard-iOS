import Foundation

/// Generates sing-box 1.14.4 TUN + FakeIP configs for iOS NEPacketTunnelProvider.
///
/// Addressing (strictly disjoint so FakeIP NEVER collides with TUN or DNS!):
/// - TUN IPv4: 172.19.0.1/30 (DNS: 172.19.0.2)
/// - TUN IPv6: fdfe:dcba:9876::1/126
/// - FakeIP pool: 198.18.0.0/15 & fc00::/18
enum TunnelSingBoxConfigGenerator {

    static let claudeDomainSuffixes: [String] = [
        "claude.ai",
        "anthropic.com",
        "anthropic.ai",
        "claude.com",
        "claudecode.com",
        "claude.gg",
        "claude-assets.com",
        "claudeusercontent.com",
        "claudemcpclient.com",
        "cloudflare.com",
        "cloudflare-ech.com",
        "challenges.cloudflare.com",
        "cloudflareinsights.com",
        "arkoselabs.com",
        "hcaptcha.com",
        "statsig.com",
        "statsigapi.net",
        "featuregates.org",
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
        if proxyOutbound["domain_resolver"] == nil {
            proxyOutbound["domain_resolver"] = "dns_bootstrap"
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
            "outbounds": [proxyOutbound],
            "route": [
                "rules": [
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
        if proxyOutbound["domain_resolver"] == nil {
            proxyOutbound["domain_resolver"] = [
                "server": "dns_local",
                "strategy": "ipv4_only"
            ]
        }

        let targetDomains = settings.includeAuthHelperDomains
            ? (claudeDomainSuffixes + authHelperDomainSuffixes)
            : claudeDomainSuffixes

        // DNS servers: pure IPv4 DoH over guard + reverse_mapping so remote dual-stack proxies (AnyTLS/HiNet)
        // receive IPv4 target addresses for Claude instead of hostnames that could dial out over IPv6,
        // while split-mode domestic apps (Bilibili/Douyin) keep full native IPv4+IPv6 DNS & HTTPDNS!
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
                "tag": "dns_local",
                "type": "udp",
                "server": "223.5.5.5",
                "server_port": 53
            ]
        ]

        var dnsRules: [[String: Any]] = []
        if settings.globalMode {
            // Suppress AAAA + HTTPS/SVCB globally: disables IPv6 and prevents ECH/ipv4hint/QUIC bypass.
            dnsRules.append([
                "query_type": ["AAAA", "HTTPS", "SVCB"],
                "action": "predefined",
                "rcode": "NOERROR"
            ])
        } else {
            // Split mode: ONLY suppress AAAA/HTTPS/SVCB for Claude/Auth domains so domestic apps (Bilibili/Douyin)
            // keep full IPv4+IPv6 DNS and HTTPDNS CDN loading without stalling!
            dnsRules.append([
                "domain_suffix": targetDomains,
                "query_type": ["AAAA", "HTTPS", "SVCB"],
                "action": "predefined",
                "rcode": "NOERROR"
            ])
            // Resolve Claude/Auth A records strictly via remote 1.1.1.1 DoH over guard (IPv4-only, zero local DNS leak).
            dnsRules.append([
                "domain_suffix": targetDomains,
                "server": "dns_remote"
            ])
        }

        var routeRules: [[String: Any]] = [
            // Hijack DNS port 53 immediately before sniff so domestic DNS queries never wait on protocol sniffing.
            ["port": [53], "action": "hijack-dns"],
            // Sniff HTTP/HTTPS/QUIC ports (80/443) with full 300ms budget so OAuth/Claude TLS SNI is never missed,
            // while non-web domestic ports (Bilibili/Douyin custom protocols) bypass sniff completely.
            ["port": [80, 443], "action": "sniff", "timeout": "300ms"],
            ["protocol": "dns", "action": "hijack-dns"],
            // Local probe inbound ALWAYS routes strictly via proxy for Exit IP Watchdog
            ["inbound": ["mixed-in"], "outbound": proxyTag]
        ]

        let routeFinal: String
        if settings.globalMode {
            // Global mode: strictly reject all IPv6 and UDP 443 QUIC across the tunnel.
            routeRules.append(["ip_version": 6, "action": "reject"])
            routeRules.append(["network": "udp", "port": [443], "action": "reject"])
            routeFinal = "guard"
        } else {
            // Split mode: reject IPv6 & UDP 443 ONLY for Claude/Auth/Anthropic so domestic apps' IPv6/QUIC CDN goes direct!
            routeRules.append(["ip_version": 6, "domain_suffix": targetDomains, "action": "reject"])
            routeRules.append(["ip_cidr": anthropicIpv6Cidrs, "action": "reject"])
            routeRules.append(["network": "udp", "port": [443], "domain_suffix": targetDomains, "action": "reject"])
            routeRules.append(["network": "udp", "port": [443], "ip_cidr": anthropicIpv4Cidrs, "action": "reject"])
            routeRules.append(["domain_suffix": targetDomains, "outbound": "guard"])
            routeRules.append(["ip_cidr": anthropicIpv4Cidrs, "outbound": "guard"])
            routeFinal = "direct"
        }

        var dnsConfig: [String: Any] = [
            "servers": dnsServers,
            "rules": dnsRules,
            "final": settings.globalMode ? "dns_remote" : "dns_local",
            "reverse_mapping": true
        ]
        if settings.globalMode {
            dnsConfig["strategy"] = "ipv4_only"
        }

        let root: [String: Any] = [
            "experimental": ["cache_file": ["enabled": true, "path": cacheURL.path]],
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
