import Foundation

@main
struct TunnelConfigTests {
    static func main() throws {
        let directory = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
        let cache = directory.appendingPathComponent("cache.db")
        let node = ProxyNode(name: "Test", protocol: .socks5, server: "127.0.0.1", port: 1080,
            singBoxOutboundJson: #"{"type":"socks","server":"127.0.0.1","server_port":1080,"domain_strategy":"prefer_ipv6"}"#)
        for global in [false, true] {
            let tag = "proxy-\(global)"
            let config = try TunnelSingBoxConfigGenerator.generateTunnelConfig(node: node, probePort: 30000,
                settings: VpnGuardSettings(globalMode: global), cacheURL: cache, proxyTag: tag)
            let root = try JSONSerialization.jsonObject(with: Data(config.utf8)) as! [String: Any]
            let experimental = root["experimental"] as! [String: [String: Any]]
            let file = experimental["cache_file"]!
            precondition(file["path"] as? String == cache.path && file["enabled"] as? Bool == true && file["store_fakeip"] as? Bool == true)
            let outbounds = root["outbounds"] as! [[String: Any]]
            let selector = outbounds.first { $0["tag"] as? String == "guard" }!
            precondition(selector["default"] as? String == "sealed")
            precondition(selector["outbounds"] as? [String] == ["sealed", tag])
            precondition(selector["interrupt_exist_connections"] as? Bool == true)
            let proxyOutbound = outbounds.first { $0["tag"] as? String == tag }!
            precondition(proxyOutbound["domain_strategy"] == nil)
            precondition((proxyOutbound["domain_resolver"] as? [String: Any])?["strategy"] as? String == "ipv4_only")

            let dns = root["dns"] as! [String: Any]
            // End-to-end IPv6 prevention: ipv4_only MUST stay enabled in both global and split modes.
            precondition(dns["strategy"] as? String == "ipv4_only")
            let dnsServers = dns["servers"] as! [[String: Any]]
            let dnsRemote = dnsServers.first { $0["tag"] as? String == "dns_remote" }!
            precondition(dnsRemote["detour"] as? String == "guard")
            let dnsProbe = dnsServers.first { $0["tag"] as? String == "dns_probe" }!
            precondition(dnsProbe["detour"] as? String == tag)
            let fakeip = dnsServers.first { $0["tag"] as? String == "dns_fakeip" }!
            precondition(fakeip["inet4_range"] as? String == "198.18.0.0/15" && fakeip["inet6_range"] == nil)

            let dnsRules = dns["rules"] as! [[String: Any]]
            // First DNS rule must answer ALL AAAA queries empty globally in both modes.
            precondition((dnsRules.first?["query_type"] as? [String])?.contains("AAAA") == true
                && dnsRules.first?["action"] as? String == "predefined"
                && dnsRules.first?["rcode"] as? String == "NOERROR"
                && dnsRules.first?["domain_suffix"] == nil)
            precondition(!dnsRules.contains { $0["server"] as? String == "dns_fakeip" && ($0["query_type"] as? [String])?.contains("AAAA") == true })
            precondition(dnsRules.contains { ($0["query_type"] as? [String])?.contains("HTTPS") == true && $0["action"] as? String == "predefined" && $0["rcode"] as? String == "NOERROR" && (global || $0["domain_suffix"] != nil) })
            precondition(dnsRules.contains { ($0["query_type"] as? [String]) == ["A"] && $0["server"] as? String == "dns_fakeip" && (global || $0["domain_suffix"] != nil) })

            let route = root["route"] as! [String: Any]
            precondition(route["final"] as? String == (global ? "guard" : "direct"))
            let rules = route["rules"] as! [[String: Any]]
            let dnsPortHijack = rules.firstIndex { ($0["port"] as? [Int]) == [53] && $0["action"] as? String == "hijack-dns" }!
            let rejectV6 = rules.firstIndex { $0["inbound"] as? [String] == ["tun-in"] && $0["ip_version"] as? Int == 6 && $0["action"] as? String == "reject" && $0["domain_suffix"] == nil }!
            let sniffIndex = rules.firstIndex { $0["action"] as? String == "sniff" }!
            let probeResolve = rules.firstIndex { $0["inbound"] as? [String] == ["mixed-in"] && $0["action"] as? String == "resolve" && $0["server"] as? String == "dns_probe" && $0["strategy"] as? String == "ipv4_only" }!
            let probeRoute = rules.firstIndex { $0["inbound"] as? [String] == ["mixed-in"] && $0["outbound"] as? String == tag }!
            precondition(dnsPortHijack < rejectV6 && rejectV6 < sniffIndex && sniffIndex < probeResolve && probeResolve < probeRoute)

            let guardResolve = rules.firstIndex { $0["action"] as? String == "resolve" && $0["server"] as? String == "dns_remote" && $0["strategy"] as? String == "ipv4_only" }!
            if global {
                precondition(rules[guardResolve]["domain_suffix"] == nil)
                precondition(rules.contains { $0["network"] as? String == "udp" && ($0["port"] as? [Int]) == [443] && $0["action"] as? String == "reject" && $0["domain_suffix"] == nil })
            } else {
                let guardRoute = rules.firstIndex { $0["domain_suffix"] != nil && $0["outbound"] as? String == "guard" }!
                precondition(guardResolve < guardRoute && rules[guardResolve]["domain_suffix"] != nil)
                let guardedDomains = rules[guardRoute]["domain_suffix"] as! [String]
                for required in ["claude.ai", "claude.com", "anthropic.com", "claudeduet.com", "claudeduet.ai", "statsigcdn.com", "livekit.cloud", "livekit.io", "siftscience.com", "sift.com", "browser-intake-us5-datadoghq.com"] {
                    precondition(guardedDomains.contains(required))
                }
                precondition(rules.contains { $0["network"] as? String == "udp" && ($0["port"] as? [Int]) == [443] && ($0["ip_cidr"] as? [String])?.contains("198.18.0.0/15") == true && $0["action"] as? String == "reject" })
                precondition(rules.contains {
                    let cidrs = $0["ip_cidr"] as? [String]
                    return cidrs?.contains("198.18.0.0/15") == true
                        && cidrs?.contains("160.79.104.0/21") == true
                        && cidrs?.contains("34.128.0.0/10") == true
                        && cidrs?.contains("34.0.0.0/9") == true
                        && $0["outbound"] as? String == "guard"
                })
            }
            try config.write(to: directory.appendingPathComponent("tunnel-\(global).json"), atomically: true, encoding: .utf8)
        }

        // Standalone speed-test probe must also force IPv4-only egress on dual-stack nodes.
        let probe = try TunnelSingBoxConfigGenerator.generateStandaloneProbe(node: node, corePort: 30001)
        let probeRoot = try JSONSerialization.jsonObject(with: Data(probe.utf8)) as! [String: Any]
        let probeOutbounds = probeRoot["outbounds"] as! [[String: Any]]
        let probeOutbound = probeOutbounds.first { $0["tag"] as? String == "proxy" }!
        precondition(probeOutbound["domain_strategy"] == nil)
        precondition((probeOutbound["domain_resolver"] as? [String: Any])?["strategy"] as? String == "ipv4_only")
        let probeRules = (probeRoot["route"] as! [String: Any])["rules"] as! [[String: Any]]
        precondition(probeRules.first?["inbound"] as? [String] == ["mixed-in"]
            && probeRules.first?["action"] as? String == "resolve"
            && probeRules.first?["server"] as? String == "dns_remote"
            && probeRules.first?["strategy"] as? String == "ipv4_only")

        // Chained front-proxy (前置代理 -> 落地节点) strict zero-fallback verification.
        let frontNode = ProxyNode(name: "SG-Skyline", protocol: .socks5, server: "127.0.0.1", port: 1081,
            singBoxOutboundJson: #"{"type":"socks","server":"127.0.0.1","server_port":1081,"version":"5"}"#)
        var landingNode = ProxyNode(name: "TW-Home-SOCKS5", protocol: .socks5, server: "127.0.0.1", port: 1082,
            singBoxOutboundJson: #"{"type":"socks","server":"127.0.0.1","server_port":1082,"version":"5","username":"u","password":"p"}"#)
        landingNode.frontProxyNodeId = frontNode.id

        for global in [false, true] {
            let tag = "proxy-chained-\(global)"
            let frontTag = "front-\(tag)"
            let config = try TunnelSingBoxConfigGenerator.generateTunnelConfig(
                node: landingNode,
                frontNode: frontNode,
                probePort: 30002,
                settings: VpnGuardSettings(globalMode: global),
                cacheURL: cache,
                proxyTag: tag
            )
            let root = try JSONSerialization.jsonObject(with: Data(config.utf8)) as! [String: Any]
            let outbounds = root["outbounds"] as! [[String: Any]]
            let selector = outbounds.first { $0["tag"] as? String == "guard" }!
            // CRITICAL: guard selector must ONLY contain sealed + landing tag; frontTag must NEVER be selectable!
            precondition(selector["outbounds"] as? [String] == ["sealed", tag])
            let landingOut = outbounds.first { $0["tag"] as? String == tag }!
            precondition(landingOut["detour"] as? String == frontTag)
            precondition(landingOut["domain_resolver"] == nil && landingOut["domain_strategy"] == nil)
            let frontOut = outbounds.first { $0["tag"] as? String == frontTag }!
            precondition(frontOut["detour"] == nil && frontOut["domain_strategy"] == nil)
            precondition((frontOut["domain_resolver"] as? [String: Any])?["strategy"] as? String == "ipv4_only")
            let dnsServers = (root["dns"] as! [String: Any])["servers"] as! [[String: Any]]
            let dnsProbe = dnsServers.first { $0["tag"] as? String == "dns_probe" }!
            precondition(dnsProbe["detour"] as? String == tag)
            let route = root["route"] as! [String: Any]
            precondition(route["final"] as? String != frontTag)
            let rules = route["rules"] as! [[String: Any]]
            precondition(!rules.contains { $0["outbound"] as? String == frontTag })
            try config.write(to: directory.appendingPathComponent("tunnel-chained-\(global).json"), atomically: true, encoding: .utf8)
        }

        // Chained standalone probe must also route strictly via landing -> detour: front-proxy.
        let chainedProbe = try TunnelSingBoxConfigGenerator.generateStandaloneProbe(node: landingNode, frontNode: frontNode, corePort: 30003)
        let chainedProbeRoot = try JSONSerialization.jsonObject(with: Data(chainedProbe.utf8)) as! [String: Any]
        let chainedProbeOuts = chainedProbeRoot["outbounds"] as! [[String: Any]]
        let chainedLanding = chainedProbeOuts.first { $0["tag"] as? String == "proxy" }!
        precondition(chainedLanding["detour"] as? String == "front-proxy" && chainedLanding["domain_resolver"] == nil)
        let chainedFront = chainedProbeOuts.first { $0["tag"] as? String == "front-proxy" }!
        precondition(chainedFront["detour"] == nil && (chainedFront["domain_resolver"] as? [String: Any])?["strategy"] as? String == "ipv4_only")
        let chainedProbeRoute = chainedProbeRoot["route"] as! [String: Any]
        precondition(chainedProbeRoute["final"] as? String == "proxy")
        precondition(!(chainedProbeRoute["rules"] as! [[String: Any]]).contains { $0["outbound"] as? String == "front-proxy" })

        // Fail-closed checks: missing front node, self-loop, and nested multi-hop MUST throw.
        var missingFrontThrew = false
        do {
            _ = try TunnelSingBoxConfigGenerator.generateTunnelConfig(
                node: landingNode, frontNode: nil, probePort: 30004,
                settings: VpnGuardSettings(), cacheURL: cache, proxyTag: "proxy-missing"
            )
        } catch { missingFrontThrew = true }
        precondition(missingFrontThrew, "Missing front node must fail closed")

        var selfLoopNode = frontNode
        selfLoopNode.frontProxyNodeId = selfLoopNode.id
        var selfLoopThrew = false
        do {
            _ = try TunnelSingBoxConfigGenerator.generateTunnelConfig(
                node: selfLoopNode, frontNode: selfLoopNode, probePort: 30005,
                settings: VpnGuardSettings(), cacheURL: cache, proxyTag: "proxy-loop"
            )
        } catch { selfLoopThrew = true }
        precondition(selfLoopThrew, "Self-loop front node must fail closed")

        var nestedLanding = ProxyNode(name: "Nested", protocol: .socks5, server: "127.0.0.1", port: 1083,
            singBoxOutboundJson: #"{"type":"socks","server":"127.0.0.1","server_port":1083}"#)
        nestedLanding.frontProxyNodeId = landingNode.id
        var nestedThrew = false
        do {
            _ = try TunnelSingBoxConfigGenerator.generateTunnelConfig(
                node: nestedLanding, frontNode: landingNode, probePort: 30006,
                settings: VpnGuardSettings(), cacheURL: cache, proxyTag: "proxy-nested"
            )
        } catch { nestedThrew = true }
        precondition(nestedThrew, "Nested multi-hop front node must fail closed")

        // Real airport protocol chains (AnyTLS/VLESS/Trojan/SS landing behind airport front proxy).
        let anytlsFront = ProxyNode(name: "SG-Skyline-AnyTLS", protocol: .anytls, server: "sg.example.com", port: 443,
            singBoxOutboundJson: #"{"type":"anytls","server":"sg.example.com","server_port":443,"password":"secret","tls":{"enabled":true,"server_name":"sg.example.com"}}"#)
        let ssFront = ProxyNode(name: "SG-Skyline-SS", protocol: .shadowsocks, server: "sg-ss.example.com", port: 8388,
            singBoxOutboundJson: #"{"type":"shadowsocks","server":"sg-ss.example.com","server_port":8388,"method":"aes-128-gcm","password":"secret"}"#)
        var vlessLanding = ProxyNode(name: "TW-Airport-VLESS", protocol: .vless, server: "tw.example.com", port: 443,
            singBoxOutboundJson: #"{"type":"vless","server":"tw.example.com","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"tw.example.com","utls":{"enabled":true,"fingerprint":"chrome"}}}"#)
        vlessLanding.frontProxyNodeId = anytlsFront.id
        var trojanLanding = ProxyNode(name: "TW-Airport-Trojan", protocol: .trojan, server: "tw-tr.example.com", port: 443,
            singBoxOutboundJson: #"{"type":"trojan","server":"tw-tr.example.com","server_port":443,"password":"pw","tls":{"enabled":true,"server_name":"tw-tr.example.com"}}"#)
        trojanLanding.frontProxyNodeId = ssFront.id

        for (fileName, tag, landing, front) in [
            ("tunnel-airport-vless.json", "proxy-airport-vless", vlessLanding, anytlsFront),
            ("tunnel-airport-trojan.json", "proxy-airport-trojan", trojanLanding, ssFront)
        ] {
            let frontTag = "front-\(tag)"
            let cfg = try TunnelSingBoxConfigGenerator.generateTunnelConfig(
                node: landing,
                frontNode: front,
                probePort: 30007,
                settings: VpnGuardSettings(globalMode: false),
                cacheURL: cache,
                proxyTag: tag
            )
            let root = try JSONSerialization.jsonObject(with: Data(cfg.utf8)) as! [String: Any]
            let outs = root["outbounds"] as! [[String: Any]]
            let guardSel = outs.first { $0["tag"] as? String == "guard" }!
            precondition(guardSel["outbounds"] as? [String] == ["sealed", tag])
            let lOut = outs.first { $0["tag"] as? String == tag }!
            precondition(lOut["detour"] as? String == frontTag && lOut["domain_resolver"] == nil)
            let fOut = outs.first { $0["tag"] as? String == frontTag }!
            precondition(fOut["detour"] == nil && (fOut["domain_resolver"] as? [String: Any])?["strategy"] as? String == "ipv4_only")
            let route = root["route"] as! [String: Any]
            precondition(route["final"] as? String != frontTag)
            precondition(!(route["rules"] as! [[String: Any]]).contains { $0["outbound"] as? String == frontTag })
            try cfg.write(to: directory.appendingPathComponent(fileName), atomically: true, encoding: .utf8)
        }
    }
}
