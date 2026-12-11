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
                for required in ["claude.ai", "claude.com", "anthropic.com", "claudeduet.com", "claudeduet.ai", "statsigcdn.com", "livekit.cloud", "livekit.io"] {
                    precondition(guardedDomains.contains(required))
                }
                precondition(rules.contains { $0["network"] as? String == "udp" && ($0["port"] as? [Int]) == [443] && ($0["ip_cidr"] as? [String])?.contains("198.18.0.0/15") == true && $0["action"] as? String == "reject" })
                precondition(rules.contains { ($0["ip_cidr"] as? [String])?.contains("198.18.0.0/15") == true && ($0["ip_cidr"] as? [String])?.contains("160.79.104.0/21") == true && $0["outbound"] as? String == "guard" })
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
    }
}
