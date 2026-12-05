import Foundation

@main
struct TunnelConfigTests {
    static func main() throws {
        let directory = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
        let cache = directory.appendingPathComponent("cache.db")
        let node = ProxyNode(name: "Test", protocol: .socks5, server: "127.0.0.1", port: 1080,
            singBoxOutboundJson: #"{"type":"socks","server":"127.0.0.1","server_port":1080}"#)
        for global in [false, true] {
            let tag = "proxy-\(global)"
            let config = try TunnelSingBoxConfigGenerator.generateTunnelConfig(node: node, probePort: 30000,
                settings: VpnGuardSettings(globalMode: global), cacheURL: cache, proxyTag: tag)
            let root = try JSONSerialization.jsonObject(with: Data(config.utf8)) as! [String: Any]
            let experimental = root["experimental"] as! [String: [String: Any]]
            let file = experimental["cache_file"]!
            precondition(file["path"] as? String == cache.path && file["enabled"] as? Bool == true)
            let outbounds = root["outbounds"] as! [[String: Any]]
            let selector = outbounds.first { $0["tag"] as? String == "guard" }!
            precondition(selector["default"] as? String == "sealed")
            precondition(selector["outbounds"] as? [String] == ["sealed", tag])
            precondition(selector["interrupt_exist_connections"] as? Bool == true)
            let dns = root["dns"] as! [String: Any]
            precondition(dns["reverse_mapping"] as? Bool == true)
            if global {
                precondition(dns["strategy"] as? String == "ipv4_only")
            } else {
                precondition(dns["strategy"] == nil)
            }
            let dnsServers = dns["servers"] as! [[String: Any]]
            let dnsRemote = dnsServers.first { $0["tag"] as? String == "dns_remote" }!
            precondition(dnsRemote["detour"] as? String == "guard")
            let dnsRules = dns["rules"] as! [[String: Any]]
            precondition(dnsRules.contains { ($0["query_type"] as? [String])?.contains("AAAA") == true && $0["action"] as? String == "predefined" && $0["rcode"] as? String == "NOERROR" && (global || $0["domain_suffix"] != nil) })
            precondition(dnsRules.contains { ($0["query_type"] as? [String])?.contains("HTTPS") == true && $0["action"] as? String == "predefined" && $0["rcode"] as? String == "NOERROR" && (global || $0["domain_suffix"] != nil) })
            let route = root["route"] as! [String: Any]
            precondition(route["final"] as? String == (global ? "guard" : "direct"))
            let rules = route["rules"] as! [[String: Any]]
            precondition(rules.contains { $0["inbound"] as? [String] == ["mixed-in"] && $0["outbound"] as? String == tag })
            if global {
                precondition(rules.contains { $0["ip_version"] as? Int == 6 && $0["action"] as? String == "reject" && $0["domain_suffix"] == nil })
            } else {
                // Split mode must NOT reject domestic IPv6 (e.g. Bilibili/Douyin HTTPDNS IPv6 CDN).
                precondition(!rules.contains { $0["ip_version"] as? Int == 6 && $0["action"] as? String == "reject" && $0["domain_suffix"] == nil })
                precondition(rules.contains { $0["ip_version"] as? Int == 6 && $0["domain_suffix"] != nil && $0["action"] as? String == "reject" })
                precondition(rules.contains { ($0["ip_cidr"] as? [String])?.contains("2607:6bc0::/48") == true && $0["action"] as? String == "reject" })
                precondition(rules.contains { $0["domain_suffix"] != nil && $0["outbound"] as? String == "guard" })
                precondition(rules.contains { ($0["ip_cidr"] as? [String])?.contains("160.79.104.0/21") == true && $0["outbound"] as? String == "guard" })
            }
            try config.write(to: directory.appendingPathComponent("tunnel-\(global).json"), atomically: true, encoding: .utf8)
        }
    }
}
