import Foundation

enum NodeUriParser {

    static func parseInput(_ rawInput: String) -> ParseBatchResult {
        let trimmed = rawInput.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return ParseBatchResult(nodes: [], errors: ["输入内容为空"])
        }

        // 1. Raw sing-box JSON
        if trimmed.hasPrefix("{") || trimmed.hasPrefix("[") {
            return parseRawSingBoxJson(trimmed)
        }

        // 2. Clash / Mihomo YAML
        if ClashYamlParser.looksLikeClashYaml(trimmed) {
            let yamlRes = ClashYamlParser.parse(trimmed)
            if !yamlRes.nodes.isEmpty { return yamlRes }
        }

        // 3. Base64-encoded subscription body
        var linesSource = trimmed
        if !trimmed.contains("://"), let decoded = decodeBase64(trimmed) {
            if ClashYamlParser.looksLikeClashYaml(decoded) {
                let yamlRes = ClashYamlParser.parse(decoded)
                if !yamlRes.nodes.isEmpty { return yamlRes }
            }
            if decoded.contains("://") {
                linesSource = decoded
            }
        }

        let lines = linesSource
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }

        var nodes: [ProxyNode] = []
        var errors: [String] = []
        for line in lines {
            do {
                nodes.append(try parseSingleUri(line))
            } catch {
                errors.append("\(line.prefix(36))... -> \(error.localizedDescription)")
            }
        }
        return ParseBatchResult(nodes: nodes, errors: errors)
    }

    static func parseSingleUri(_ uriString: String) throws -> ProxyNode {
        let trimmed = uriString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let schemeRange = trimmed.range(of: "://") else {
            if let plainSocks = tryParsePlainSocks5Line(trimmed) {
                return plainSocks
            }
            throw err("无效的链接格式")
        }
        let scheme = trimmed[..<schemeRange.lowerBound].lowercased()
        switch scheme {
        case "vless": return try parseVless(trimmed)
        case "vmess": return try parseVmess(trimmed)
        case "trojan": return try parseTrojan(trimmed)
        case "ss": return try parseShadowsocks(trimmed)
        case "hysteria2", "hy2": return try parseHysteria2(trimmed)
        case "tuic": return try parseTuic(trimmed)
        case "anytls": return try parseAnytls(trimmed)
        case "socks", "socks5": return try parseSocks5(trimmed)
        case "http", "https": return try parseHttp(trimmed)
        default: throw err("不支持的协议: \(scheme)")
        }
    }

    /// Splits #fragment before URLComponents parsing so unescaped spaces/Unicode in node names never fail parsing.
    private static func splitUriAndFragment(_ raw: String) -> (URLComponents?, String?) {
        if let hashIdx = raw.firstIndex(of: "#") {
            let base = String(raw[..<hashIdx])
            let frag = String(raw[raw.index(after: hashIdx)...])
            let decodedFrag = frag.removingPercentEncoding?.nilIfEmpty ?? frag.nilIfEmpty
            return (URLComponents(string: base), decodedFrag)
        }
        return (URLComponents(string: raw), nil)
    }

    private static func parseVless(_ raw: String) throws -> ProxyNode {
        let (compsOpt, fragmentName) = splitUriAndFragment(raw)
        guard let comps = compsOpt,
              let uuid = comps.user?.removingPercentEncoding?.nilIfEmpty,
              let host = comps.host?.nilIfEmpty else {
            throw err("VLESS 链接缺少 UUID 或服务器地址")
        }
        let port = comps.port ?? 443
        let params = queryDict(comps)
        let name = fragmentName ?? "VLESS-\(host):\(port)"

        let realityPub = firstNonEmpty(params, ["pbk", "publickey", "public-key", "public_key"])
        let realitySid = normalizeShortId(firstNonEmpty(params, ["sid", "shortid", "short-id", "short_id"]))
        let rawSec = (firstNonEmpty(params, ["security"]) ?? (realityPub != nil ? "reality" : (isTruthy(firstNonEmpty(params, ["tls"])) ? "tls" : "none"))).lowercased()
        let isReality = rawSec == "reality" || realityPub != nil
        let hasTls = isReality || rawSec == "tls" || rawSec == "xtls"

        var outbound: [String: Any] = [
            "type": "vless",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "uuid": uuid
        ]
        let pkt = (firstNonEmpty(params, ["packetencoding", "packet-encoding", "packet_encoding"]) ?? "xudp").lowercased()
        if pkt == "xudp" || pkt == "packetaddr" {
            outbound["packet_encoding"] = pkt
        }
        if let flow = normalizeVlessFlow(firstNonEmpty(params, ["flow"])) {
            outbound["flow"] = flow
        }
        if hasTls {
            let sni = firstNonEmpty(params, ["sni", "servername", "peer", "host"]) ?? host
            let insecure = isTruthy(firstNonEmpty(params, ["allowinsecure", "insecure", "skip-cert-verify", "skip_cert_verify", "allow_insecure"]))
            let fp = normalizeFingerprint(firstNonEmpty(params, ["fp", "fingerprint", "client-fingerprint"]), requiredForReality: isReality)
            outbound["tls"] = buildTls(
                serverName: sni,
                insecure: insecure,
                alpn: firstNonEmpty(params, ["alpn"]),
                fp: fp,
                realityPub: isReality ? realityPub : nil,
                realitySid: isReality ? realitySid : nil
            )
        }
        let netType = (firstNonEmpty(params, ["type", "net"]) ?? "tcp").lowercased()
        let headerType = (firstNonEmpty(params, ["headertype"]) ?? "").lowercased()
        let hostHeader = firstNonEmpty(params, ["host", "sni", "servername"])
        if let tr = buildTransport(
            type: netType,
            headerType: headerType,
            path: firstNonEmpty(params, ["path"]),
            hostHeader: hostHeader,
            serviceName: firstNonEmpty(params, ["servicename", "service-name"])
        ) {
            outbound["transport"] = tr
        }
        return ProxyNode(name: name, protocol: .vless, server: host, port: port, rawUri: raw, singBoxOutboundJson: toJson(outbound))
    }

    private static func parseVmess(_ raw: String) throws -> ProxyNode {
        let b64 = String(raw.dropFirst("vmess://".count))
        guard let decoded = decodeBase64(b64),
              let data = decoded.data(using: .utf8),
              let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let host = (obj["add"] as? String)?.nilIfEmpty,
              let uuid = (obj["id"] as? String)?.nilIfEmpty else {
            throw err("VMess 解析失败")
        }
        let port = Int("\(obj["port"] ?? 443)") ?? 443
        let aid = Int("\(obj["aid"] ?? 0)") ?? 0
        let scy = (obj["scy"] as? String)?.nilIfEmpty ?? "auto"
        let net = ((obj["net"] as? String) ?? "tcp").lowercased()
        let headerType = ((obj["type"] as? String) ?? "").lowercased()
        let tls = ((obj["tls"] as? String) ?? "").lowercased()
        let sni = (obj["sni"] as? String)?.nilIfEmpty ?? (obj["host"] as? String)?.nilIfEmpty ?? host
        let name = (obj["ps"] as? String)?.nilIfEmpty ?? "VMess-\(host):\(port)"

        var outbound: [String: Any] = [
            "type": "vmess",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "uuid": uuid,
            "security": scy,
            "alter_id": aid
        ]
        if tls == "tls" {
            let insecure = isTruthy(obj["allowInsecure"].map { "\($0)" } ?? obj["skip-cert-verify"].map { "\($0)" })
            outbound["tls"] = buildTls(
                serverName: sni,
                insecure: insecure,
                alpn: (obj["alpn"] as? String)?.nilIfEmpty,
                fp: normalizeFingerprint(obj["fp"] as? String, requiredForReality: false),
                realityPub: nil,
                realitySid: nil
            )
        }
        if let tr = buildTransport(type: net, headerType: headerType, path: (obj["path"] as? String)?.nilIfEmpty, hostHeader: (obj["host"] as? String)?.nilIfEmpty, serviceName: (obj["path"] as? String)?.nilIfEmpty) {
            outbound["transport"] = tr
        }
        return ProxyNode(name: name, protocol: .vmess, server: host, port: port, rawUri: raw, singBoxOutboundJson: toJson(outbound))
    }

    private static func parseTrojan(_ raw: String) throws -> ProxyNode {
        let (compsOpt, fragmentName) = splitUriAndFragment(raw)
        guard let comps = compsOpt,
              let password = comps.user?.removingPercentEncoding?.nilIfEmpty,
              let host = comps.host?.nilIfEmpty else {
            throw err("Trojan 链接缺少密码或服务器")
        }
        let port = comps.port ?? 443
        let params = queryDict(comps)
        let name = fragmentName ?? "Trojan-\(host):\(port)"
        let realityPub = firstNonEmpty(params, ["pbk", "publickey", "public-key"])
        let realitySid = normalizeShortId(firstNonEmpty(params, ["sid", "shortid", "short-id"]))
        let security = (firstNonEmpty(params, ["security"]) ?? (realityPub != nil ? "reality" : "tls")).lowercased()
        let isReality = security == "reality" || realityPub != nil

        var outbound: [String: Any] = [
            "type": "trojan",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "password": password
        ]
        if security != "none" {
            let insecure = isTruthy(firstNonEmpty(params, ["allowinsecure", "insecure", "skip-cert-verify", "skip_cert_verify"]))
            outbound["tls"] = buildTls(
                serverName: firstNonEmpty(params, ["sni", "peer", "servername", "host"]) ?? host,
                insecure: insecure,
                alpn: firstNonEmpty(params, ["alpn"]),
                fp: normalizeFingerprint(firstNonEmpty(params, ["fp", "fingerprint", "client-fingerprint"]), requiredForReality: isReality),
                realityPub: isReality ? realityPub : nil,
                realitySid: isReality ? realitySid : nil
            )
        }
        if let tr = buildTransport(
            type: (firstNonEmpty(params, ["type", "net"]) ?? "tcp").lowercased(),
            headerType: (firstNonEmpty(params, ["headertype"]) ?? "").lowercased(),
            path: firstNonEmpty(params, ["path"]),
            hostHeader: firstNonEmpty(params, ["host", "sni", "peer"]),
            serviceName: firstNonEmpty(params, ["servicename", "service-name"])
        ) {
            outbound["transport"] = tr
        }
        return ProxyNode(name: name, protocol: .trojan, server: host, port: port, rawUri: raw, singBoxOutboundJson: toJson(outbound))
    }

    private static func parseShadowsocks(_ raw: String) throws -> ProxyNode {
        let withoutScheme = String(raw.dropFirst("ss://".count))
        let fragSplit = withoutScheme.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        let mainPart = String(fragSplit[0]).split(separator: "?", maxSplits: 1).first.map(String.init) ?? ""
        let name = fragSplit.count > 1 ? (String(fragSplit[1]).removingPercentEncoding?.nilIfEmpty ?? String(fragSplit[1]).nilIfEmpty) : nil

        let method: String
        let password: String
        let host: String
        let port: Int

        if let atIdx = mainPart.lastIndex(of: "@") {
            let userPart = String(mainPart[..<atIdx])
            let hostPort = String(mainPart[mainPart.index(after: atIdx)...])
            let decodedUser = userPart.contains(":") ? (userPart.removingPercentEncoding ?? userPart) : (decodeBase64(userPart) ?? userPart)
            let up = decodedUser.split(separator: ":", maxSplits: 1)
            guard up.count == 2 else { throw err("SS 用户认证格式无效") }
            method = String(up[0])
            password = String(up[1])
            (host, port) = try splitHostPort(hostPort)
        } else {
            guard let decoded = decodeBase64(mainPart), let atIdx = decoded.lastIndex(of: "@") else {
                throw err("SS Base64 解码失败")
            }
            let userPart = String(decoded[..<atIdx])
            let hostPort = String(decoded[decoded.index(after: atIdx)...])
            let up = userPart.split(separator: ":", maxSplits: 1)
            guard up.count == 2 else { throw err("SS 格式无效") }
            method = String(up[0])
            password = String(up[1])
            (host, port) = try splitHostPort(hostPort)
        }

        let outbound: [String: Any] = [
            "type": "shadowsocks",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "method": method,
            "password": password
        ]
        return ProxyNode(name: name ?? "SS-\(host):\(port)", protocol: .shadowsocks, server: host, port: port, rawUri: raw, singBoxOutboundJson: toJson(outbound))
    }

    private static func parseHysteria2(_ raw: String) throws -> ProxyNode {
        let normalized = raw.lowercased().hasPrefix("hy2://") ? "hysteria2://" + raw.dropFirst(6) : raw
        let (compsOpt, fragmentName) = splitUriAndFragment(normalized)
        guard let comps = compsOpt,
              let host = comps.host?.nilIfEmpty else {
            throw err("Hysteria2 缺少服务器")
        }
        let port = comps.port ?? 443
        let password = comps.user?.removingPercentEncoding ?? ""
        let params = queryDict(comps)
        let name = fragmentName ?? "Hy2-\(host):\(port)"

        var outbound: [String: Any] = [
            "type": "hysteria2",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "password": password,
            "tls": buildTls(
                serverName: firstNonEmpty(params, ["sni", "servername", "peer"]) ?? host,
                insecure: isTruthy(firstNonEmpty(params, ["insecure", "allowinsecure", "skip-cert-verify", "skip_cert_verify"])),
                alpn: firstNonEmpty(params, ["alpn"]),
                fp: nil,
                realityPub: nil,
                realitySid: nil
            )
        ]
        if let obfs = firstNonEmpty(params, ["obfs"]), obfs.lowercased() != "none" {
            var o: [String: Any] = ["type": obfs]
            if let p = firstNonEmpty(params, ["obfs-password", "obfs_password"]) { o["password"] = p }
            outbound["obfs"] = o
        }
        return ProxyNode(name: name, protocol: .hysteria2, server: host, port: port, rawUri: raw, singBoxOutboundJson: toJson(outbound))
    }

    private static func parseTuic(_ raw: String) throws -> ProxyNode {
        let (compsOpt, fragmentName) = splitUriAndFragment(raw)
        guard let comps = compsOpt,
              let uuid = comps.user?.removingPercentEncoding?.nilIfEmpty,
              let host = comps.host?.nilIfEmpty else {
            throw err("TUIC 缺少参数")
        }
        let port = comps.port ?? 443
        let password = comps.password?.removingPercentEncoding ?? ""
        let params = queryDict(comps)
        let name = fragmentName ?? "TUIC-\(host):\(port)"

        var outbound: [String: Any] = [
            "type": "tuic",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "uuid": uuid,
            "congestion_control": firstNonEmpty(params, ["congestion_control", "congestion-control"]) ?? "bbr",
            "udp_relay_mode": firstNonEmpty(params, ["udp_relay_mode", "udp-relay-mode"]) ?? "native",
            "tls": buildTls(
                serverName: firstNonEmpty(params, ["sni", "servername", "peer"]) ?? host,
                insecure: isTruthy(firstNonEmpty(params, ["allow_insecure", "allowinsecure", "insecure", "skip-cert-verify"])),
                alpn: firstNonEmpty(params, ["alpn"]) ?? "h3",
                fp: nil,
                realityPub: nil,
                realitySid: nil
            )
        ]
        if !password.isEmpty { outbound["password"] = password }
        return ProxyNode(name: name, protocol: .tuic, server: host, port: port, rawUri: raw, singBoxOutboundJson: toJson(outbound))
    }

    private static func parseAnytls(_ raw: String) throws -> ProxyNode {
        let (compsOpt, fragmentName) = splitUriAndFragment(raw)
        guard let comps = compsOpt,
              let host = comps.host?.nilIfEmpty else {
            throw err("AnyTLS 链接缺少服务器地址")
        }
        let userPart = comps.user?.removingPercentEncoding ?? ""
        let passPart = comps.password?.removingPercentEncoding
        let password = passPart.map { "\(userPart):\($0)" } ?? userPart
        guard !password.isEmpty else {
            throw err("AnyTLS 链接缺少密码")
        }
        let port = comps.port ?? 443
        let params = queryDict(comps)
        let name = fragmentName ?? "AnyTLS-\(host):\(port)"
        let insecure = isTruthy(firstNonEmpty(params, ["insecure", "allowinsecure", "allow_insecure", "skip-cert-verify", "skip_cert_verify"]))
        let fp = normalizeFingerprint(firstNonEmpty(params, ["fp", "fingerprint", "client-fingerprint", "client_fingerprint"]), requiredForReality: false)

        var outbound: [String: Any] = [
            "type": "anytls",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "password": password,
            "tls": buildTls(
                serverName: firstNonEmpty(params, ["sni", "servername", "peer"]) ?? host,
                insecure: insecure,
                alpn: firstNonEmpty(params, ["alpn"]),
                fp: fp,
                realityPub: nil,
                realitySid: nil
            )
        ]
        if let checkInterval = formatGoDuration(firstNonEmpty(params, ["idle_session_check_interval", "idle-session-check-interval"])) {
            outbound["idle_session_check_interval"] = checkInterval
        }
        if let idleTimeout = formatGoDuration(firstNonEmpty(params, ["idle_session_timeout", "idle-session-timeout"])) {
            outbound["idle_session_timeout"] = idleTimeout
        }
        if let minIdleStr = firstNonEmpty(params, ["min_idle_session", "min-idle-session"]),
           let minIdle = Int(minIdleStr), minIdle >= 0 {
            outbound["min_idle_session"] = minIdle
        }
        return ProxyNode(name: name, protocol: .anytls, server: host, port: port, rawUri: raw, singBoxOutboundJson: toJson(outbound))
    }

    /// Supports residential SOCKS5 raw lines: `host:port:user:pass` or `host:port:user:pass#name`.
    private static func tryParsePlainSocks5Line(_ raw: String) -> ProxyNode? {
        guard !raw.contains(" "), !raw.contains("/") else { return nil }
        let fragSplit = raw.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        let mainPart = String(fragSplit[0])
        let customName = fragSplit.count > 1 ? String(fragSplit[1]).removingPercentEncoding?.nilIfEmpty ?? String(fragSplit[1]).nilIfEmpty : nil
        let parts = mainPart.split(separator: ":", maxSplits: 3, omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 4,
              let port = Int(parts[1]), (1...65535).contains(port),
              !parts[0].isEmpty, parts[0].contains("."), !parts[2].isEmpty else {
            return nil
        }
        let host = parts[0]
        let username = parts[2]
        let password = parts[3]
        var outbound: [String: Any] = [
            "type": "socks",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "version": "5",
            "username": username
        ]
        if !password.isEmpty { outbound["password"] = password }
        return ProxyNode(name: customName ?? "SOCKS5-\(host):\(port)", protocol: .socks5, server: host, port: port, rawUri: raw, singBoxOutboundJson: toJson(outbound))
    }

    private static func parseSocks5(_ raw: String) throws -> ProxyNode {
        // Support full Base64 Shadowrocket/v2rayN format: socks://BASE64(user:pass@host:port)#name
        let fragSplit = raw.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        let mainUri = String(fragSplit[0])
        let fragmentName = fragSplit.count > 1 ? (String(fragSplit[1]).removingPercentEncoding?.nilIfEmpty ?? String(fragSplit[1]).nilIfEmpty) : nil
        if let schemeEnd = mainUri.range(of: "://") {
            let body = String(mainUri[schemeEnd.upperBound...])
            if !body.contains("@") && !body.contains(":"),
               let decoded = decodeBase64(body), decoded.contains(":") {
                let rebuilt = "socks5://\(decoded)" + (fragmentName.map { "#\($0)" } ?? "")
                return try parseSocks5(rebuilt)
            }
        }

        let (compsOpt, parsedFragment) = splitUriAndFragment(raw)
        guard let comps = compsOpt, let host = comps.host?.nilIfEmpty else {
            throw err("SOCKS5 缺少服务器")
        }
        let port = comps.port ?? 1080
        let name = parsedFragment ?? fragmentName ?? "SOCKS5-\(host):\(port)"
        var outbound: [String: Any] = [
            "type": "socks",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "version": "5"
        ]
        var username = comps.user?.removingPercentEncoding
        var password = comps.password?.removingPercentEncoding
        // Support Shadowrocket `socks://BASE64(user:pass)@host:port` where user holds base64(u:p) and password is nil.
        if let u = username, !u.isEmpty, (password == nil || password?.isEmpty == true),
           let decoded = decodeBase64(u), decoded.contains(":") {
            let up = decoded.split(separator: ":", maxSplits: 1)
            if up.count == 2 {
                username = String(up[0])
                password = String(up[1])
            }
        }
        if let u = username, !u.isEmpty { outbound["username"] = u }
        if let p = password, !p.isEmpty { outbound["password"] = p }
        return ProxyNode(name: name, protocol: .socks5, server: host, port: port, rawUri: raw, singBoxOutboundJson: toJson(outbound))
    }

    private static func parseHttp(_ raw: String) throws -> ProxyNode {
        let (compsOpt, fragmentName) = splitUriAndFragment(raw)
        guard let comps = compsOpt, let host = comps.host?.nilIfEmpty else {
            throw err("HTTP 代理缺少服务器")
        }
        let isHttps = comps.scheme?.lowercased() == "https"
        let port = comps.port ?? (isHttps ? 443 : 8080)
        let name = fragmentName ?? "HTTP-\(host):\(port)"
        var outbound: [String: Any] = [
            "type": "http",
            "tag": "proxy",
            "server": host,
            "server_port": port
        ]
        if let u = comps.user?.removingPercentEncoding, !u.isEmpty { outbound["username"] = u }
        if let p = comps.password?.removingPercentEncoding, !p.isEmpty { outbound["password"] = p }
        if isHttps {
            outbound["tls"] = buildTls(serverName: host, insecure: false, alpn: nil, fp: nil, realityPub: nil, realitySid: nil)
        }
        return ProxyNode(name: name, protocol: .http, server: host, port: port, rawUri: raw, singBoxOutboundJson: toJson(outbound))
    }

    private static func parseRawSingBoxJson(_ rawJson: String) -> ParseBatchResult {
        guard let data = rawJson.data(using: .utf8),
              let elem = try? JSONSerialization.jsonObject(with: data) else {
            return ParseBatchResult(nodes: [], errors: ["JSON 解析失败"])
        }

        let objects: [[String: Any]]
        if let arr = elem as? [[String: Any]] {
            objects = arr
        } else if let dict = elem as? [String: Any], let outs = dict["outbounds"] as? [[String: Any]] {
            objects = outs.filter {
                let t = ($0["type"] as? String ?? "").lowercased()
                return !["direct", "block", "dns", "selector", "urltest"].contains(t)
            }
        } else if let dict = elem as? [String: Any], dict["type"] != nil {
            objects = [dict]
        } else {
            return ParseBatchResult(nodes: [], errors: ["未找到有效的 sing-box outbound"])
        }

        let nodes: [ProxyNode] = objects.enumerated().map { idx, obj in
            var norm = obj
            norm["tag"] = "proxy"
            let type = (obj["type"] as? String ?? "custom").lowercased()
            let server = obj["server"] as? String ?? "custom"
            let port = obj["server_port"] as? Int ?? 0
            let name = (obj["tag"] as? String)?.nilIfEmpty ?? "\(type)-\(idx + 1)"
            let proto: ProxyProtocol
            switch type {
            case "vless": proto = .vless
            case "vmess": proto = .vmess
            case "trojan": proto = .trojan
            case "shadowsocks": proto = .shadowsocks
            case "hysteria2": proto = .hysteria2
            case "tuic": proto = .tuic
            case "anytls": proto = .anytls
            case "socks": proto = .socks5
            case "http": proto = .http
            default: proto = .rawSingBox
            }
            return ProxyNode(name: name, protocol: proto, server: server, port: port, rawUri: toJson(norm), singBoxOutboundJson: toJson(norm))
        }
        return ParseBatchResult(nodes: nodes, errors: [])
    }

    private static func normalizeVlessFlow(_ raw: String?) -> String? {
        guard let flow = raw?.nilIfEmpty else { return nil }
        let low = flow.lowercased()
        if low == "none" { return nil }
        if low == "xtls-rprx-vision-udp443" { return "xtls-rprx-vision" }
        return flow
    }

    private static func normalizeFingerprint(_ raw: String?, requiredForReality: Bool) -> String? {
        if let fp = raw?.nilIfEmpty?.lowercased(), fp != "none" {
            if fp == "random" {
                return requiredForReality ? "chrome" : "randomized"
            }
            return fp
        }
        return requiredForReality ? "chrome" : nil
    }

    private static func normalizeShortId(_ raw: String?) -> String? {
        guard let sid = raw?.nilIfEmpty else { return nil }
        return sid.count % 2 == 1 ? "0" + sid : sid
    }

    private static func formatGoDuration(_ raw: String?) -> String? {
        guard let v = raw?.nilIfEmpty else { return nil }
        if v.allSatisfy({ $0.isNumber }) {
            return "\(v)s"
        }
        return v
    }

    private static func buildTls(
        serverName: String?,
        insecure: Bool,
        alpn: String?,
        fp: String?,
        realityPub: String?,
        realitySid: String?
    ) -> [String: Any] {
        var tls: [String: Any] = ["enabled": true]
        if let sni = serverName?.nilIfEmpty { tls["server_name"] = sni }
        if insecure { tls["insecure"] = true }
        if let alpn = alpn?.nilIfEmpty {
            let list = alpn.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            if !list.isEmpty { tls["alpn"] = list }
        }
        if let fp = fp?.nilIfEmpty {
            tls["utls"] = ["enabled": true, "fingerprint": fp]
        }
        if let pub = realityPub?.nilIfEmpty {
            var r: [String: Any] = ["enabled": true, "public_key": pub]
            if let sid = realitySid?.nilIfEmpty { r["short_id"] = sid }
            tls["reality"] = r
        }
        return tls
    }

    private static func buildTransport(type: String, headerType: String, path: String?, hostHeader: String?, serviceName: String?) -> [String: Any]? {
        switch type {
        case "ws", "websocket":
            var tr: [String: Any] = ["type": "ws"]
            let (cleanPath, maxEd) = splitWsEarlyData(path)
            if let cleanPath, !cleanPath.isEmpty { tr["path"] = cleanPath }
            if let host = hostHeader?.nilIfEmpty { tr["headers"] = ["Host": host] }
            if let maxEd, maxEd > 0 {
                tr["max_early_data"] = maxEd
                tr["early_data_header_name"] = "Sec-WebSocket-Protocol"
            }
            return tr
        case "grpc":
            var tr: [String: Any] = ["type": "grpc"]
            if let svc = serviceName?.nilIfEmpty { tr["service_name"] = svc }
            return tr
        case "httpupgrade":
            var tr: [String: Any] = ["type": "httpupgrade"]
            if let path = path?.nilIfEmpty { tr["path"] = path }
            if let host = hostHeader?.nilIfEmpty { tr["host"] = host }
            return tr
        case "h2", "http":
            var tr: [String: Any] = ["type": "http"]
            if let path = path?.nilIfEmpty { tr["path"] = path }
            if let host = hostHeader?.nilIfEmpty { tr["host"] = [host] }
            return tr
        case "tcp":
            if headerType == "http" {
                var tr: [String: Any] = ["type": "http"]
                if let path = path?.nilIfEmpty { tr["path"] = path }
                if let host = hostHeader?.nilIfEmpty { tr["host"] = [host] }
                return tr
            }
            return nil
        default:
            return nil
        }
    }

    private static func splitWsEarlyData(_ rawPath: String?) -> (String?, Int?) {
        guard let rawPath = rawPath?.nilIfEmpty else { return (nil, nil) }
        guard let range = rawPath.range(of: "?ed=") else { return (rawPath, nil) }
        let base = String(rawPath[..<range.lowerBound])
        let tail = String(rawPath[range.upperBound...]).split(separator: "&").first.map(String.init)
        return (base.isEmpty ? "/" : base, tail.flatMap(Int.init))
    }

    private static func queryDict(_ comps: URLComponents) -> [String: String] {
        var dict: [String: String] = [:]
        for item in comps.queryItems ?? [] {
            if let v = item.value?.nilIfEmpty {
                dict[item.name.lowercased()] = v
            }
        }
        return dict
    }

    private static func firstNonEmpty(_ dict: [String: String], _ keys: [String]) -> String? {
        for key in keys {
            if let val = dict[key.lowercased()]?.nilIfEmpty {
                return val
            }
        }
        return nil
    }

    private static func splitHostPort(_ hp: String) throws -> (String, Int) {
        if hp.hasPrefix("["), let end = hp.firstIndex(of: "]") {
            let h = String(hp[hp.index(after: hp.startIndex)..<end])
            let rest = hp[hp.index(after: end)...]
            let p = Int(rest.replacingOccurrences(of: ":", with: "")) ?? 0
            guard p > 0 else { throw err("无效端口") }
            return (h, p)
        }
        guard let idx = hp.lastIndex(of: ":") else { throw err("无效地址端口: \(hp)") }
        let h = String(hp[..<idx])
        let p = Int(hp[hp.index(after: idx)...]) ?? 0
        guard p > 0 else { throw err("无效端口") }
        return (h, p)
    }

    private static func decodeBase64(_ input: String) -> String? {
        var s = input
            .replacingOccurrences(of: "\n", with: "")
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = s.count % 4
        if rem == 2 { s += "==" } else if rem == 3 { s += "=" }
        guard let data = Data(base64Encoded: s) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private static func isTruthy(_ v: String?) -> Bool {
        guard let v = v?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else { return false }
        return v == "1" || v == "true" || v == "yes"
    }

    private static func toJson(_ obj: [String: Any]) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: obj),
              let s = String(data: data, encoding: .utf8) else { return "{}" }
        return s
    }

    private static func err(_ msg: String) -> NSError {
        NSError(domain: "NodeUriParser", code: 1, userInfo: [NSLocalizedDescriptionKey: msg])
    }
}

private extension String {
    var nilIfEmpty: String? {
        let t = trimmingCharacters(in: .whitespacesAndNewlines)
        return t.isEmpty ? nil : t
    }
}
