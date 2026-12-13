import SwiftUI
import UIKit

private let vpnRiskyKeywords = [
    "香港", "hong kong", "hongkong", "🇭🇰", " hk", "hk ", "hk-", "-hk", "hk_", "hk0", "hk1",
    "澳门", "macau", "🇲🇴", "中国", "回国", "大陆", "俄罗斯", "russia", "🇷🇺",
    "剩余流量", "套餐到期", "过期时间", "官网", "失联", "重置", "续费", "公告"
]

private func isVpnRiskyName(_ name: String) -> Bool {
    let low = name.lowercased()
    return vpnRiskyKeywords.contains { low.contains($0) }
}

private enum FrontProxyPickerTarget: Identifiable {
    case node(UUID)
    case subscription(UUID)

    var id: String {
        switch self {
        case .node(let id): return "node-\(id.uuidString)"
        case .subscription(let id): return "sub-\(id.uuidString)"
        }
    }
}

struct NodesView: View {
    @ObservedObject var engine: VpnManagerEngine
    @Binding var selectedTab: Int

    @State private var showImport = false
    @State private var importTab = 0
    @State private var prefillUrl = ""
    @State private var searchQuery = ""
    @State private var hideRisky = true
    @State private var subFilter: UUID? = nil
    @State private var banner: (Bool, String)? = nil
    @State private var testingIds: Set<UUID> = []
    @State private var refreshingSubs: Set<UUID> = []
    @State private var inspectedNodeId: UUID? = nil
    @State private var frontPickerTarget: FrontProxyPickerTarget? = nil

    private var filtered: [ProxyNode] {
        engine.nodes.filter { n in
            let ms = subFilter == nil || n.subscriptionId == subFilter
            let mr = !hideRisky || !isVpnRiskyName(n.name)
            let mq = searchQuery.isEmpty || n.name.localizedCaseInsensitiveContains(searchQuery) || n.server.localizedCaseInsensitiveContains(searchQuery)
            return ms && mr && mq
        }
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 10) {
                HStack(spacing: 8) {
                    Button {
                        importTab = 0; prefillUrl = ""; showImport = true
                    } label: {
                        Label("添加机场订阅", systemImage: "icloud.and.arrow.down")
                            .font(.caption.bold()).frame(maxWidth: .infinity).padding(.vertical, 9)
                            .background(VpnTheme.accentTeal).foregroundStyle(VpnTheme.bgDark).clipShape(RoundedRectangle(cornerRadius: 10))
                    }
                    Button {
                        let text = (UIPasteboard.general.string ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                        if text.isEmpty { banner = (false, "剪贴板为空") }
                        else if text.lowercased().hasPrefix("https://") && !text.contains("\n") {
                            importTab = 0; prefillUrl = text; showImport = true
                        } else if text.lowercased().hasPrefix("http://") && !text.contains("\n") {
                            banner = (false, "仅支持 HTTPS 机场订阅链接，请将链接改为 https://")
                        } else {
                            let res = engine.importNodesFromText(text)
                            banner = res.nodes.isEmpty ? (false, res.errors.first ?? "无法识别") : (true, "成功导入 \(res.nodes.count) 个节点")
                        }
                    } label: {
                        Label("剪贴板导入", systemImage: "doc.on.clipboard")
                            .font(.caption.bold()).frame(maxWidth: .infinity).padding(.vertical, 9)
                            .background(VpnTheme.cardDark).foregroundStyle(VpnTheme.textPrimary).clipShape(RoundedRectangle(cornerRadius: 10))
                    }
                }
                .padding(.horizontal)

                if let error = engine.catalogError {
                    HStack(spacing: 8) {
                        Text(error).foregroundStyle(VpnTheme.killRed).font(.caption)
                        Spacer()
                        Button("重建凭据库") { engine.resetCatalogAfterError() }
                            .font(.caption2.bold())
                            .padding(.horizontal, 8).padding(.vertical, 5)
                            .background(VpnTheme.killRedBg).foregroundStyle(VpnTheme.killRed)
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                    }
                    .padding(.horizontal)
                }
                if let b = banner {
                    Text(b.1).font(.caption).foregroundStyle(b.0 ? VpnTheme.shieldGreen : VpnTheme.killRed)
                        .frame(maxWidth: .infinity, alignment: .leading).padding(8)
                        .background(b.0 ? VpnTheme.shieldGreenBg : VpnTheme.killRedBg).clipShape(RoundedRectangle(cornerRadius: 8))
                        .padding(.horizontal)
                }

                ScrollView {
                    LazyVStack(spacing: 10) {
                        ForEach(engine.subscriptions) { sub in
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("\(sub.name) (\(sub.nodeCount)节点)").font(.subheadline.bold()).foregroundStyle(VpnTheme.textPrimary)
                                        if let total = sub.totalBytes, total > 0 {
                                            let used = (Double(sub.uploadBytes ?? 0) + Double(sub.downloadBytes ?? 0)) / 1_073_741_824.0
                                            Text(String(format: "已用 %.1fGB / %.1fGB", used, Double(total) / 1_073_741_824.0))
                                                .font(.caption2).foregroundStyle(VpnTheme.textSecondary)
                                        }
                                    }
                                    Spacer()
                                    Button {
                                        frontPickerTarget = .subscription(sub.id)
                                    } label: {
                                        Label("前置", systemImage: "arrow.triangle.branch")
                                            .font(.caption2.bold())
                                            .padding(.horizontal, 8).padding(.vertical, 5)
                                            .background(sub.defaultFrontProxyNodeId != nil ? VpnTheme.accentTealBg : VpnTheme.surfaceDark)
                                            .foregroundStyle(sub.defaultFrontProxyNodeId != nil ? VpnTheme.accentTeal : VpnTheme.textSecondary)
                                            .clipShape(RoundedRectangle(cornerRadius: 7))
                                    }
                                    Button {
                                        refreshingSubs.insert(sub.id)
                                        Task {
                                            do {
                                                let (u, c) = try await engine.refreshSubscription(sub.id)
                                                banner = (true, "「\(u.name)」已更新 \(c) 个节点")
                                            } catch {
                                                banner = (false, error.localizedDescription)
                                            }
                                            refreshingSubs.remove(sub.id)
                                        }
                                    } label: {
                                        if refreshingSubs.contains(sub.id) { ProgressView().scaleEffect(0.8) }
                                        else { Image(systemName: "arrow.clockwise").foregroundStyle(VpnTheme.shieldGreen) }
                                    }
                                    .padding(.leading, 6)
                                    .disabled(refreshingSubs.contains(sub.id))
                                    Button { engine.deleteSubscription(sub.id) } label: {
                                        Image(systemName: "trash").foregroundStyle(VpnTheme.textSecondary)
                                    }.padding(.leading, 8)
                                }
                                if let subFrontId = sub.defaultFrontProxyNodeId {
                                    if let front = engine.nodes.first(where: { $0.id == subFrontId }) {
                                        Label("全订阅前置: \(front.name) → 机场落地（零回退）", systemImage: "arrow.triangle.branch")
                                            .font(.caption2.bold())
                                            .foregroundStyle(VpnTheme.accentTeal)
                                            .lineLimit(1)
                                    } else {
                                        Label("全订阅前置已失效（已禁止直连落地，请点「前置」重选）", systemImage: "exclamationmark.triangle.fill")
                                            .font(.caption2.bold())
                                            .foregroundStyle(VpnTheme.killRed)
                                            .lineLimit(1)
                                    }
                                }
                            }
                            .padding(12).background(VpnTheme.cardDark).clipShape(RoundedRectangle(cornerRadius: 12))
                        }

                        if !engine.nodes.isEmpty {
                            TextField("搜索节点（台湾/美国/日本/新加坡）", text: $searchQuery)
                                .padding(9).background(VpnTheme.surfaceDark).clipShape(RoundedRectangle(cornerRadius: 10))
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 8) {
                                    chip(hideRisky ? "已隐藏香港/提示" : "显示全部", active: hideRisky) { hideRisky.toggle() }
                                    chip("全部 (\(engine.nodes.count))", active: subFilter == nil) { subFilter = nil }
                                    ForEach(engine.subscriptions) { s in
                                        chip("\(s.name) (\(s.nodeCount))", active: subFilter == s.id) { subFilter = s.id }
                                    }
                                }
                            }
                        }

                        ForEach(filtered) { node in
                            let testing = testingIds.contains(node.id)
                            let isSelected = engine.activeNodeId == node.id
                            let isProtected = isSelected && engine.snapshot.status == .protected
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    Text(node.protocol.label).font(.caption2.bold()).padding(.horizontal, 6).padding(.vertical, 2)
                                        .background(VpnTheme.accentTealBg).foregroundStyle(VpnTheme.accentTeal).clipShape(RoundedRectangle(cornerRadius: 5))
                                    Text(node.name).font(.subheadline.bold()).foregroundStyle(VpnTheme.textPrimary).lineLimit(1)
                                    Spacer()
                                    if isProtected {
                                        Text("守护中").font(.caption2.bold()).padding(.horizontal, 6).padding(.vertical, 2)
                                            .background(VpnTheme.shieldGreenBg).foregroundStyle(VpnTheme.shieldGreen).clipShape(Capsule())
                                    } else if isSelected {
                                        Text("当前节点").font(.caption2.bold()).padding(.horizontal, 6).padding(.vertical, 2)
                                            .background(VpnTheme.accentTealBg).foregroundStyle(VpnTheme.accentTeal).clipShape(Capsule())
                                    }
                                }
                                Text("\(node.server):\(node.port)").font(.caption2).foregroundStyle(VpnTheme.textSecondary).lineLimit(1)
                                if node.frontProxyNodeId != nil {
                                    if let front = engine.frontNode(for: node) {
                                        Label("前置代理: \(front.name) → 落地（零回退）", systemImage: "arrow.triangle.branch")
                                            .font(.caption2.bold())
                                            .foregroundStyle(VpnTheme.accentTeal)
                                            .lineLimit(1)
                                    } else {
                                        Label("前置代理已失效（已禁止直连落地，请点右侧滑块重选）", systemImage: "exclamationmark.triangle.fill")
                                            .font(.caption2.bold())
                                            .foregroundStyle(VpnTheme.killRed)
                                            .lineLimit(1)
                                    }
                                }
                                if node.skipsTLSVerification { Text("此节点已关闭 TLS 证书验证").font(.caption2).foregroundStyle(VpnTheme.killRed) }
                                if let cc = node.lastExitCountry {
                                    Text("出口: \(cc) · \(node.lastExitIp ?? "") · \(node.lastLatencyMs ?? 0)ms").font(.caption2).foregroundStyle(VpnTheme.shieldGreen)
                                }
                                HStack(spacing: 8) {
                                    Button {
                                        engine.connectNodeShortcut(node.id)
                                        selectedTab = 0
                                    } label: {
                                        Text(isProtected ? "当前守护节点" : "以此节点隔离 Claude / Duet")
                                            .font(.caption.bold()).frame(maxWidth: .infinity).padding(.vertical, 7)
                                            .background(isProtected ? VpnTheme.shieldGreen : VpnTheme.accentTeal).foregroundStyle(VpnTheme.bgDark).clipShape(RoundedRectangle(cornerRadius: 8))
                                    }
                                    Button {
                                        frontPickerTarget = .node(node.id)
                                    } label: {
                                        let hasFront = node.frontProxyNodeId != nil
                                        let missingFront = hasFront && engine.frontNode(for: node) == nil
                                        Text("前置")
                                            .font(.caption.bold()).padding(.horizontal, 9).padding(.vertical, 7)
                                            .background(missingFront ? VpnTheme.killRedBg : (hasFront ? VpnTheme.accentTealBg : VpnTheme.cardDark))
                                            .foregroundStyle(missingFront ? VpnTheme.killRed : (hasFront ? VpnTheme.accentTeal : VpnTheme.textPrimary))
                                            .clipShape(RoundedRectangle(cornerRadius: 8))
                                    }
                                    Button {
                                        testingIds.insert(node.id)
                                        Task {
                                            let res = await engine.testNodeIsolated(node)
                                            banner = res.success
                                                ? (true, "\(node.name): \(res.countryCode ?? "?") (\(res.exitIp ?? "-")) \(res.latencyMs ?? 0)ms")
                                                : (false, "\(node.name) 测速失败: \(res.error ?? "")")
                                            testingIds.remove(node.id)
                                        }
                                    } label: {
                                        if testing { ProgressView().scaleEffect(0.75).frame(width: 44, height: 30) }
                                        else {
                                            Text("测速").font(.caption.bold()).padding(.horizontal, 10).padding(.vertical, 7)
                                                .background(VpnTheme.cardDark).foregroundStyle(VpnTheme.textPrimary).clipShape(RoundedRectangle(cornerRadius: 8))
                                        }
                                    }.disabled(testing)
                                    Button { inspectedNodeId = node.id } label: {
                                        Image(systemName: "slider.horizontal.3").frame(width: 28, height: 30).foregroundStyle(VpnTheme.textSecondary)
                                    }
                                    Button { engine.deleteNode(node.id) } label: {
                                        Image(systemName: "trash").frame(width: 28, height: 30).foregroundStyle(VpnTheme.textSecondary)
                                    }
                                }
                            }
                            .padding(12).background(VpnTheme.surfaceDark)
                            .overlay(RoundedRectangle(cornerRadius: 12).stroke(isProtected ? VpnTheme.shieldGreen.opacity(0.7) : VpnTheme.borderDark, lineWidth: isProtected ? 1.2 : 1))
                            .clipShape(RoundedRectangle(cornerRadius: 12))
                        }
                    }
                    .padding(.horizontal).padding(.bottom, 16)
                }
            }
            .background(VpnTheme.bgDark.ignoresSafeArea())
            .navigationTitle("节点与机场订阅")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button { importTab = 1; showImport = true } label: { Image(systemName: "plus") }.tint(VpnTheme.accentTeal)
                }
            }
            .sheet(isPresented: $showImport) {
                VpnImportSheet(initialTab: importTab, prefillUrl: prefillUrl, engine: engine) { message in
                    banner = (true, message)
                    showImport = false
                }
            }
            .sheet(isPresented: Binding(
                get: { inspectedNodeId != nil },
                set: { if !$0 { inspectedNodeId = nil } }
            )) {
                if let nid = inspectedNodeId, let node = engine.nodes.first(where: { $0.id == nid }) {
                    NodeInspectorSheet(node: node, engine: engine)
                }
            }
            .sheet(item: $frontPickerTarget) { target in
                FrontProxyPickerSheet(target: target, engine: engine) { msg in
                    banner = (true, msg)
                }
            }
        }
    }

    private func chip(_ title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title).font(.caption2.bold()).padding(.horizontal, 10).padding(.vertical, 6)
                .background(active ? VpnTheme.accentTealBg : VpnTheme.cardDark)
                .foregroundStyle(active ? VpnTheme.accentTeal : VpnTheme.textSecondary)
                .clipShape(Capsule())
        }
    }
}

private struct VpnImportSheet: View {
    let initialTab: Int
    let prefillUrl: String
    @ObservedObject var engine: VpnManagerEngine
    let onFinish: (String) -> Void
    @Environment(\.dismiss) private var dismiss

    @State private var tab = 0
    @State private var allowDirect = true
    @State private var subName = ""
    @State private var subUrl = ""
    @State private var rawText = ""
    @State private var loading = false
    @State private var importError: String?

    var body: some View {
        NavigationStack {
            Form {
                Picker("导入方式", selection: $tab) {
                    Text("机场订阅").tag(0)
                    Text("链接 / YAML").tag(1)
                }.pickerStyle(.segmented)
                if tab == 0 {
                    Section("机场订阅 URL (Clash YAML / V2Ray Base64)") {
                        Toggle("未连接时允许直接下载订阅", isOn: $allowDirect)
                        TextField("订阅名称 (可选)", text: $subName)
                        TextField("https://...", text: $subUrl).textInputAutocapitalization(.never).autocorrectionDisabled()
                    }
                } else {
                    Section("粘贴节点链接、SOCKS5 (ip:port:user:pass) 或 Clash YAML") {
                        TextEditor(text: $rawText).frame(minHeight: 160).font(.caption.monospaced())
                    }
                }
                if let importError {
                    Text(importError).foregroundStyle(VpnTheme.killRed)
                }
            }
            .interactiveDismissDisabled(loading)
            .navigationTitle("导入机场订阅 / 节点")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("取消") { dismiss() }.disabled(loading) }
                ToolbarItem(placement: .confirmationAction) {
                    Button(loading ? "拉取中..." : "导入") {
                        importError = nil
                        if tab == 0 {
                            loading = true
                            Task {
                                defer { loading = false }
                                do {
                                    let (s, c) = try await engine.addAndSyncSubscription(name: subName, url: subUrl, allowDirectBootstrap: allowDirect)
                                    onFinish("已导入订阅「\(s.name)」共 \(c) 个节点")
                                } catch {
                                    importError = error.localizedDescription
                                }
                            }
                        } else {
                            let res = engine.importNodesFromText(rawText)
                            if res.nodes.isEmpty {
                                importError = res.errors.first ?? "解析失败"
                            } else {
                                onFinish("成功导入 \(res.nodes.count) 个节点")
                            }
                        }
                    }.disabled(loading)
                }
            }
            .onAppear { tab = initialTab; subUrl = prefillUrl }
        }
    }
}

private struct NodeInspectorSheet: View {
    let node: ProxyNode
    @ObservedObject var engine: VpnManagerEngine
    @Environment(\.dismiss) private var dismiss
    @State private var probeStatus: (Bool, String)? = nil
    @State private var probing = false
    @State private var showFrontPicker = false

    private var liveNode: ProxyNode {
        engine.nodes.first(where: { $0.id == node.id }) ?? node
    }

    private var parsedOutbound: [String: Any] {
        guard let data = liveNode.singBoxOutboundJson.data(using: .utf8),
              let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return [:] }
        return obj
    }

    private var tlsDict: [String: Any]? { parsedOutbound["tls"] as? [String: Any] }
    private var hasTls: Bool { tlsDict?["enabled"] as? Bool == true }
    private var hasReality: Bool { (tlsDict?["reality"] as? [String: Any])?["enabled"] as? Bool == true }
    private var currentFingerprint: String {
        ((tlsDict?["utls"] as? [String: Any])?["fingerprint"] as? String)?.lowercased() ?? (hasReality ? "chrome" : "")
    }
    private let realityFingerprintOptions: [(id: String, label: String)] = [
        ("chrome", "chrome（推荐 · 支持 Xray ML-KEM）"),
        ("firefox", "firefox"),
        ("safari", "safari"),
        ("ios", "ios"),
        ("edge", "edge"),
        ("randomized", "randomized")
    ]

    private var redactedPrettyJson: String {
        var copy = parsedOutbound
        for secretKey in ["uuid", "password", "username"] where copy[secretKey] != nil {
            copy[secretKey] = "***"
        }
        if var obfs = copy["obfs"] as? [String: Any], obfs["password"] != nil {
            obfs["password"] = "***"
            copy["obfs"] = obfs
        }
        guard let data = try? JSONSerialization.data(withJSONObject: copy, options: [.prettyPrinted, .sortedKeys]),
              let text = String(data: data, encoding: .utf8) else {
            return "{}"
        }
        return text
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("节点信息") {
                    LabeledContent("名称", value: liveNode.name)
                    LabeledContent("协议", value: liveNode.protocol.label)
                    LabeledContent("地址", value: "\(liveNode.server):\(liveNode.port)")
                    if let flow = parsedOutbound["flow"] as? String {
                        LabeledContent("Flow", value: flow)
                    }
                    if let sni = tlsDict?["server_name"] as? String {
                        LabeledContent("TLS SNI", value: sni)
                    }
                    if let reality = tlsDict?["reality"] as? [String: Any], reality["enabled"] as? Bool == true {
                        let sid = (reality["short_id"] as? String) ?? ""
                        LabeledContent("Reality", value: "已启用 (short_id 长度 \(sid.count))")
                    }
                    if !currentFingerprint.isEmpty {
                        LabeledContent("uTLS 指纹", value: currentFingerprint)
                    }
                }

                Section("前置代理 / 链式转发（防直连零回退）") {
                    if engine.isUsedAsFrontProxy(liveNode.id) {
                        Text("此节点已被其他落地节点选作前置代理，不支持再嵌套绑定前置代理。")
                            .font(.caption)
                            .foregroundStyle(VpnTheme.warnAmber)
                    } else {
                        Button { showFrontPicker = true } label: {
                            HStack {
                                Text("前置代理节点").foregroundStyle(VpnTheme.textPrimary)
                                Spacer()
                                if let front = engine.frontNode(for: liveNode) {
                                    Text(front.name).font(.caption.bold()).foregroundStyle(VpnTheme.accentTeal).lineLimit(1)
                                } else if liveNode.frontProxyNodeId != nil {
                                    Text("已失效（需重选）").font(.caption.bold()).foregroundStyle(VpnTheme.killRed)
                                } else {
                                    Text("无（直接连接）").font(.caption).foregroundStyle(VpnTheme.textSecondary)
                                }
                                Image(systemName: "chevron.right").font(.caption2).foregroundStyle(VpnTheme.textSecondary)
                            }
                        }

                        if liveNode.frontProxyNodeId != nil {
                            if let front = engine.frontNode(for: liveNode) {
                                Text("当前链路：前置「\(front.name)」→ 落地「\(liveNode.name)」")
                                    .font(.caption.bold())
                                    .foregroundStyle(VpnTheme.accentTeal)
                            } else {
                                Text("原绑定前置代理已被删除！已禁止直接连接落地节点，请重新选择前置代理或切回「无」。")
                                    .font(.caption.bold())
                                    .foregroundStyle(VpnTheme.killRed)
                            }
                        }

                        Text("支持全部机场协议（VLESS/VMess/Trojan/SS/AnyTLS/Hy2/TUIC）与 SOCKS5 作为落地节点。通过 sing-box 严格 detour 链式转发：前置连不上落地时直接断流并触发黑洞熔断，绝对不会回退走前置代理直接向 Claude 发送请求。")
                            .font(.caption2)
                            .foregroundStyle(VpnTheme.textSecondary)
                    }
                }

                if hasReality {
                    Section("REALITY uTLS 指纹") {
                        Picker("客户端指纹", selection: Binding(
                            get: {
                                let cur = currentFingerprint
                                return realityFingerprintOptions.contains(where: { $0.id == cur }) ? cur : "chrome"
                            },
                            set: { engine.setNodeUtlsFingerprint(nodeId: node.id, fingerprint: $0) }
                        )) {
                            ForEach(realityFingerprintOptions, id: \.id) { opt in
                                Text(opt.label).tag(opt.id)
                            }
                        }
                        Text("Xray-core v26.9.8+ REALITY 服务端强制要求后量子 X25519MLKEM768 密钥交换，请优先使用 chrome 指纹。")
                            .font(.caption2)
                            .foregroundStyle(VpnTheme.textSecondary)
                    }
                }

                if hasTls && !hasReality {
                    Section("TLS 证书校验") {
                        Toggle("跳过 TLS 证书验证 (skip-cert-verify)", isOn: Binding(
                            get: { liveNode.skipsTLSVerification },
                            set: { engine.setNodeSkipTlsVerification(nodeId: liveNode.id, skip: $0) }
                        ))
                        .tint(VpnTheme.warnAmber)
                        Text("仅在机场使用自签证书或纯 IP TLS 节点且在 Surge 中开启了 skip-cert-verify 时启用。")
                            .font(.caption2)
                            .foregroundStyle(VpnTheme.textSecondary)
                    }
                }

                Section("诊断测速") {
                    Button {
                        probing = true
                        probeStatus = nil
                        Task {
                            let res = await engine.testNodeIsolated(liveNode)
                            probeStatus = res.success
                                ? (true, "通过：\(res.countryCode ?? "?") · \(res.exitIp ?? "-") (\(res.latencyMs ?? 0)ms)")
                                : (false, res.error ?? "测速失败")
                            probing = false
                        }
                    } label: {
                        HStack {
                            Text(probing ? "正在通过 sing-box 探测..." : "立即测速并查看内核诊断")
                            Spacer()
                            if probing { ProgressView().scaleEffect(0.8) }
                        }
                    }
                    .disabled(probing)

                    if let probeStatus {
                        Text(probeStatus.1)
                            .font(.caption)
                            .foregroundStyle(probeStatus.0 ? VpnTheme.shieldGreen : VpnTheme.killRed)
                            .textSelection(.enabled)
                    }
                }

                Section("sing-box Outbound（已脱敏）") {
                    Text(redactedPrettyJson)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(VpnTheme.textSecondary)
                        .textSelection(.enabled)
                }
            }
            .navigationTitle("节点配置 / 前置代理 / 诊断")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
            .sheet(isPresented: $showFrontPicker) {
                FrontProxyPickerSheet(target: .node(liveNode.id), engine: engine) { _ in }
            }
        }
    }
}

private struct FrontProxyPickerSheet: View {
    let target: FrontProxyPickerTarget
    @ObservedObject var engine: VpnManagerEngine
    let onPicked: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var query = ""

    private var titleText: String {
        switch target {
        case .node(let id):
            let name = engine.nodes.first(where: { $0.id == id })?.name ?? "节点"
            return "选择前置代理 · \(name)"
        case .subscription(let id):
            let name = engine.subscriptions.first(where: { $0.id == id })?.name ?? "订阅"
            return "全订阅前置代理 · \(name)"
        }
    }

    private var currentFrontId: UUID? {
        switch target {
        case .node(let id):
            return engine.nodes.first(where: { $0.id == id })?.frontProxyNodeId
        case .subscription(let id):
            return engine.subscriptions.first(where: { $0.id == id })?.defaultFrontProxyNodeId
        }
    }

    private var blockedByDownstream: Bool {
        if case .node(let id) = target {
            return engine.isUsedAsFrontProxy(id)
        }
        return false
    }

    private var candidates: [ProxyNode] {
        let base: [ProxyNode]
        switch target {
        case .node(let id):
            if let landing = engine.nodes.first(where: { $0.id == id }) {
                base = engine.eligibleFrontNodes(for: landing)
            } else {
                base = []
            }
        case .subscription:
            base = engine.nodes.filter { $0.frontProxyNodeId == nil }
        }
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return base }
        return base.filter {
            $0.name.localizedCaseInsensitiveContains(q)
                || $0.server.localizedCaseInsensitiveContains(q)
                || $0.protocol.label.localizedCaseInsensitiveContains(q)
                || ($0.lastExitCountry?.localizedCaseInsensitiveContains(q) ?? false)
        }
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Text("严格单向 detour（前置 → 落地）：若前置连不上落地节点，直接断流并触发黑洞熔断，绝对不会回退走前置节点直接访问 Claude。注意：国内中转入口节点可能拒绝海外前置 IP，请优先用海外直连/落地型机场节点或家宽 SOCKS5。")
                        .font(.caption2)
                        .foregroundStyle(VpnTheme.textSecondary)
                }

                if blockedByDownstream {
                    Section {
                        Text("此节点已被其他落地节点选作前置代理，不支持再嵌套绑定前置代理。")
                            .font(.caption)
                            .foregroundStyle(VpnTheme.warnAmber)
                    }
                } else {
                    Section {
                        Button {
                            applySelection(nil)
                        } label: {
                            HStack {
                                Text("无（直接连接，不走前置代理）").foregroundStyle(VpnTheme.textPrimary)
                                Spacer()
                                if currentFrontId == nil {
                                    Image(systemName: "checkmark").foregroundStyle(VpnTheme.accentTeal)
                                }
                            }
                        }
                    }

                    Section("可选前置节点（\(candidates.count)）") {
                        TextField("搜索前置节点（如 新加坡 / Skyline / VLESS）", text: $query)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        ForEach(candidates) { candidate in
                            Button {
                                applySelection(candidate.id)
                            } label: {
                                HStack(spacing: 8) {
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: 6) {
                                            Text(candidate.protocol.label)
                                                .font(.caption2.bold())
                                                .padding(.horizontal, 5).padding(.vertical, 1)
                                                .background(VpnTheme.accentTealBg)
                                                .foregroundStyle(VpnTheme.accentTeal)
                                                .clipShape(RoundedRectangle(cornerRadius: 4))
                                            Text(candidate.name)
                                                .font(.subheadline)
                                                .foregroundStyle(VpnTheme.textPrimary)
                                                .lineLimit(1)
                                        }
                                        HStack(spacing: 6) {
                                            Text("\(candidate.server):\(candidate.port)")
                                                .font(.caption2)
                                                .foregroundStyle(VpnTheme.textSecondary)
                                                .lineLimit(1)
                                            if let cc = candidate.lastExitCountry, let ip = candidate.lastExitIp {
                                                Text("\(cc) · \(ip)")
                                                    .font(.caption2)
                                                    .foregroundStyle(VpnTheme.shieldGreen)
                                            }
                                        }
                                    }
                                    Spacer()
                                    if currentFrontId == candidate.id {
                                        Image(systemName: "checkmark.circle.fill").foregroundStyle(VpnTheme.accentTeal)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle(titleText)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") { dismiss() }
                }
            }
        }
    }

    private func applySelection(_ frontId: UUID?) {
        let frontName = frontId.flatMap { id in engine.nodes.first(where: { $0.id == id })?.name }
        switch target {
        case .node(let nodeId):
            let nodeName = engine.nodes.first(where: { $0.id == nodeId })?.name ?? "节点"
            engine.setNodeFrontProxy(nodeId: nodeId, frontNodeId: frontId)
            onPicked(frontName.map { "已为「\(nodeName)」绑定前置「\($0)」" } ?? "已解除「\(nodeName)」的前置代理")
        case .subscription(let subId):
            let subName = engine.subscriptions.first(where: { $0.id == subId })?.name ?? "订阅"
            engine.setSubscriptionFrontProxy(subscriptionId: subId, frontNodeId: frontId)
            onPicked(frontName.map { "已为订阅「\(subName)」批量绑定前置「\($0)」" } ?? "已解除订阅「\(subName)」的前置代理")
        }
        dismiss()
    }
}
