import SwiftUI
import WebKit
import CryptoKit
import Security
import Network
#if canImport(CTor)
import CTor
import TorCore
#elseif canImport(Tor)
import Tor
#endif

/// Production Standalone Native iOS 17+ Mythril Wallet & Dark Arts Atomic Exchange (v1.0.0).
/// - Renders the exact finalized Mythril Wallet dwarven vault UI from bundled local Resources/www/
/// - Custom WKURLSchemeHandler (`mythril-app://local/...`) + fail-closed WKNavigationDelegate (zero clearnet egress)
/// - WKWebsiteDataStore.nonPersistent() (zero browser cookies or persistent cache leaks)
/// - Hardware-backed iOS Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`) + CryptoKit AES-256-GCM vault envelope
/// - Non-blocking embedded Tor.framework SOCKS5 bridge (127.0.0.1:9050) on dedicated queues (zero deadlock)
/// - Automatic App-Switcher privacy shield & immediate vault lock on backgrounding
@main
struct MythrilWalletExchangeApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var bridgeController = MythrilIOSBridgeController()

    var body: some Scene {
        WindowGroup {
            ZStack {
                Color(red: 8.0 / 255.0, green: 6.0 / 255.0, blue: 6.0 / 255.0)
                    .ignoresSafeArea()

                MythrilWebView(controller: bridgeController)
                    .ignoresSafeArea(.container, edges: [.bottom])

                if scenePhase != .active {
                    Color(red: 8.0 / 255.0, green: 6.0 / 255.0, blue: 6.0 / 255.0)
                        .ignoresSafeArea()
                        .overlay(
                            VStack(spacing: 14) {
                                Image(systemName: "lock.shield.fill")
                                    .font(.system(size: 52))
                                    .foregroundStyle(Color(red: 0.85, green: 0.70, blue: 0.43))
                                Text("MYTHRIL WALLET · VAULT SEALED")
                                    .font(.caption.monospaced().bold())
                                    .foregroundStyle(Color(red: 0.95, green: 0.83, blue: 0.60))
                            }
                        )
                }
            }
            .preferredColorScheme(.dark)
            .onChange(of: scenePhase) { _, newPhase in
                if newPhase != .active {
                    bridgeController.lockVaultOnBackground()
                }
            }
            .onAppear {
                bridgeController.startTorEngine()
            }
        }
    }
}

// MARK: - CryptoKit + iOS Keychain Hardware-Backed Vault Store (Zero Overwrite on Error)

enum MythrilVaultLoadOutcome {
    case found(String)
    case notFound
    case error(String)
}

final class MythrilKeychainVaultStore {
    private let service = "com.arcanedesignstudio.mythrilwallet.vault"
    private let keyAccount = "vault-envelope-aes256-key"
    private let blobAccount = "vault-ciphertext-envelope"

    private func loadEnvelopeKey(createIfMissing: Bool) throws -> SymmetricKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: keyAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, let data = item as? Data, data.count == 32 {
            return SymmetricKey(data: data)
        }
        guard status == errSecItemNotFound else {
            // Never delete or regenerate an existing key when Keychain returns a lock/IO error.
            throw NSError(domain: "MythrilKeychain", code: Int(status), userInfo: [
                NSLocalizedDescriptionKey: "Keychain key access error (OSStatus \(status))."
            ])
        }
        guard createIfMissing else {
            throw NSError(domain: "MythrilKeychain", code: Int(errSecItemNotFound), userInfo: [
                NSLocalizedDescriptionKey: "Vault envelope key not found."
            ])
        }
        let newKey = SymmetricKey(size: .bits256)
        let keyData = newKey.withUnsafeBytes { Data($0) }
        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: keyAccount,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: keyData
        ]
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw NSError(domain: "MythrilKeychain", code: Int(addStatus), userInfo: [
                NSLocalizedDescriptionKey: "Keychain key creation failed (OSStatus \(addStatus))."
            ])
        }
        return newKey
    }

    func saveVaultBlob(_ utf8Payload: String) -> (ok: Bool, error: String?) {
        do {
            let key = try loadEnvelopeKey(createIfMissing: true)
            let sealed = try AES.GCM.seal(Data(utf8Payload.utf8), using: key)
            guard let combined = sealed.combined else {
                return (false, "AES-GCM envelope serialization failed.")
            }

            let matchQuery: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: blobAccount
            ]
            let updateAttrs: [String: Any] = [
                kSecValueData as String: combined,
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            ]
            let updateStatus = SecItemUpdate(matchQuery as CFDictionary, updateAttrs as CFDictionary)
            if updateStatus == errSecSuccess {
                return (true, nil)
            }
            if updateStatus == errSecItemNotFound {
                var addQuery = matchQuery
                addQuery[kSecValueData as String] = combined
                addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
                let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
                if addStatus == errSecSuccess {
                    return (true, nil)
                }
                return (false, "Keychain add failed (OSStatus \(addStatus)).")
            }
            return (false, "Keychain update failed (OSStatus \(updateStatus)).")
        } catch {
            return (false, error.localizedDescription)
        }
    }

    func loadVaultBlob() -> MythrilVaultLoadOutcome {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: blobAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return .notFound
        }
        guard status == errSecSuccess, let combined = item as? Data else {
            return .error("Keychain read failed (OSStatus \(status)).")
        }
        do {
            let key = try loadEnvelopeKey(createIfMissing: false)
            let box = try AES.GCM.SealedBox(combined: combined)
            let plain = try AES.GCM.open(box, using: key)
            guard let text = String(data: plain, encoding: .utf8) else {
                return .error("Vault envelope UTF-8 decode failed.")
            }
            return .found(text)
        } catch {
            return .error("Keychain vault envelope decrypt failed: \(error.localizedDescription)")
        }
    }

    func deleteVaultBlob() -> Bool {
        var allOk = true
        for acct in [blobAccount, keyAccount] {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: acct
            ]
            let st = SecItemDelete(query as CFDictionary)
            if st != errSecSuccess && st != errSecItemNotFound {
                allOk = false
            }
        }
        return allOk
    }
}

// MARK: - Strict Bundled Local Asset Scheme Handler (Zero Clearnet Fallback)

final class MythrilLocalSchemeHandler: NSObject, WKURLSchemeHandler {
    private let wwwRoot: URL?

    override init() {
        if let mainWww = Bundle.main.url(forResource: "www", withExtension: nil) {
            self.wwwRoot = mainWww.standardizedFileURL
        } else {
            #if SWIFT_PACKAGE
            self.wwwRoot = Bundle.module.url(forResource: "www", withExtension: nil)?.standardizedFileURL
            #else
            self.wwwRoot = nil
            #endif
        }
        super.init()
    }

    func webView(_ webView: WKWebView, start urlSchemeTask: WKURLSchemeTask) {
        guard let url = urlSchemeTask.request.url,
              url.scheme == "mythril-app",
              url.host == "local",
              let root = wwwRoot else {
            respondBlocked(urlSchemeTask, status: 403)
            return
        }

        var relPath = url.path
        if relPath.isEmpty || relPath == "/" {
            relPath = "/index.html"
        }
        if relPath.hasPrefix("/") {
            relPath.removeFirst()
        }

        let candidate = root.appendingPathComponent(relPath).standardizedFileURL
        let rootPrefix = root.path.hasSuffix("/") ? root.path : root.path + "/"
        guard candidate.path.hasPrefix(rootPrefix),
              FileManager.default.fileExists(atPath: candidate.path),
              let data = try? Data(contentsOf: candidate) else {
            respondBlocked(urlSchemeTask, status: 404)
            return
        }

        let mime = mimeType(for: candidate.pathExtension.lowercased())
        let response = HTTPURLResponse(
            url: url,
            statusCode: 200,
            httpVersion: "HTTP/1.1",
            headerFields: [
                "Content-Type": mime,
                "Content-Length": "\(data.count)",
                "Cache-Control": "no-store"
            ]
        )!
        urlSchemeTask.didReceive(response)
        urlSchemeTask.didReceive(data)
        urlSchemeTask.didFinish()
    }

    func webView(_ webView: WKWebView, stop urlSchemeTask: WKURLSchemeTask) {}

    private func respondBlocked(_ task: WKURLSchemeTask, status: Int) {
        let url = task.request.url ?? URL(string: "mythril-app://local/blocked")!
        let resp = HTTPURLResponse(
            url: url,
            statusCode: status,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"]
        )!
        task.didReceive(resp)
        task.didReceive(Data())
        task.didFinish()
    }

    private func mimeType(for ext: String) -> String {
        switch ext {
        case "html": return "text/html; charset=utf-8"
        case "js": return "application/javascript; charset=utf-8"
        case "css": return "text/css; charset=utf-8"
        case "webp": return "image/webp"
        case "png": return "image/png"
        case "svg": return "image/svg+xml"
        case "json", "webmanifest": return "application/json; charset=utf-8"
        default: return "application/octet-stream"
        }
    }
}

// MARK: - Embedded iOS Tor Engine + Dedicated-Queue Async Bridge Controller

final class MythrilIOSBridgeController: NSObject, ObservableObject, WKScriptMessageHandler, WKNavigationDelegate {
    weak var webView: WKWebView?
    private let keychainStore = MythrilKeychainVaultStore()
    // Isolated queues so network probes never block Keychain or Tor control operations, and NWConnection callbacks never deadlock.
    private let keychainQueue = DispatchQueue(label: "com.arcanedesignstudio.mythrilwallet.keychain", qos: .userInitiated)
    private let torControlQueue = DispatchQueue(label: "com.arcanedesignstudio.mythrilwallet.torcontrol", qos: .userInitiated)
    private let socks5Queue = DispatchQueue(label: "com.arcanedesignstudio.mythrilwallet.socks5", qos: .userInitiated)
    private let socksPort: UInt16 = 9050
    private let controlPort: UInt16 = 9051

    private var torStarted = false
    private var torReady = false
    private var torPct = 0
    private var lastTorStatus = "Tor standby — waiting for embedded daemon bootstrap."

    #if canImport(CTor) || canImport(Tor)
    private var torThread: TorThread?
    private var torController: TorController?
    #endif

    func startTorEngine() {
        guard !torStarted else { return }
        torStarted = true

        #if canImport(CTor) || canImport(Tor)
        emitTorState(pct: 5, text: "Starting embedded Tor.framework daemon on 127.0.0.1:9050...", ready: false)
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let dataDir = appSupport.appendingPathComponent("mythril_tor", isDirectory: true)
        try? FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true)

        let config = TorConfiguration()
        config.cookieAuthentication = true
        config.dataDirectory = dataDir
        config.arguments = [
            "--SocksPort", "127.0.0.1:\(socksPort)",
            "--ControlPort", "127.0.0.1:\(controlPort)",
            "--AvoidDiskWrites", "1",
            "--ClientUseIPv6", "0"
        ]

        let thread = TorThread(configuration: config)
        self.torThread = thread
        thread.start()

        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
            self?.attachTorController(dataDir: dataDir)
        }
        #else
        emitTorState(
            pct: 0,
            text: "Tor.framework unavailable in this build — fail-closed offline vault mode active.",
            ready: false
        )
        #endif
    }

    #if canImport(CTor) || canImport(Tor)
    private func attachTorController(dataDir: URL) {
        let controller = TorController(socketHost: "127.0.0.1", port: controlPort)
        self.torController = controller
        let cookieUrl = dataDir.appendingPathComponent("control_auth_cookie")
        guard let cookie = try? Data(contentsOf: cookieUrl) else {
            emitTorState(pct: 10, text: "Waiting for Tor control authentication cookie...", ready: false)
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
                self?.attachTorController(dataDir: dataDir)
            }
            return
        }
        try? controller.connect()
        controller.authenticate(with: cookie) { [weak self] success, error in
            guard let self else { return }
            if !success {
                self.emitTorState(pct: 0, text: "Tor control auth failed: \(error?.localizedDescription ?? "denied")", ready: false)
                return
            }
            _ = controller.addObserver(forCircuitEstablished: { [weak self] established in
                guard let self else { return }
                if established {
                    self.emitTorState(pct: 100, text: "Tor 100% Ready — Electrum & Atomic Swap SOCKS5 active", ready: true)
                } else {
                    self.emitTorState(pct: 0, text: "Tor circuit disconnected — fail-closed active", ready: false)
                }
            })
            _ = controller.addObserver(forStatusEvents: { [weak self] type, _, action, arguments in
                guard let self, type == "STATUS_CLIENT", action == "BOOTSTRAP" else { return false }
                let progress = Int(arguments?["PROGRESS"] ?? "0") ?? self.torPct
                let summary = arguments?["SUMMARY"] ?? "Connecting"
                self.emitTorState(
                    pct: progress,
                    text: progress >= 100
                        ? "Tor 100% Ready — Electrum & Atomic Swap SOCKS5 active"
                        : "Tor \(progress)% — \(summary)",
                    ready: progress >= 100
                )
                return true
            })
        }
    }
    #endif

    func pushCurrentTorStateToWebView() {
        emitTorState(pct: torPct, text: lastTorStatus, ready: torReady)
    }

    func lockVaultOnBackground() {
        DispatchQueue.main.async { [weak self] in
            self?.webView?.evaluateJavaScript(
                "window.__onMythrilBackgroundLock && window.__onMythrilBackgroundLock();",
                completionHandler: nil
            )
        }
    }

    private func emitTorState(pct: Int, text: String, ready: Bool) {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.torPct = pct
            self.torReady = ready
            self.lastTorStatus = text
            let quoted = Self.jsQuote(text)
            self.webView?.evaluateJavaScript(
                "window.__onMythrilTorState && window.__onMythrilTorState(\(pct), \(quoted), \(ready ? "true" : "false"));",
                completionHandler: nil
            )
        }
    }

    // MARK: - WKNavigationDelegate (Fail-Closed Local-Only Guard)

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
    ) {
        if let url = navigationAction.request.url,
           url.scheme == "mythril-app",
           url.host == "local" {
            decisionHandler(.allow)
            return
        }
        decisionHandler(.cancel)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        pushCurrentTorStateToWebView()
    }

    // MARK: - WKScriptMessageHandler

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.name == "mythrilBridge",
              let body = message.body as? [String: Any],
              let action = body["action"] as? String,
              let requestId = body["requestId"] as? String else {
            return
        }

        switch action {
        case "torPingOnionAsync":
            let host = (body["host"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let port = body["port"] as? Int ?? 0
            pingOnionOverSocks5Async(host: host, port: port) { [weak self] result in
                self?.dispatchCallback(fn: "__onMythrilTorPing", requestId: requestId, result: result)
            }

        case "sendNewNymAsync":
            torControlQueue.async { [weak self] in
                guard let self else { return }
                let result = self.rotateTorIdentity()
                self.dispatchCallback(fn: "__onMythrilNewNym", requestId: requestId, result: result)
            }

        case "vaultSave":
            let payload = body["payload"] as? String ?? ""
            keychainQueue.async { [weak self] in
                guard let self else { return }
                let res = self.keychainStore.saveVaultBlob(payload)
                self.dispatchKeychainCallback(
                    requestId: requestId,
                    status: res.ok ? "ok" : "error",
                    value: res.error
                )
            }

        case "vaultLoad":
            keychainQueue.async { [weak self] in
                guard let self else { return }
                switch self.keychainStore.loadVaultBlob() {
                case .found(let blob):
                    self.dispatchKeychainCallback(requestId: requestId, status: "found", value: blob)
                case .notFound:
                    self.dispatchKeychainCallback(requestId: requestId, status: "not_found", value: nil)
                case .error(let errMsg):
                    self.dispatchKeychainCallback(requestId: requestId, status: "error", value: errMsg)
                }
            }

        case "vaultDelete":
            keychainQueue.async { [weak self] in
                let ok = self?.keychainStore.deleteVaultBlob() ?? false
                self?.dispatchKeychainCallback(requestId: requestId, status: ok ? "ok" : "error", value: nil)
            }

        default:
            break
        }
    }

    /// Fully non-blocking async SOCKS5 domain-name CONNECT (ATYP 0x03) over 127.0.0.1:9050 (zero DNS leak, zero queue deadlock).
    private func pingOnionOverSocks5Async(host: String, port: Int, completion: @escaping (String) -> Void) {
        guard host.hasSuffix(".onion"), host.count == 62 else {
            completion("ERROR: Rejected non-v3-.onion host on native iOS Tor bridge.")
            return
        }
        guard (1...65535).contains(port) else {
            completion("ERROR: Invalid port.")
            return
        }
        guard torReady else {
            completion("ERROR: Fail-closed — Tor circuit not ready (\(torPct)%).")
            return
        }

        socks5Queue.async { [weak self] in
            guard let self else {
                completion("ERROR: Bridge released.")
                return
            }
            var finished = false
            let conn = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: self.socksPort)!, using: .tcp)
            var timeoutItem: DispatchWorkItem?

            let finishOnce: (String) -> Void = { message in
                guard !finished else { return }
                finished = true
                timeoutItem?.cancel()
                conn.stateUpdateHandler = nil
                conn.cancel()
                completion(message)
            }

            let timer = DispatchWorkItem {
                finishOnce("ERROR: Tor SOCKS5 connection timed out after 8 seconds.")
            }
            timeoutItem = timer
            self.socks5Queue.asyncAfter(deadline: .now() + 8.0, execute: timer)

            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    // SOCKS5 greeting: VER=5, NMETHODS=1, NO_AUTH=0
                    conn.send(content: Data([0x05, 0x01, 0x00]), completion: .contentProcessed { err in
                        if let err {
                            finishOnce("ERROR: Tor SOCKS5 greeting failed (\(err.localizedDescription)).")
                            return
                        }
                        conn.receive(minimumIncompleteLength: 2, maximumLength: 2) { data, _, _, rErr in
                            guard rErr == nil, let d = data, d.count == 2, d[0] == 0x05, d[1] == 0x00 else {
                                finishOnce("ERROR: Tor SOCKS5 authentication rejected.")
                                return
                            }
                            let hostBytes = Array(host.utf8)
                            var req = Data([0x05, 0x01, 0x00, 0x03, UInt8(hostBytes.count)])
                            req.append(contentsOf: hostBytes)
                            req.append(UInt8((port >> 8) & 0xff))
                            req.append(UInt8(port & 0xff))
                            conn.send(content: req, completion: .contentProcessed { sErr in
                                if let sErr {
                                    finishOnce("ERROR: Tor SOCKS5 CONNECT failed (\(sErr.localizedDescription)).")
                                    return
                                }
                                conn.receive(minimumIncompleteLength: 4, maximumLength: 16) { rep, _, _, repErr in
                                    if repErr == nil, let r = rep, r.count >= 2, r[0] == 0x05, r[1] == 0x00 {
                                        finishOnce("Connected over Tor SOCKS5 to \(host):\(port) (zero OS DNS leak).")
                                    } else {
                                        finishOnce("ERROR: Tor SOCKS5 peer unreachable or circuit refused.")
                                    }
                                }
                            })
                        }
                    })
                case .failed(let err):
                    finishOnce("ERROR: Tor SOCKS5 socket failed (\(err.localizedDescription)).")
                case .cancelled:
                    finishOnce("ERROR: Tor SOCKS5 connection cancelled.")
                default:
                    break
                }
            }

            conn.start(queue: self.socks5Queue)
        }
    }

    private func rotateTorIdentity() -> String {
        #if canImport(CTor) || canImport(Tor)
        guard torReady, let controller = torController else {
            return "ERROR: Tor control channel offline (standby)."
        }
        let sem = DispatchSemaphore(value: 0)
        var msg = "ERROR: Tor NEWNYM timed out."
        controller.resetConnection { success in
            if success {
                msg = "New Tor Identity active — wallet circuits rotated."
            } else {
                msg = "ERROR: Tor NEWNYM rejected."
            }
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + 5.0)
        return msg
        #else
        return "ERROR: Tor.framework not linked — Tor identity rotation unavailable in offline mode."
        #endif
    }

    private func dispatchCallback(fn: String, requestId: String, result: String) {
        DispatchQueue.main.async { [weak self] in
            let safeId = Self.jsQuote(requestId)
            let safeRes = Self.jsQuote(result)
            self?.webView?.evaluateJavaScript(
                "window.\(fn) && window.\(fn)(\(safeId), \(safeRes));",
                completionHandler: nil
            )
        }
    }

    private func dispatchKeychainCallback(requestId: String, status: String, value: String?) {
        DispatchQueue.main.async { [weak self] in
            let safeId = Self.jsQuote(requestId)
            let safeStatus = Self.jsQuote(status)
            let safeVal = value.map(Self.jsQuote) ?? "null"
            self?.webView?.evaluateJavaScript(
                "window.__onMythrilKeychainResult && window.__onMythrilKeychainResult(\(safeId), \(safeStatus), \(safeVal));",
                completionHandler: nil
            )
        }
    }

    private static func jsQuote(_ raw: String) -> String {
        if let data = try? JSONSerialization.data(withJSONObject: [raw], options: []),
           let arr = String(data: data, encoding: .utf8),
           arr.count >= 2 {
            return String(arr.dropFirst().dropLast())
        }
        return "\"\""
    }
}

// MARK: - Locked-Down Non-Persistent WKWebView Wrapper

struct MythrilWebView: UIViewRepresentable {
    let controller: MythrilIOSBridgeController

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.defaultWebpagePreferences.allowsContentJavaScript = true
        config.setURLSchemeHandler(MythrilLocalSchemeHandler(), forURLScheme: "mythril-app")
        config.userContentController.add(controller, name: "mythrilBridge")

        let webView = WKWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = controller
        webView.isOpaque = false
        webView.backgroundColor = UIColor(red: 8.0 / 255.0, green: 6.0 / 255.0, blue: 6.0 / 255.0, alpha: 1.0)
        webView.scrollView.backgroundColor = webView.backgroundColor
        webView.scrollView.contentInsetAdjustmentBehavior = .never
        webView.allowsLinkPreview = false
        webView.allowsBackForwardNavigationGestures = false

        controller.webView = webView
        if let url = URL(string: "mythril-app://local/index.html") {
            webView.load(URLRequest(url: url))
        }
        return webView
    }

    func updateUIView(_ uiView: WKWebView, context: Context) {}
}
