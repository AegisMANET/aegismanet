// Secrets in the Keychain. The node key and device key are readable after first unlock
// (the app works from the lock screen and in the background); the person root key needs
// passcode or biometrics on every read and never leaves this device.

import Foundation
import LocalAuthentication
import Security

enum Keys {
    static let node = "node-seed"
    static let root = "person-root-seed"
    static let device = "person-device-seed"
    static let archive = "person-archive-secret"

    private static func base(_ name: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "org.aegismanet.leaf",
         kSecAttrAccount as String: name]
    }

    static func store(_ name: String, _ data: Data, userPresence: Bool = false) throws {
        SecItemDelete(base(name) as CFDictionary)
        var q = base(name)
        q[kSecValueData as String] = data
        if userPresence {
            var err: Unmanaged<CFError>?
            guard let ac = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .userPresence, &err)
            else { throw err!.takeRetainedValue() as Error }
            q[kSecAttrAccessControl as String] = ac
        } else {
            q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        }
        let s = SecItemAdd(q as CFDictionary, nil)
        guard s == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(s)) }
    }

    /// Reading the root prompts for passcode or biometrics with `reason`.
    static func load(_ name: String, reason: String? = nil) -> Data? {
        var q = base(name)
        q[kSecReturnData as String] = true
        if let reason {
            let ctx = LAContext()
            ctx.localizedReason = reason
            q[kSecUseAuthenticationContext as String] = ctx
        }
        var out: AnyObject?
        return SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess ? out as? Data : nil
    }

    /// The phone's node key seed, made on first use.
    static func nodeSeed() throws -> Data {
        if let s = load(node) { return s }
        let s = try newNodeSeed()
        try store(node, s)
        return s
    }
}
