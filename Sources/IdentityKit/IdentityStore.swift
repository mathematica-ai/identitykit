import Foundation
import Security

/// A signed-in identity persisted on-device: who it is, which provider it
/// came from, and its current tokens.
public struct IdentitySession: Codable, Sendable, Equatable {
    /// ``SSOProvider/id`` this session was obtained from (e.g. `"p1-identity"`).
    public var provider: String
    public var principal: IdentityPrincipal
    public var tokens: TokenSet
    public var obtainedAt: Date

    public init(
        provider: String,
        principal: IdentityPrincipal,
        tokens: TokenSet,
        obtainedAt: Date = Date()
    ) {
        self.provider = provider
        self.principal = principal
        self.tokens = tokens
        self.obtainedAt = obtainedAt
    }
}

/// Where ``IdentityStore`` keeps session bytes. The default is the system
/// Keychain; inject ``InMemoryIdentityStorage`` in tests.
public protocol IdentityStorage: Sendable {
    func read(_ key: String) throws -> Data?
    func write(_ key: String, _ data: Data) throws
    func delete(_ key: String) throws
}

/// On-device persistence for identity sessions. Tokens are credentials, so
/// the default backing is the **Keychain** (`kSecClassGenericPassword`,
/// after-first-unlock) — never a plain file.
///
/// An `actor` so concurrent session reads/writes are race-free.
public actor IdentityStore {
    private let storage: IdentityStorage

    public init(storage: IdentityStorage = KeychainIdentityStorage()) {
        self.storage = storage
    }

    /// Persist `session` under `account` (multiple accounts can coexist —
    /// e.g. a user session and an agent session side by side).
    public func save(_ session: IdentitySession, account: String = "default") throws {
        let data: Data
        do {
            data = try JSONEncoder().encode(session)
        } catch {
            throw IdentityError.io("encode session: \(error.localizedDescription)")
        }
        try storage.write(account, data)
    }

    /// The stored session, or `nil` before the first sign-in.
    public func session(account: String = "default") throws -> IdentitySession? {
        guard let data = try storage.read(account) else { return nil }
        do {
            return try JSONDecoder().decode(IdentitySession.self, from: data)
        } catch {
            throw IdentityError.io("decode session: \(error.localizedDescription)")
        }
    }

    /// Replace the stored tokens after a refresh, keeping principal metadata.
    /// No-op returning `nil` when there is no session to update.
    @discardableResult
    public func updateTokens(_ tokens: TokenSet, account: String = "default") throws -> IdentitySession? {
        guard var current = try session(account: account) else { return nil }
        current.tokens = current.tokens.merging(tokens)
        try save(current, account: account)
        return current
    }

    /// Sign out: remove the stored session.
    public func clear(account: String = "default") throws {
        try storage.delete(account)
    }
}

// MARK: - Keychain backing (default)

/// Generic-password Keychain items, `service` = the store's namespace,
/// `account` = the session key. `kSecAttrAccessibleAfterFirstUnlock` so
/// background agents can read their credential after a reboot unlock.
public struct KeychainIdentityStorage: IdentityStorage {
    public let service: String

    public init(service: String = "ai.mathematica.identitykit") {
        self.service = service
    }

    public func read(_ key: String) throws -> Data? {
        var query = baseQuery(key)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess: return result as? Data
        case errSecItemNotFound: return nil
        default: throw IdentityError.io("keychain read failed (OSStatus \(status))")
        }
    }

    public func write(_ key: String, _ data: Data) throws {
        var query = baseQuery(key)
        let update: [String: Any] = [kSecValueData as String: data]
        var status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        if status == errSecItemNotFound {
            query[kSecValueData as String] = data
            query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
            status = SecItemAdd(query as CFDictionary, nil)
        }
        guard status == errSecSuccess else {
            throw IdentityError.io("keychain write failed (OSStatus \(status))")
        }
    }

    public func delete(_ key: String) throws {
        let status = SecItemDelete(baseQuery(key) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw IdentityError.io("keychain delete failed (OSStatus \(status))")
        }
    }

    private func baseQuery(_ key: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
        ]
    }
}

// MARK: - In-memory backing (tests, previews)

/// Volatile storage — nothing outlives the process. For tests and previews.
public final class InMemoryIdentityStorage: IdentityStorage, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String: Data] = [:]

    public init() {}

    public func read(_ key: String) throws -> Data? {
        lock.lock(); defer { lock.unlock() }
        return values[key]
    }

    public func write(_ key: String, _ data: Data) throws {
        lock.lock(); defer { lock.unlock() }
        values[key] = data
    }

    public func delete(_ key: String) throws {
        lock.lock(); defer { lock.unlock() }
        values[key] = nil
    }
}
