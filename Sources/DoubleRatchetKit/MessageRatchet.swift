//
//  MessageRatchet.swift
//  double-ratchet-kit
//
//  Created by Cole M on 11/23/25.
//
//  Copyright (c) 2025 NeedleTails Organization.
//
//  This project is licensed under the AGPL-3.0 License.
//
//  See the LICENSE file for more information.
//
//  This file is part of the Double Ratchet Kit SDK, which provides
//  post-quantum secure messaging with Double Ratchet Algorithm and PQXDH integration.
//

/*
 # Double Ratchet API Overview
 
 This module implements the **Double Ratchet Algorithm**, which provides *asynchronous forward secrecy* and *post-compromise security* for secure messaging.
 
 The Double Ratchet combines a **Diffie-Hellman (DH) ratchet** and **symmetric-key ratchets** to derive message keys that change with every message. It ensures that compromise of current or past keys does not reveal other session messages.
 
 ## Core Features
 
 1. **Header Encryption (HE) Variant**
 This implementation includes *header encryption*, which encrypts message headers (e.g., message counters, key IDs) under the current sending header key (`HKs`). This protects metadata against passive traffic analysis. See the `encryptHeader` and `decryptHeader` methods for details.
 
 2. **Skipped Message Key Management**
 To support out-of-order message receipt, skipped message keys are temporarily stored. To mitigate denial-of-service (DoS) and compromise risks:
 - A cap is placed on the number of stored skipped keys per session (e.g., 100).
 - Keys are purged after timeouts or event-based thresholds (e.g., number of received messages).
 
 3. **Deferred DH Ratchet Key Generation**
 As an optimization, the generation of new DH ratchet keys can be deferred until a message is actually sent. This slightly increases security by reducing the window in which private keys exist.
 
 4. **Post-Compromise Recovery**
 Even if a party is compromised (e.g., key leak or device breach), the Double Ratchet ensures that new messages are still secure once the ratchet advances. However, active attacks can persist unless new identity keys and devices are re-established.
 
 5. **Post-Quantum X3DH (PQXDH) Integration**
 This Double Ratchet is designed to work with **PQXDH**, a post-quantum secure version of X3DH for initial key agreement:
 - `SK` from PQXDH is used as the initial root key.
 - `AD` (associated data) from PQXDH is passed to message encryption/decryption.
 - Bob's signed prekey (SPKB) becomes the initial DH ratchet public key.
 - Alice's first Double Ratchet message includes the PQXDH initial ciphertext.
 
 ## Key Components
 
 - `MessageRatchet`: Core ratchet state machine. Handles key rotation, message counters, and skipped key pruning.
 - `encryptHeader`: Serializes and encrypts the message header under the current header key (HKs).
 - `decryptHeaderWithWorkingState`: Decrypts the header using skipped header keys or the next keys on the header chain.
 
 ## Operational & Security Considerations
 
 - Bounded header-gap scanning: `decryptHeaderWithWorkingState` tries skipped header keys, and then advances the header key iteratively up to `maxSkippedMessageKeys`. This supports large out-of-order gaps while keeping per-message work bounded.
 - Error surface: Internal crypto failures surface as `CryptoKitError` or specific `RatchetError` values (e.g., `missingConfiguration`, `receivingHeaderKeyIsNil`, `maxSkippedHeadersExceeded`). Callers should avoid exposing detailed crypto errors to untrusted clients.
 - Logging: Do not log key material or ciphertext in production. Any prints in this file are intended for debugging and must be disabled in production builds.
 */

/* INITIAL MESSAGE (Handshake Phase)
 ------------------------------
 Sender Side:                            Receiver Side:
 
 1. PQXDH (hybrid DH) derives            1. PQXDH (hybrid DH) derives
 root key + initial sending key          root key + initial receiving key
 (derivePQXDHFinalKey)                   (derivePQXDHFinalKeyReceiver)
 
 2. Update sending header key            2. Update receiving header key
 (state.sendingHeaderKey)                (state.receivingHeaderKey)
 
 3. Derive chain key from root key      3. Derive chain key from root key
 (deriveChainKey)                       (deriveChainKey)
 
 4. Ratchet sending key (symmetric      4. Ratchet receiving key (symmetric
 KDF step)                             KDF step)
 
 5. Encrypt message header and payload  5. Decrypt message header and payload
 
 6. Mark handshake finished             6. Mark handshake finished
 
 ---
 
 SUBSEQUENT MESSAGES (Post-handshake)
 ----------------------------------
 
 Sender Side:                            Receiver Side:
 
 1. Ratchet sending header key          1. Ratchet receiving header key
 (symmetricKeyRatchet)                  (symmetricKeyRatchet)
 
 2. Ratchet sending key (chain key)    2. Ratchet receiving key (chain key)
 
 3. Update root key (optional, if       3. Update root key (optional, if
 new DH or PQXDH done)                  new DH or PQXDH done)
 
 4. Encrypt message header and payload  4. Decrypt message header and payload
 
 5. Increment message count             5. Increment message count
 
 6. Handle skipped/out-of-order msgs   6. Handle skipped/out-of-order msgs
 
 ---
 
 KEY FLOW SUMMARY:
 
 Root Key (PQXDH DH secret) ──► deriveChainKey ──► Chain Key ──► symmetricKeyRatchet (per message)
 
 Header Keys ratcheted similarly to maintain header encryption/decryption keys.
 */

import Foundation
import Crypto
import BinaryCodable
import NeedleTailCrypto
import NeedleTailLogger

/// An actor that manages the cryptographic state for secure messaging using the Double Ratchet algorithm.
///
/// ## Overview
/// Provides a NeedleTails Double Ratchet with header encryption and PQXDH-style
/// integration for asynchronous forward secrecy and post‑compromise security.
/// Combines a Diffie‑Hellman ratchet with symmetric‑key ratchets so keys change
/// per message. Not wire-compatible with third-party messaging clients.
///
/// ## Core Features
/// - Header Encryption (HE): Encrypts headers under the sending header key (`HKs`).
/// - Skipped Keys: Bounded storage and lookup for skipped message/header keys to support out‑of‑order delivery.
/// - Deferred DH: Generates DH ratchet keys only when needed.
/// - Post‑Compromise Recovery: Security resumes after ratchet advancement.
/// - PQXDH Integration: Hybrid classical + post‑quantum handshake.
///
/// ## Operational & Security Considerations
/// - Bounded header‑gap scanning: `decryptHeaderWithWorkingState` tries skipped header keys, then
///   iteratively advances up to `maxSkippedMessageKeys`.
/// - Error surface: Internal errors surface as `CryptoKitError` or `RatchetError`
///   (e.g., `missingConfiguration`, `receivingHeaderKeyIsNil`, `maxSkippedHeadersExceeded`).
/// - Logging: Avoid logging key material or ciphertext in production builds.
///
/// - Note: Keep `RatchetState` in sync and persisted via `updateSessionIdentity`.
public actor MessageRatchet {
    
    // MARK: - Private Properties
    
    /// The executor responsible for serialized task execution within the actor.
    private let executor: any SerialExecutor
    
    /// The executor used for non-isolated tasks.
    ///
    /// This property provides access to the underlying `SerialExecutor` for use
    /// in non-isolated contexts where you need to coordinate with the actor's executor.
    ///
    /// ## Use Cases
    /// - Creating tasks that need to execute on the actor's executor
    /// - Coordinating with other actors that use the same executor
    /// - Implementing custom concurrency patterns
    ///
    /// ## Example
    /// ```swift
    /// let executor = manager.unownedExecutor
    /// Task { @MainActor in
    ///     // Use executor for coordination
    /// }
    /// ```
    public nonisolated var unownedExecutor: UnownedSerialExecutor {
        executor.asUnownedSerialExecutor()
    }
    
    /// Internal cryptographic utility object.
    private let crypto = NeedleTailCrypto()
    private var logger: NeedleTailLogger
    /// Tracks whether `flushAndClose()` has been called.
    private nonisolated(unsafe) var didShutdown = false
    
    private let core: RatchetStateCore
    
    /// The delegate for session identity management.
    ///
    /// The delegate handles persistence of session identities and one-time key management.
    /// Set this property using the `setDelegate(_:)` method.
    ///
    /// - SeeAlso: `SessionIdentityDelegate` protocol
    private weak var delegate: SessionIdentityDelegate?
    
    /// Sets the delegate for session identity management.
    ///
    /// The delegate is responsible for:
    /// - Persisting session identities to storage via `updateSessionIdentity(_:)`
    /// - Fetching one-time private keys by ID via `fetchOneTimePrivateKey(_:)`
    /// - Managing one-time key rotation via `updateOneTimeKey(remove:)`
    ///
    /// - Parameter delegate: An object conforming to `SessionIdentityDelegate`.
    ///
    /// - Important: The delegate should be set before calling initialization methods
    ///   if you want session state to be persisted automatically. Without a delegate,
    ///   session state will only exist in memory and will be lost when the manager is deinitialized.
    ///
    /// ## Example
    /// ```swift
    /// let manager = MessageRatchet(executor: executor, logger: logger)
    /// manager.setDelegate(MySessionDelegate())
    ///
    /// // Now session state will be persisted automatically
    /// try await manager.initiateSession(...)
    /// ```
    ///
    /// - SeeAlso: `SessionIdentityDelegate` protocol for implementation details.
    public func setDelegate(_ delegate: SessionIdentityDelegate) async {
        self.delegate = delegate
        await core.setDelegate(delegate)
    }
    
    /// Enable or disable strict one-time-prekey (OTK) consistency enforcement.
    ///
    /// - Parameter value: `true` to enable strict validation, `false` to disable.
    ///
    /// - SeeAlso: `enforceOTKConsistency` for detailed documentation.
    public func setEnforceOTKConsistency(_ value: Bool) async {
        await core.setEnforceOTKConsistency(value)
    }
    
    // MARK: - Initialization
    
    /// Initializes the ratchet state manager.
    ///
    /// Creates a new instance of the ratchet state manager with the specified executor,
    /// logger, and optional custom configuration.
    ///
    /// - Parameters:
    ///   - executor: A `SerialExecutor` used to coordinate concurrent operations within the actor.
    ///     This executor serializes all actor-isolated operations to ensure thread safety.
    ///   - logger: The logger instance for debugging and monitoring. Defaults to a new `NeedleTailLogger`.
    ///     The initial log level is set to `.trace` for maximum verbosity.
    ///   - ratchetConfiguration: Optional custom configuration for the Double Ratchet protocol.
    ///     If `nil`, uses the default configuration with:
    ///     - `maxSkippedMessageKeys: 100`
    ///     - Standard key derivation data (`messageKeyData`, `chainKeyData`, `rootKeyData`)
    ///     - Default associated data: "DoubleRatchetKit"
    ///
    /// ## Default Configuration
    /// The default configuration is suitable for most use cases and provides:
    /// - Support for up to 100 skipped messages (out-of-order delivery)
    /// - Standard key derivation parameters
    /// - Appropriate associated data for message authentication
    ///
    /// ## Custom Configuration
    /// Use a custom `ratchetConfiguration` only if you need to:
    /// - Modify protocol parameters for compatibility with other implementations
    /// - Adjust security parameters (e.g., reduce `maxSkippedMessageKeys` for memory constraints)
    /// - Change key derivation data for specific security requirements
    ///
    /// - Note: Changing the configuration may affect compatibility with other Double Ratchet
    ///   implementations. Use the default configuration unless you have specific requirements.
    ///
    /// ## Example
    /// ```swift
    /// // Default configuration
    /// let manager = MessageRatchet(
    ///     executor: executor,
    ///     logger: logger
    /// )
    ///
    /// // Custom configuration
    /// let customConfig = RatchetConfiguration(
    ///     messageKeyData: Data([0x00]),
    ///     chainKeyData: Data([0x01]),
    ///     rootKeyData: Data([0x02, 0x03]),
    ///     associatedData: "MyApp".data(using: .ascii)!,
    ///     maxSkippedMessageKeys: 100
    /// )
    /// let manager = MessageRatchet(
    ///     executor: executor,
    ///     logger: logger,
    ///     ratchetConfiguration: customConfig
    /// )
    /// ```
    public init(
        executor: any SerialExecutor,
        logger: NeedleTailLogger = NeedleTailLogger(),
        ratchetConfiguration: RatchetConfiguration? = nil
    ) {
        self.executor = executor
        self.logger = logger
        core = RatchetStateCore(
            executor: executor,
            logger: logger,
            ratchetConfiguration: ratchetConfiguration)
    }
    
    /// Sets the logging level for the ratchet state manager.
    ///
    /// Adjusts the verbosity of logging output from the ratchet state manager.
    /// The default log level is `.trace` for maximum verbosity during development.
    ///
    /// - Parameter level: The desired log level. Available levels (from most to least verbose):
    ///   - `.trace`: Most verbose, includes all debug information, key derivations, and state transitions
    ///   - `.debug`: Debug information including initialization, encryption/decryption operations
    ///   - `.info`: Informational messages about session management and key operations
    ///   - `.warning`: Warning messages about potential issues (e.g., missing keys, state inconsistencies)
    ///   - `.error`: Only error messages for failures and exceptions
    ///
    /// ## Performance Considerations
    /// - **Development**: Use `.trace` or `.debug` for detailed debugging
    /// - **Production**: Use `.info` or `.warning` to reduce logging overhead
    /// - **Minimal Logging**: Use `.error` for production environments with strict performance requirements
    ///
    /// ## Example
    /// ```swift
    /// // Development: maximum verbosity
    /// await manager.setLogLevel(.trace)
    ///
    /// // Production: minimal logging
    /// await manager.setLogLevel(.warning)
    ///
    /// // Errors only
    /// await manager.setLogLevel(.error)
    /// ```
    ///
    /// - Note: The log level affects all logging operations within the ratchet state manager.
    ///   Changing the log level does not affect logs from other components.
    public func setLogLevel(_ level: Level) async {
        logger.setLogLevel(level)
    }
    
    /// Shuts down the ratchet state manager and persists all session states.
    ///
    /// ## Lifecycle
    /// This method must be called before the manager is deinitialized. It:
    /// - Persists all session states to storage via the delegate
    /// - Clears in-memory session configurations
    /// - Marks the manager as shut down
    ///
    /// ## When to Call
    /// - Before the manager goes out of scope
    /// - Before application termination
    /// - When switching to a new manager instance
    /// - In `defer` blocks to ensure cleanup even if errors occur
    ///
    /// ## Important
    /// - The manager cannot be used after `flushAndClose()` is called
    /// - This method is safe to call multiple times (idempotent after first call)
    ///
    /// ## Example
    /// ```swift
    /// let manager = MessageRatchet(executor: executor, logger: logger)
    /// defer {
    ///     try? await manager.flushAndClose()
    /// }
    /// // ... use manager
    /// ```
    ///
    /// - Throws: An error if session state persistence fails through the delegate.
    public func flushAndClose() async throws {
        guard !didShutdown else { return }
        try await core.flushAndClose()
        derivedCurvePublicKeys.removeAll()
        derivedMLKEMPublicKeys.removeAll()
        didShutdown = true
    }

    /// Evicts the in-memory session configuration for the specified session, if present.
    ///
    /// ## When to Call
    /// Call this after rolling back a persisted `SessionIdentity` following a failed
    /// encrypt/decrypt attempt. `loadConfigurations` persists working mutations during an
    /// attempt, so after the caller restores the persisted row to its pre-attempt data the
    /// cached in-memory configuration still holds the failed attempt's state (for example a
    /// stale local one-time key or a partially advanced ratchet). Evicting it forces the next
    /// operation on this session to rebuild deterministically from the restored row — for a
    /// state-less identity that means a clean PQXDH bootstrap from the incoming header.
    ///
    /// Without eviction, a rolled-back session can be permanently poisoned: the cached
    /// configuration is reused on every retry, key changes on the local side are not
    /// re-derived, and decryption fails indefinitely.
    ///
    /// - Parameter id: The UUID of the session whose cached configuration should be discarded.
    public func discardCachedLane(_ id: UUID) async {
        await core.removeConfiguration(id: id)
        logger.log(level: .debug, message: "Evicted in-memory session configuration for \(id)")
    }

    
    /// Public view of sent/received counts and handshake phase for a session.
    public func sessionStatus(sessionId: UUID) async throws -> RatchetSessionStatus {
        try await core.sessionStatus(sessionId: sessionId)
    }

    // MARK: - Public Interface
    
    /// Initializes a new sending session using the provided cryptographic identities and keys.
    ///
    /// This method prepares the local device for sending encrypted messages in a new session.
    /// It loads and validates all necessary cryptographic keys, binds them to the session identity,
    /// and prepares the ratchet state for outbound communication.
    ///
    /// ## Initialization Semantics
    /// - **First call**: Initializes a new session with the provided keys.
    /// - **Subsequent calls**: If called again for the same session:
    ///   - Updates state if keys have changed (triggers a Diffie-Hellman ratchet step)
    ///   - Supports key rotation scenarios where keys may change while session is persisted
    ///   - Completes handshake setup if it was previously incomplete
    ///
    /// ## Key Rotation
    /// If keys change while a session is persisted but not loaded in memory, calling this method
    /// again with new keys will detect the change and perform a DH ratchet step to establish new
    /// shared secrets with the updated keys.
    ///
    /// - Parameters:
    ///   - sessionIdentity: A unique identity used to bind the session cryptographically (e.g. user or device identity).
    ///   - sessionSymmetricKey: A symmetric key used to encrypt metadata or protect session state.
    ///   - remoteKeys: The recipient's public keys, including long-term, one-time, and MLKEM keys.
    ///   - localKeys: The sender's private keys, including long-term, one-time, and MLKEM keys.
    /// - Throws: An error if the session cannot be initialized (e.g. invalid keys, storage issues).
    public func initiateSession(
        sessionIdentity: SessionIdentity,
        sessionSymmetricKey: SymmetricKey,
        remoteKeys: RemoteKeys,
        localKeys: LocalKeys,
    ) async throws {
        try await core.withSessionMutation(sessionId: sessionIdentity.id) { [self] in
            try await initiateSessionImpl(
                sessionIdentity: sessionIdentity,
                sessionSymmetricKey: sessionSymmetricKey,
                remoteKeys: remoteKeys,
                localKeys: localKeys)
        }
    }
    
    private func initiateSessionImpl(
        sessionIdentity: SessionIdentity,
        sessionSymmetricKey: SymmetricKey,
        remoteKeys: RemoteKeys,
        localKeys: LocalKeys,
    ) async throws {
        let keys = RatchetStateCore.EncryptionKeys(remote: remoteKeys, local: localKeys)
        try await core.loadConfigurations(
            sessionIdentity: sessionIdentity,
            sessionSymmetricKey: sessionSymmetricKey,
            messageType: .sending(keys),
            epochOnSendingKeyChange: true)
    }
    
    /// Initializes a receiving session using the initial incoming message and cryptographic identities.
    ///
    /// This method processes the first received message in a new session, establishing shared secrets
    /// and preparing the ratchet state for continued secure communication.
    ///
    /// ## Initialization Semantics
    /// - **First call**: Initializes a new session with the provided header and keys.
    /// - **Subsequent calls**: If called again for the same session:
    ///   - Updates state if keys have changed (triggers a Diffie-Hellman ratchet step)
    ///   - Handles out-of-order message headers by updating state accordingly
    ///   - Supports key rotation scenarios where keys may change while session is persisted
    ///
    /// ## Out-of-Order Message Handling
    /// This method can be called multiple times with different headers for the same session to handle
    /// out-of-order message delivery. Each header may contain different keys, and the method will
    /// detect changes and update the ratchet state accordingly.
    ///
    /// - Parameters:
    ///   - sessionIdentity: A unique identity used to bind the session cryptographically (e.g. user or device identity).
    ///   - sessionSymmetricKey: A symmetric key used to decrypt or authenticate session metadata.
    ///   - header: The `EncryptedHeader` received from the sender. This header contains the sender's
    ///     public keys and encrypted metadata needed to establish the session.
    ///   - localKeys: The recipient's private keys, including long-term, one-time, and MLKEM keys.
    /// - Throws: An error if the message cannot be decrypted or the session cannot be initialized.
    ///
    /// - Note: For handling out-of-order messages, you may call this method multiple times with different
    ///   headers. The method will detect key changes and update the ratchet state as needed.
    public func respondToSession(
        sessionIdentity: SessionIdentity,
        sessionSymmetricKey: SymmetricKey,
        header: EncryptedHeader,
        localKeys: LocalKeys
    ) async throws {
        try await core.withSessionMutation(sessionId: sessionIdentity.id) { [self] in
            try await respondToSessionImpl(
                sessionIdentity: sessionIdentity,
                sessionSymmetricKey: sessionSymmetricKey,
                header: header,
                localKeys: localKeys)
        }
    }
    
    private func respondToSessionImpl(
        sessionIdentity: SessionIdentity,
        sessionSymmetricKey: SymmetricKey,
        header: EncryptedHeader,
        localKeys: LocalKeys
    ) async throws {
        try await core.loadConfigurations(
            sessionIdentity: sessionIdentity,
            sessionSymmetricKey: sessionSymmetricKey,
            messageType: .receiving(.init(header: header, local: localKeys)),
            epochOnSendingKeyChange: true)
    }

    /// Represents a Diffie-Hellman key pair used for Curve25519.
    private struct DiffieHellmanKeyPair: Sendable {
        let privateKey: Curve25519.KeyAgreement.PrivateKey
        let publicKey: Curve25519.KeyAgreement.PublicKey
    }
    
    /// Generates a new Curve25519 key pair.
    private func generateDHKeyPair() async -> DiffieHellmanKeyPair {
        let privateKey = crypto.generateCurve25519PrivateKey()
        return DiffieHellmanKeyPair(privateKey: privateKey, publicKey: privateKey.publicKey)
    }
    
    /// Derives a symmetric key using HKDF and configuration-provided shared info.
    private func deriveHKDFSymmetricKey(
        sharedSecret: SharedSecret,
        symmetricKey: SymmetricKey,
        configuration: RatchetConfiguration,
    ) async throws -> SymmetricKey {
        try await crypto.deriveHKDFSymmetricKey(
            hash: SHA256.self,
            from: sharedSecret,
            with: symmetricKey,
            sharedInfo: configuration.rootKeyData)
    }
    
    /// Encrypts a plaintext message using the post-quantum hybrid Double Ratchet protocol.
    ///
    /// This method generates a `RatchetMessage` by performing a hybrid (PQXDH) key derivation using both
    /// classical (Curve25519) and post-quantum (MLKEM1024) primitives, establishing ephemeral symmetric keys
    /// for message confidentiality. It also constructs and encrypts a new message header with metadata to
    /// enable recipient-side ratchet state synchronization.
    ///
    /// - Parameters:
    ///   - plainText: The plaintext message payload to encrypt.
    ///   - sessionId: The UUID of the session (identity) to encrypt for.
    /// - Returns: A `RatchetMessage` containing the encrypted payload and associated encrypted header.
    /// - Throws:
    ///   - `RatchetError.missingConfiguration`: If the session is not found.
    ///   - `RatchetError.stateUninitialized`: If the ratchet session state is not yet established.
    ///   - `RatchetError.sendingKeyIsNil`: If the current sending key is missing, indicating ratchet desynchronization.
    ///   - `RatchetError.missingOneTimeKey`: If the local ephemeral key is unavailable, which breaks PQXDH.
    ///   - `RatchetError.encryptionFailed`: If symmetric encryption of the payload fails.
    ///
    /// - Note:
    ///   This method assumes that the session state already contains all the necessary long-term and ephemeral
    ///   key material, and that the recipient's public key set has been previously authenticated and stored.
    ///
    /// - Important:
    ///   After message encryption, clients should remove any consumed one‑time keys via delegate or
    ///   persistence hooks to preserve forward secrecy and prevent key reuse.
    ///
    /// - Warning:
    ///   The method is sensitive to nonce construction, key reuse, and state consistency. Failure to meet
    ///   these constraints may compromise confidentiality or forward secrecy.
    ///
    /// - SeeAlso: `RatchetMessage`, `decrypt(_:sessionId:)`
    public func encrypt(plainText: Data, sessionId: UUID) async throws -> RatchetMessage {
        try await core.withSessionMutation(sessionId: sessionId) { [self] in
            try await encryptImpl(plainText: plainText, sessionId: sessionId)
        }
    }
    
    /// Public keys already worked out from a private key, by a digest of the
    /// private key. Rebuilding an ML-KEM key from its stored form costs more
    /// than the rest of an encrypt, and the same keys serve many messages.
    /// Curve25519 and ML-KEM keys are kept apart, so one kind is never answered with the other.
    private var derivedCurvePublicKeys: [SHA256Digest: Data] = [:]
    private var derivedMLKEMPublicKeys: [SHA256Digest: Data] = [:]

    private func derivedPublicKey(
        of privateKey: Data,
        in known: inout [SHA256Digest: Data],
        _ derive: (Data) throws -> Data
    ) rethrows -> Data {
        let digest = SHA256.hash(data: privateKey)
        if let publicKey = known[digest] { return publicKey }
        let publicKey = try derive(privateKey)
        if known.count >= 64 { known.removeAll(keepingCapacity: true) }
        known[digest] = publicKey
        return publicKey
    }

    private func curvePublicKey(of privateKey: Data) throws -> Data {
        try derivedPublicKey(of: privateKey, in: &derivedCurvePublicKeys) {
            try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: $0).publicKey.rawRepresentation
        }
    }

    private func mlKEMPublicKey(of encodedPrivateKey: Data) throws -> Data {
        try derivedPublicKey(of: encodedPrivateKey, in: &derivedMLKEMPublicKeys) {
            try $0.decodeMLKem1024().publicKey.rawRepresentation
        }
    }

    private func encryptImpl(plainText: Data, sessionId: UUID) async throws -> RatchetMessage {
        logger.log(level: .trace, message: "Ratchet encrypt started")
        
        var configuration = try await core.getCurrentConfiguration(id: sessionId)
        
        guard var state = configuration.state else {
            throw RatchetError.stateUninitialized
        }
        
        // Per-turn hybrid sending ratchet step: due whenever the peer's ratchet key differs
        // from the one our current sending chain is keyed against (they took a turn, or — for
        // the responder's first reply — we have their bootstrap ratchet key but have never
        // stepped). The initiator's first send is excluded automatically: it has no remote
        // ratchet key yet, so it stays on the PQXDH bootstrap lane. Bursts in one direction
        // leave the keys equal and reuse the chain — no step per message.
        if state.remoteRatchetPublicKey != nil,
           state.remoteRatchetPublicKey != state.sendingChainRemoteRatchetKey,
           state.remoteRatchetKEMPublicKey != nil,
           state.rootKey != nil {
            state = try await performSendingRatchetStep(on: state)
        }
        
        // Step 2: Construct ratchet header metadata (per-turn ratchet fields ride inside the
        // encrypted header body, preserving metadata protection). Every frame must carry
        // the sender's current ratchet publics; the KEM ciphertext is absent until a
        // sending DH step has encapsulated to the peer.
        guard let ratchetPrivate = state.localRatchetPrivateKey,
              let ratchetKEMPrivate = state.localRatchetKEMPrivateKey else {
            throw RatchetError.stateUninitialized
        }
        let localRatchetPublicKey = try curvePublicKey(of: ratchetPrivate)
        let localRatchetKEMPublicKey = try mlKEMPublicKey(of: ratchetKEMPrivate)
        let messageHeader = MessageHeader(
            previousChainLength: state.previousMessagesCount,
            messageNumber: state.sentMessagesCount,
            ratchetPublicKey: localRatchetPublicKey,
            ratchetKEMPublicKey: localRatchetKEMPublicKey,
            ratchetKEMCiphertext: state.localRatchetKEMCiphertext,
            supportsOneTimeKeyRetirement: true)
        
        if !state.sendingHandshakeFinished {
            // Optional enforcement: if the peer advertised an OTK in state but we don't have
            // our local matching piece, fail fast when enforcement is enabled.
            if await core.enforceOTKConsistency {
                let wantsOTK = (state.remoteOneTimePublicKey != nil)
                if wantsOTK && state.localOneTimePrivateKey == nil {
                    throw RatchetError.missingOneTimeKey
                }
            }
            // Step 3: Derive symmetric header encryption key using hybrid PQXDH.
            let headerCipher = try await core.derivePQXDHFinalKey(
                localLongTermPrivateKey: state.localLongTermPrivateKey,
                localOneTimePrivateKey: state.localOneTimePrivateKey,
                remoteLongTermPublicKey: state.remoteLongTermPublicKey,
                remoteOneTimePublicKey: state.remoteOneTimePublicKey,
                remoteMLKEMPublicKey: state.remoteMLKEMPublicKey)
            state = await state.updateHeaderCiphertext(headerCipher.ciphertext)
            state = await state.updateSendingHeaderKey(headerCipher.symmetricKey)
            
        } else {
            // Header-key chains are symmetric HE chains independent of the per-turn DH ratchet;
            // they advance once per message regardless of ratchet steps. The receiver's bounded
            // header-chain scan already handles cross-turn gaps.
            guard let sendingHeaderKey = state.sendingHeaderKey else {
                throw RatchetError.sendingKeyIsNil
            }
            
            let newSendingHeaderKey = try await core.deriveChainKey(
                from: sendingHeaderKey,
                configuration: core.defaultRatchetConfiguration)
            
            state = await state.updateSendingHeaderKey(newSendingHeaderKey)
        }
        
        // OTK retirement (4.1): once both handshake directions have finished and
        // the peer has advertised retirement support, drop our bootstrap OTK from
        // state so headers stop embedding its public half. The peer adopts the
        // nil transition without an epoch re-key and stops citing our key id,
        // which lets the host delete the retained private half (deferred
        // consumption). Gating on the advertisement keeps 4.0 peers — which
        // would misread the transition as an identity re-key — on 4.0 behavior.
        if state.sendingHandshakeFinished,
           state.receivingHandshakeFinished,
           state.peerSupportsOneTimeKeyRetirement,
           state.localOneTimePrivateKey != nil {
            state = await state.updateLocalOneTimePrivateKey(nil)
            // Sticky: host re-initializations re-supply the original key; without
            // this flag the merge would see nil -> key as a sending-key change and
            // fire an unmirrored epoch re-key, diverging the chains.
            state = await state.updateLocalOneTimeKeyRetired(true)
        }
        
        // Step 5: Reconstruct local public keys to embed into the header.
        let localLongTermPublicKey = try curvePublicKey(of: state.localLongTermPrivateKey)
        var remoteOneTimePublicKey: RemoteOneTimePublicKey?
        if let localOneTimePrivateKey = state.localOneTimePrivateKey {
            let localOneTimePublicKey = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: localOneTimePrivateKey.rawRepresentation).publicKey.rawRepresentation
            remoteOneTimePublicKey = try RemoteOneTimePublicKey(id: localOneTimePrivateKey.id, localOneTimePublicKey)
        }
        let localMLKEMPublicKey = try mlKEMPublicKey(of: state.localMLKEMPrivateKey.rawRepresentation)
        let remoteMLKEMPublicKey = try RemoteMLKEMPublicKey(id: state.localMLKEMPrivateKey.id, localMLKEMPublicKey)
        
        configuration.state = state
        
        // Step 6: Encrypt the message header using AEAD.
        let encryptedHeader = try await encryptHeader(
            messageHeader,
            remoteLongTermPublicKey: localLongTermPublicKey,
            remoteOneTimePublicKey: remoteOneTimePublicKey,
            remoteMLKEMPublicKey: remoteMLKEMPublicKey,
            oneTimeKeyId: state.remoteOneTimePublicKey?.id,
            mlKEMOneTimeKeyId: state.remoteMLKEMPublicKey.id,
            configuration: configuration)
        
        guard let sendingKey = state.sendingKey else {
            throw RatchetError.sendingKeyIsNil
        }
        
        // Step 7: Encrypt the payload using AEAD with the current sending key.
        let messageKey = try await core.symmetricKeyRatchet(from: sendingKey)
        
        let payloadAAD = try await payloadAssociatedData(for: encryptedHeader)
        let encryptedData = try encryptPayload(
            plainText,
            using: messageKey,
            associatedData: payloadAAD)
        
        if !state.sendingHandshakeFinished {
            state = await state.updateSendingHandshakeFinished(true)
            logger.log(level: .trace, message: "Initial sending handshake succeeded")
        }
        
        let newChainKey = try await core.deriveChainKey(
            from: sendingKey,
            configuration: core.defaultRatchetConfiguration)
        
        state = await state.updateSendingKey(newChainKey)
        state = await state.incrementSentMessagesCount()
        
        configuration.state = state
        try await core.updateSessionIdentity(configuration: configuration, persist: true)
        
        defer {
            logger.log(level: .trace, message: "Encryption Succeeded")
        }
        
        return RatchetMessage(
            header: encryptedHeader,
            ciphertext: encryptedData)
    }
    
    /// Decrypts a received ratchet message according to the Double Ratchet protocol combined with PQXDH.
    ///
    /// This function processes both the handshake phase and subsequent encrypted messages.
    /// It manages ratchet state transitions, key derivations, skipped messages, and ratchet advancement securely.
    ///
    /// - Parameters:
    ///   - message: The incoming `RatchetMessage` containing the encrypted payload and associated header.
    ///   - sessionId: The UUID of the session (identity) to decrypt for.
    /// - Throws:
    ///   - `RatchetError.missingConfiguration` if the session is not found.
    ///   - `RatchetError.stateUninitialized` if the ratchet session state is missing.
    ///   - `RatchetError.headerDecryptFailed` if the header cannot be decrypted correctly.
    ///   - `RatchetError.decryptionFailed` if payload decryption fails.
    ///   - `RatchetError.missingOneTimeKey` if OTK consistency is enforced and the key is missing.
    ///   - `RatchetError.maxSkippedHeadersExceeded` if too many messages were skipped.
    ///   - Other errors from cryptographic operations and key derivations.
    /// - Returns: The decrypted plaintext message data.
    ///
    /// - Important:
    ///   - Chain keys are advanced *only after* successful decryption to prevent desynchronization.
    ///   - The handshake completion triggers derivation and storage of root and chain keys.
    ///   - Key changes in the header (long-term or one-time keys) cause a Diffie-Hellman ratchet step.
    ///   - Skipped message keys are checked and processed to support out-of-order messages.
    public func decrypt(_ message: RatchetMessage, sessionId: UUID) async throws -> Data {
        try await core.withSessionMutation(sessionId: sessionId) { [self] in
            try await decryptImpl(message, sessionId: sessionId)
        }
    }
    
    /// Whether this frame's decrypt derives from PQXDH (bootstrap handshake or
    /// epoch re-key), the only paths that consume our one-time private key.
    private func oneTimeKeyRequiredForDecrypt(state: RatchetState, header: EncryptedHeader) async throws -> Bool {
        if !state.receivingHandshakeFinished { return true }
        return await core.hasReceivingKeyChanges(state: state, header: header)
    }

    private func decryptImpl(_ message: RatchetMessage, sessionId: UUID) async throws -> Data {
        logger.log(level: .trace, message: "Ratchet decrypt started")
        
        var configuration = try await core.getCurrentConfiguration(id: sessionId)
        
        guard var state = configuration.state else {
            throw RatchetError.stateUninitialized
        }
        
        // OTK consistency preflight: If header signals an OTK, ensure we have the matching local
        // private key available (hydrate via delegate if possible). If header omits OTK, proceed
        // without contributing any local OTK (no failure when enforcement is off).
        // Skipped once our key is retired (4.1): post-retirement chain frames may
        // still cite the old id in flight, but chain decrypts never need the
        // private half, and hydrating it would resurrect header embedding.
        if let otkId = message.header.oneTimeKeyId {
            if state.localOneTimePrivateKey == nil, !state.localOneTimeKeyRetired {
                if let fetched = try await delegate?.fetchOneTimePrivateKey(otkId) {
                    state = await state.updateLocalOneTimePrivateKey(fetched)
                    configuration.state = state
                } else if await core.enforceOTKConsistency,
                          try await oneTimeKeyRequiredForDecrypt(state: state, header: message.header) {
                    // The private half only feeds PQXDH: the bootstrap handshake and
                    // epoch re-keys. A chain frame on an established lane that still
                    // cites a stale id decrypts without it.
                    throw RatchetError.missingOneTimeKey
                }
            }
        }
        
        // OTK retirement (4.1): a peer that finished both handshakes and saw our
        // retirement advertisement stops embedding its bootstrap OTK. Adopt the
        // nil without an epoch re-key — the peer's chains did not re-key, so
        // treating this as an identity change would diverge them. Deployed 4.0
        // hosts never emit this transition (they never clear the state copy),
        // so handling it unconditionally is safe. Identity re-keys always come
        // with a changed long-term or ML-KEM key and still take the epoch path.
        var stateBeforeKeyChange: RatchetState?
        let readsAsKeyChange = await core.hasReceivingKeyChanges(state: state, header: message.header)
        let readsAsRetirement = state.remoteOneTimePublicKey != nil
            && message.header.remoteOneTimePublicKey == nil
            && !readsAsKeyChange

        // A frame whose header a stashed key opens is older than the row: the keys it carries
        // are ones the row already moved past, not a change. The stash is tried before the
        // header is read as a retirement or a key change, so the speculative epoch, which
        // stashes the live header chain and trims the oldest entries, never runs for a stale
        // frame and nothing has to be rolled back for it.
        var headerFromStash: (header: EncryptedHeader, consumed: SkippedHeaderMessage)?
        if readsAsKeyChange || readsAsRetirement {
            for skipped in state.skippedHeaderMessages {
                if let opened = try? await attemptHeaderDecryption(encryptedHeader: message.header, chainKey: skipped.chainKey) {
                    headerFromStash = (opened, skipped)
                    break
                }
            }
        }

        if headerFromStash == nil, readsAsRetirement, state.receivingHandshakeFinished {
            stateBeforeKeyChange = state
            state = await state.updateRemoteOneTimePublicKey(nil)
            // Sticky: host merges re-supply the stale remote key from cached props;
            // without this flag an epoch would re-inject it and re-cite a key the
            // peer has already discarded.
            state = await state.updateRemoteOneTimeKeyRetired(true)
            configuration.state = state
        }

        // Keys the host offered on this receive reach the row only through the epoch a
        // key-change frame runs. A frame that proves stale restores `stateBeforeKeyChange`,
        // which never held them, and a frame that fails commits nothing.
        let offeredLocalKeys = configuration.offeredLocalKeys
        configuration.offeredLocalKeys = nil
        if headerFromStash == nil, readsAsKeyChange {
            stateBeforeKeyChange = state
            if let offeredLocalKeys {
                state = await state.updateLocalLongTermPrivateKey(offeredLocalKeys.longTerm)
                state = await state.updateLocalMLKEMPrivateKey(offeredLocalKeys.mlKEM)
            }
            configuration.state = state
            state = try await core.diffieHellmanRatchet(
                header: message.header,
                configuration: configuration,
                persist: false)
            configuration.state = state
        }

        // HEADER DECRYPTION PHASE
        if headerFromStash == nil, !state.receivingHandshakeFinished {
            
            // If handshake not finished, derive header receiving key using PQXDH final key receiver.
            // This combines multiple DH operations to produce the symmetric key for header encryption.
            let finalHeaderReceivingKey = try await core.derivePQXDHFinalKeyReceiver(
                remoteLongTermPublicKey: state.remoteLongTermPublicKey,
                remoteOneTimePublicKey: state.remoteOneTimePublicKey,
                localLongTermPrivateKey: state.localLongTermPrivateKey,
                localOneTimePrivateKey: state.localOneTimePrivateKey,
                localMLKEMPrivateKey: state.localMLKEMPrivateKey,
                receivedCiphertext: message.header.headerCiphertext)
            
            // Update state with new receiving header key and persist changes.
            state = await state.updateReceivingHeaderKey(finalHeaderReceivingKey)
            configuration.state = state
        }
        
        // Decrypt the header now that the appropriate key is available.
        let header: EncryptedHeader
        if let headerFromStash {
            header = headerFromStash.header
            state = await state.removeSkippedHeaderMessage(headerFromStash.consumed)
        } else {
            let (opened, headerState) = try await decryptHeaderWithWorkingState(
                encryptedHeader: message.header,
                configuration: configuration)
            header = opened
            state = headerState
        }
        
        // Ensure header was successfully decrypted before continuing.
        guard let decrypted = header.decrypted else {
            throw RatchetError.headerDecryptFailed
        }
        
        // Record the peer's OTK retirement advertisement (authenticated: it rides
        // inside the AEAD-protected header body). Sticky for the lane's lifetime.
        if decrypted.supportsOneTimeKeyRetirement == true, !state.peerSupportsOneTimeKeyRetirement {
            state = await state.updatePeerSupportsOneTimeKeyRetirement(true)
        }
        
        // After handshake, advance next receiving header key by ratcheting it forward.
        let nextReceivingHeaderKey = state.nextReceivingHeaderKey ?? state.receivingHeaderKey
        guard let nextReceivingHeaderKey else {
            throw RatchetError.receivingHeaderKeyIsNil
        }
        let newReceivingHeaderKey = try await core.deriveChainKey(from: nextReceivingHeaderKey, configuration: core.defaultRatchetConfiguration)
        state = await state.updateReceivingNextHeaderKey(newReceivingHeaderKey)
        
        // Skipped-key lookup. The chain tag (sender's per-turn ratchet key) disambiguates
        // equal message indices across ratchet turns, but a sender epoch keeps its ratchet key,
        // so entries can share it across chains. Only the key that opens the frame is its key;
        // with none, the frame carries on to its chain.
        for key in state.skippedMessageKeys where
            key.messageIndex == decrypted.messageNumber &&
            key.remoteLongTermPublicKey == header.remoteLongTermPublicKey &&
            key.remoteMLKEMPublicKey == header.remoteMLKEMPublicKey.rawRepresentation &&
            key.chainRatchetPublicKey == decrypted.ratchetPublicKey {
            logger.log(level: .trace, message: "Trying skipped message key index \(key.messageIndex)")
            guard let plaintext = try? await processFoundMessage(
                ratchetMessage: message,
                usingMessageKey: key.messageKey,
                messageNumber: decrypted.messageNumber) else { continue }
            // A stashed key opened it, so this frame is older than our state and the keys it
            // carries are older than ours, not new ones: the change they read as never happened.
            if let stateBeforeKeyChange {
                // The row stands as it was, stash included: a stashed key would have opened this
                // header before anything was read into the frame, so the scan opened it, and the
                // scan leaves used keys in the working stash and trims live ones.
                state = stateBeforeKeyChange
            }
            let stashedKeys = state.skippedMessageKeys.count
            state = await state.removeSkippedMessage(key)
            // A key the row never held came from this epoch's tail of the row's own chain, ahead of
            // its count: marking it stops a replay's epoch stashing it again. A key the row held is
            // behind the count or on another chain, where a mark would hide a live index from a gap.
            if state.skippedMessageKeys.count == stashedKeys {
                state = await markAlreadyDecrypted(
                    decrypted.messageNumber,
                    in: state,
                    configuration: core.defaultRatchetConfiguration)
            }

            configuration.state = state
            try await core.updateSessionIdentity(configuration: configuration, persist: true)
            return plaintext
        }
        
        // Per-turn hybrid receiving ratchet step: the decrypted header advertises a ratchet
        // key different from the chain we are on, plus a KEM ciphertext we can decapsulate.
        // This works on a fresh initiator too (receiving the responder's first ratcheted
        // reply while `receivingHandshakeFinished` is still false): the bootstrap root from
        // the sender initialization seeds KDF_RK. All mutations stay on the working copy —
        // a mismatched step fails decryption below and is never committed.
        var performedReceivingStep = false
        if decrypted.ratchetPublicKey != state.remoteRatchetPublicKey,
           let headerKEMCiphertext = decrypted.ratchetKEMCiphertext,
           let localRatchetPrivateKey = state.localRatchetPrivateKey,
           let localRatchetKEMPrivateKey = state.localRatchetKEMPrivateKey,
           state.rootKey != nil {
            state = try await performReceivingRatchetStep(
                on: state,
                header: decrypted,
                headerRatchetKey: decrypted.ratchetPublicKey,
                headerKEMCiphertext: headerKEMCiphertext,
                localRatchetPrivateKey: localRatchetPrivateKey,
                localRatchetKEMPrivateKey: localRatchetKEMPrivateKey)
            performedReceivingStep = true
        }
        
        // Gap-fill and prepare MK for current message using a working copy, commit after decrypt
        var preparedMessageKey: SymmetricKey? = nil
        if state.receivingHandshakeFinished {
            (state, preparedMessageKey) = try await deriveMessageKey(
                header: header,
                configuration: core.defaultRatchetConfiguration,
                state: state)
        }
        
        // We then handle decryption logic.. at this point the key order must be in resolved
        // MESSAGE DECRYPTION PHASE
        if !state.receivingHandshakeFinished {
            // Initiating-phase bootstrap (Double Ratchet / PQXDH): every
            // pre-handshake frame carries the full PQXDH material in its header.
            // The receiver must be able to open the session from the first frame
            // that arrives — not only message number 0. Loss or reorder of the
            // initiator's first ciphertext must not permanently kill the lane;
            // skip message keys 0..<N into the skipped-key store (bounded by
            // maxSkippedMessageKeys) and decrypt N, same as the post-handshake
            // gap-fill path.
            if state.rootKey == nil {
                let finalReceivingKey = try await core.derivePQXDHFinalKeyReceiver(
                    remoteLongTermPublicKey: state.remoteLongTermPublicKey,
                    remoteOneTimePublicKey: state.remoteOneTimePublicKey,
                    localLongTermPrivateKey: state.localLongTermPrivateKey,
                    localOneTimePrivateKey: state.localOneTimePrivateKey,
                    localMLKEMPrivateKey: state.localMLKEMPrivateKey,
                    receivedCiphertext: message.header.messageCiphertext)
                
                if state.messageCiphertext == nil {
                    state = await state.updateCiphertext(message.header.messageCiphertext)
                }
                
                // CK_0 seeds gap-fill; deriveMessageKey advances past N and
                // stashes skipped MKs for any earlier frames that arrive later.
                let chainKey = try await core.deriveChainKey(
                    from: finalReceivingKey,
                    configuration: core.defaultRatchetConfiguration)
                state = await state.updateRootKey(finalReceivingKey)
                state = await state.updateReceivingKey(chainKey)
            } else if state.receivingKey == nil {
                guard let rootKey = state.rootKey else {
                    throw RatchetError.rootKeyIsNil
                }
                let chainKey = try await core.deriveChainKey(
                    from: rootKey,
                    configuration: core.defaultRatchetConfiguration)
                state = await state.updateReceivingKey(chainKey)
            }

            let (bootstrappedState, messageKey) = try await deriveMessageKey(
                header: header,
                configuration: core.defaultRatchetConfiguration,
                state: state)
            state = bootstrappedState
            let plaintext = try await processFoundMessage(
                ratchetMessage: message,
                usingMessageKey: messageKey,
                messageNumber: decrypted.messageNumber,
            )

            // A retirement frame that overtook the peer's first frame: the bootstrap above
            // needed the held one-time key, and the row drops it now that the frame has opened.
            if readsAsRetirement {
                state = await state.updateRemoteOneTimePublicKey(nil)
                state = await state.updateRemoteOneTimeKeyRetired(true)
            }

            // If an OTK was used for this initial message and enforcement is enabled,
            // notify the delegate only after auth succeeds. The state copy is kept:
            // the key participates in header PQXDH and epoch re-keys until the
            // retirement gate in encrypt removes it at a protocol-safe point.
            if await core.enforceOTKConsistency, let otkId = message.header.oneTimeKeyId {
                await delegate?.updateOneTimeKey(remove: otkId)
            }

            // Adopt the initiator's per-turn ratchet publics from the bootstrap header:
            // our first reply performs the first full sending ratchet step against them.
            state = await state.updateRemoteRatchetPublicKey(decrypted.ratchetPublicKey)
            state = await state.updateRemoteRatchetKEMPublicKey(decrypted.ratchetKEMPublicKey)

            // Align counters with the decrypted index so subsequent gap-fill
            // and skipped-key lookups stay consistent with post-handshake commits.
            state = await state.updateLastDecryptedMessageNumber(decrypted.messageNumber)
            state = await state.updateReceivedMessagesCount(decrypted.messageNumber + 1)
            state = await markAlreadyDecrypted(
                decrypted.messageNumber,
                in: state,
                configuration: core.defaultRatchetConfiguration)
            state = await state.updateReceivingHandshakeFinished(true)

            configuration.state = state
            try await core.updateSessionIdentity(configuration: configuration, persist: true)
            logger.log(level: .trace, message: "Initial receiving handshake succeeded")
            return plaintext
        } else {
            // Subsequent messages after handshake, decrypt using prepared MK, then commit prepared state exactly once
            guard let messageKey = preparedMessageKey else { throw RatchetError.decryptionFailed }
            // Try decrypt without committing state
            let plaintext: Data
            do {
                plaintext = try await processFoundMessage(
                    ratchetMessage: message,
                    usingMessageKey: messageKey,
                    messageNumber: decrypted.messageNumber)
            } catch {
                // An epoch frame advertising a ratchet key the row had not seen may follow a turn
                // frame still in flight: the sender stepped on that frame and ran its epoch on the
                // stepped root, the reverse of the order taken above. The header cannot tell the
                // two apart; the payload can, so the other order is tried before the frame is
                // given up.
                guard performedReceivingStep, readsAsKeyChange, headerFromStash == nil,
                      let before = stateBeforeKeyChange,
                      let alternative = try await epochAfterReceivingStep(
                        before: before,
                        offeredLocalKeys: offeredLocalKeys,
                        header: decrypted,
                        message: message,
                        configuration: configuration,
                        opened: state) else {
                    throw error
                }
                let (alternativeState, alternativeKey) = try await deriveMessageKey(
                    header: header,
                    configuration: core.defaultRatchetConfiguration,
                    state: alternative)
                plaintext = try await processFoundMessage(
                    ratchetMessage: message,
                    usingMessageKey: alternativeKey,
                    messageNumber: decrypted.messageNumber)
                state = await alternativeState.updateReceivingHandshakeFinished(true)
            }
            // A retirement frame whose receiving step finished the handshake here rather than
            // in the bootstrap branch: the row drops the one-time key now that the frame opened.
            if readsAsRetirement, state.remoteOneTimePublicKey != nil {
                state = await state.updateRemoteOneTimePublicKey(nil)
                state = await state.updateRemoteOneTimeKeyRetired(true)
            }
            // A receiving ratchet step that completed the initial handshake still owes the
            // one-time-key consumption notification the bootstrap branch would have
            // performed. The state copy is kept until the retirement gate removes it.
            if performedReceivingStep, await core.enforceOTKConsistency, let otkId = message.header.oneTimeKeyId {
                await delegate?.updateOneTimeKey(remove: otkId)
            }
            // Commit prepared state and finalize message bookkeeping. We commit once per successfully
            // decrypted message to ensure counters/indices remain consistent with the derived keys.
            var commitState = state
            // Ensure we set lastDecrypted and counts based on message number n -> Ns = n+1
            commitState = await commitState.updateLastDecryptedMessageNumber(decrypted.messageNumber)
            commitState = await commitState.updateReceivedMessagesCount(decrypted.messageNumber + 1)
            commitState = await markAlreadyDecrypted(
                decrypted.messageNumber,
                in: commitState,
                configuration: core.defaultRatchetConfiguration)
            configuration.state = commitState
            try await core.updateSessionIdentity(configuration: configuration, persist: true)
            return plaintext
        }
    }

    /// The row in the sender's order for an epoch frame that follows a turn step still in
    /// flight: the receiving step on the row as it was before the epoch, then the epoch on the
    /// stepped root. The header key came from PQXDH and the stashes from the old chain, which
    /// the order does not change, so what the header phase established on `opened` is kept.
    /// `nil` when the frame advertises no unseen ratchet key, so there is no other order.
    private func epochAfterReceivingStep(
        before: RatchetState,
        offeredLocalKeys: RatchetStateCore.OfferedLocalKeys?,
        header decrypted: MessageHeader,
        message: RatchetMessage,
        configuration: RatchetStateCore.SessionConfiguration,
        opened: RatchetState
    ) async throws -> RatchetState? {
        guard decrypted.ratchetPublicKey != before.remoteRatchetPublicKey,
              let headerKEMCiphertext = decrypted.ratchetKEMCiphertext,
              let localRatchetPrivateKey = before.localRatchetPrivateKey,
              let localRatchetKEMPrivateKey = before.localRatchetKEMPrivateKey,
              before.rootKey != nil else {
            return nil
        }
        var stepped = before
        if let offeredLocalKeys {
            stepped = await stepped.updateLocalLongTermPrivateKey(offeredLocalKeys.longTerm)
            stepped = await stepped.updateLocalMLKEMPrivateKey(offeredLocalKeys.mlKEM)
        }
        // The chain the row was on may still have frames in flight. The epoch below stashes
        // the turn chain's tail, as the sender's epoch left it; the step would stash this
        // chain's tail only up to the turn frame's count, which the epoch frame does not carry.
        stepped = await core.stashOldReceivingChainTail(on: stepped)
        stepped = try await performReceivingRatchetStep(
            on: stepped,
            header: decrypted,
            headerRatchetKey: decrypted.ratchetPublicKey,
            headerKEMCiphertext: headerKEMCiphertext,
            localRatchetPrivateKey: localRatchetPrivateKey,
            localRatchetKEMPrivateKey: localRatchetKEMPrivateKey)
        var configuration = configuration
        configuration.state = stepped
        var redone = try await core.diffieHellmanRatchet(
            header: message.header,
            configuration: configuration,
            persist: false)
        if let receivingHeaderKey = opened.receivingHeaderKey {
            redone = await redone.updateReceivingHeaderKey(receivingHeaderKey)
        }
        redone = await redone.updateReceivingNextHeaderKey(opened.nextReceivingHeaderKey)
        // The header stash the first order left holds the same epoch keys, derived from the
        // same key, plus whatever the scan passed on its way to this header: the keys of the
        // epoch's earlier frames when a later one lands first.
        redone = await redone.setSkippedHeaderMessages(opened.skippedHeaderMessages)
        if opened.peerSupportsOneTimeKeyRetirement {
            redone = await redone.updatePeerSupportsOneTimeKeyRetirement(true)
        }
        return redone
    }

    private func markAlreadyDecrypted(
        _ messageNumber: Int,
        in state: RatchetState,
        configuration: RatchetConfiguration
    ) async -> RatchetState {
        var state = await state.updateAlreadyDecryptedMessageNumber(messageNumber)
        let oldestRetained = max(0, messageNumber - configuration.maxSkippedMessageKeys)
        let retained = state.alreadyDecryptedMessageNumbers.filter { $0 >= oldestRetained }
        state = await state.setAlreadyDecryptedMessageNumbers(Set(retained))
        return state
    }
    
    // Derive and stash skipped message keys and prepare the current message key; do not mutate live state
    private func deriveMessageKey(
        header: EncryptedHeader,
        configuration: RatchetConfiguration,
        state: RatchetState
    ) async throws -> (RatchetState, SymmetricKey) {
        var state: RatchetState = state
        guard let decrypted = header.decrypted else { throw RatchetError.headerDecryptFailed }
        let messageNumber = decrypted.messageNumber //n
        let receivedMessagesCount = state.receivedMessagesCount //Ns
        guard var receivingKey = state.receivingKey else { throw RatchetError.receivingKeyIsNil } //ck
        
        if receivedMessagesCount < messageNumber {
            let skippedCount = messageNumber - receivedMessagesCount
            if skippedCount > configuration.maxSkippedMessageKeys {
                throw RatchetError.maxSkippedHeadersExceeded
            }

            // Tag stashed keys with the chain they belong to (the sender's per-turn ratchet
            // key from this header) so equal indices across ratchet turns stay distinct.
            let chainTag = decrypted.ratchetPublicKey
            for i in receivedMessagesCount ..< messageNumber {
                let messageKey = try await core.symmetricKeyRatchet(from: receivingKey) //mk_i
                let nextReceivingKey = try await core.deriveChainKey(from: receivingKey, configuration: configuration) //nextCK
                let skipped = SkippedMessageKey(
                    remoteLongTermPublicKey: header.remoteLongTermPublicKey,
                    remoteOneTimePublicKey: header.remoteOneTimePublicKey?.rawRepresentation,
                    remoteMLKEMPublicKey: header.remoteMLKEMPublicKey.rawRepresentation,
                    messageIndex: i,
                    messageKey: messageKey,
                    chainRatchetPublicKey: chainTag)
                
                if !state.alreadyDecryptedMessageNumbers.contains(i) {
                    state = await state.updateSkippedMessage(skippedMessageKey: skipped)
                }
                state = await state.updateSkippedMessageIndex(i)
                receivingKey = nextReceivingKey
            }
            // The stash is bounded first-in, first-out like the header stash: a gap keeps its
            // own keys and evicts the oldest unclaimed ones.
            state = await state.removeFirstSkippedMessages(
                count: state.skippedMessageKeys.count - configuration.maxSkippedMessageKeys)
        }

        // Prepare current MK_n and next CK
        let messageKey = try await core.symmetricKeyRatchet(from: receivingKey) //mk_n
        let nextReceivingChain = try await core.deriveChainKey(from: receivingKey, configuration: configuration) //ck_after_n
        state = await state.updateReceivingKey(nextReceivingChain)
        return (state, messageKey)
    }
    
    /// Processes a received message by decrypting its contents using the associated message key.
    ///
    /// - Parameter decodedMessage: The parsed message containing the ratcheted header and message key.
    /// - Returns: The decrypted plaintext message data.
    /// - Throws: `RatchetError.decryptionFailed` if decryption cannot be completed.
    private func processFoundMessage(
        decodedMessage: DecodedMessage,
        messageNumber: Int,
        configuration: RatchetStateCore.SessionConfiguration
    ) async throws -> Data {
        
        var configuration = configuration
        guard var state = configuration.state else {
            throw RatchetError.stateUninitialized
        }
        
        let messageKey = try await core.symmetricKeyRatchet(from: decodedMessage.chainKey)
        let payloadAAD = try await payloadAssociatedData(for: decodedMessage.ratchetMessage.header)
        
        if state.receivingHandshakeFinished == false {
            let decryptedMessage = try decryptPayload(
                decodedMessage.ratchetMessage.ciphertext,
                using: messageKey,
                associatedData: payloadAAD)
            
            // If an OTK was used for this initial message and enforcement is enabled,
            // notify the delegate. The state copy is kept until the retirement gate
            // in encrypt removes it at a protocol-safe point.
            if await core.enforceOTKConsistency, let otkId = decodedMessage.ratchetMessage.header.oneTimeKeyId {
                await delegate?.updateOneTimeKey(remove: otkId)
            }
            
            // Increment count of received messages.
            state = await state.incrementReceivedMessagesCount()
            state = await state.updateReceivingHandshakeFinished(true)
            
            configuration.state = state
            try await core.updateSessionIdentity(configuration: configuration, persist: true)
            logger.log(level: .trace, message: "Initial receiving handshake succeeded")
            return decryptedMessage
        } else {
            let decryptedMessage = try decryptPayload(
                decodedMessage.ratchetMessage.ciphertext,
                using: messageKey,
                associatedData: payloadAAD)
            state = await state.incrementReceivedMessagesCount()
            state = await state.updateLastDecryptedMessageNumber(messageNumber)
            state = await markAlreadyDecrypted(
                messageNumber,
                in: state,
                configuration: core.defaultRatchetConfiguration)
            
            configuration.state = state
            try await core.updateSessionIdentity(configuration: configuration, persist: true)
            logger.log(level: .trace, message: "Decryption Succeeded")
            return decryptedMessage
        }
    }
    
    // Decrypt using a pre-derived message key. This function does NOT mutate state.
    private func processFoundMessage(
        ratchetMessage: RatchetMessage,
        usingMessageKey messageKey: SymmetricKey,
        messageNumber: Int
    ) async throws -> Data {
        let payloadAAD = try await payloadAssociatedData(for: ratchetMessage.header)
        return try decryptPayload(
            ratchetMessage.ciphertext,
            using: messageKey,
            associatedData: payloadAAD)
    }
    
    /// A container for a decrypted ratchet message and its corresponding symmetric key.
    private struct DecodedMessage: Sendable {
        let ratchetMessage: RatchetMessage
        let chainKey: SymmetricKey
    }
    
    /// Builds the AEAD associated data for payload encryption.
    private func payloadAssociatedData(for header: EncryptedHeader) async throws -> Data {
        let headerData = try BinaryEncoder().encode(header)
        return await core.defaultRatchetConfiguration.associatedData + headerData
    }

    private func encryptPayload(
        _ plaintext: Data,
        using messageKey: SymmetricKey,
        associatedData: Data
    ) throws -> Data {
        do {
            let sealedBox = try AES.GCM.seal(
                plaintext,
                using: messageKey,
                authenticating: associatedData)
            guard let combined = sealedBox.combined else {
                throw RatchetError.encryptionFailed
            }
            return combined
        } catch let error as RatchetError {
            throw error
        } catch {
            throw RatchetError.encryptionFailed
        }
    }

    private func decryptPayload(
        _ encryptedData: Data,
        using messageKey: SymmetricKey,
        associatedData: Data
    ) throws -> Data {
        let sealedBox = try AES.GCM.SealedBox(combined: encryptedData)
        return try AES.GCM.open(
            sealedBox,
            using: messageKey,
            authenticating: associatedData)
    }
    
    /// Performs the per-turn hybrid **receiving** ratchet step (spec `DHRatchet`, receiver half).
    ///
    /// Runs when a decrypted header advertises a ratchet public key different from the chain
    /// we are currently receiving on:
    /// 1. Spec `SkipMessageKeys(header.previousChainLength)`: derive and stash the remaining
    ///    keys of the *old* receiving chain (bounded by `maxSkippedMessageKeys`), tagged with
    ///    the old chain's ratchet key, so late old-chain frames still decrypt after the turn.
    /// 2. `dhOut = DH(localRatchetPrivateKey, headerRatchetKey)`;
    ///    `kemSS = decapsulate(headerKEMCiphertext)`.
    /// 3. `(rootKey, CKr) = KDF_RK(rootKey, dhOut || kemSS)` — identical inputs to the
    ///    sender's step, so CKr equals their CKs.
    /// 4. Adopts the peer's new ratchet publics (the next sending step encapsulates to the
    ///    new KEM key), resets the received counter for the new chain, and scopes
    ///    `alreadyDecryptedMessageNumbers` to it. Skipped caches are retained.
    ///
    /// Skipped-key stashes and all other mutations stay on the caller's working copy; nothing
    /// commits unless the message decrypts.
    private func performReceivingRatchetStep(
        on state: RatchetState,
        header: MessageHeader,
        headerRatchetKey: Data,
        headerKEMCiphertext: Data,
        localRatchetPrivateKey: Data,
        localRatchetKEMPrivateKey: Data
    ) async throws -> RatchetState {
        guard let rootKey = state.rootKey else {
            throw RatchetError.rootKeyIsNil
        }
        logger.log(level: .trace, message: "Performing per-turn hybrid receiving ratchet step")
        var state = state
        
        // 1. Retain the tail of the old receiving chain (spec SkipMessageKeys(header.pn)).
        if state.receivingHandshakeFinished,
           var oldReceivingKey = state.receivingKey,
           state.receivedMessagesCount < header.previousChainLength {
            let ratchetConfiguration = await core.defaultRatchetConfiguration
            let skippedCount = header.previousChainLength - state.receivedMessagesCount
            if skippedCount > ratchetConfiguration.maxSkippedMessageKeys {
                throw RatchetError.maxSkippedHeadersExceeded
            }
            if let oldChainTag = state.remoteRatchetPublicKey {
                for i in state.receivedMessagesCount ..< header.previousChainLength {
                    let messageKey = try await core.symmetricKeyRatchet(from: oldReceivingKey)
                    let nextReceivingKey = try await core.deriveChainKey(
                        from: oldReceivingKey,
                        configuration: ratchetConfiguration)
                    if !state.alreadyDecryptedMessageNumbers.contains(i) {
                        state = await state.updateSkippedMessage(skippedMessageKey: SkippedMessageKey(
                            remoteLongTermPublicKey: state.remoteLongTermPublicKey,
                            remoteOneTimePublicKey: state.remoteOneTimePublicKey?.rawRepresentation,
                            remoteMLKEMPublicKey: state.remoteMLKEMPublicKey.rawRepresentation,
                            messageIndex: i,
                            messageKey: messageKey,
                            chainRatchetPublicKey: oldChainTag))
                    }
                    oldReceivingKey = nextReceivingKey
                }
                state = await state.removeFirstSkippedMessages(
                    count: state.skippedMessageKeys.count - ratchetConfiguration.maxSkippedMessageKeys)
            }
        }

        // 2. Hybrid secrets: our current ratchet private (whose public the sender saw)
        //    against the sender's fresh ratchet public.
        let dhOutput = try await core.ratchetDH(
            localPrivate: localRatchetPrivateKey,
            remotePublic: headerRatchetKey)
        let kemSharedSecret = try localRatchetKEMPrivateKey.decodeMLKem1024()
            .decapsulate(headerKEMCiphertext).bytes
        
        // 3. Root KDF step -> new root + new receiving chain.
        let derived = await core.kdfRootKey(rootKey, input: dhOutput + kemSharedSecret)
        
        // 4. Switch to the new chain.
        state = await state.updateRootKey(derived.rootKey)
        state = await state.updateReceivingKey(derived.chainKey)
        state = await state.updateRemoteRatchetPublicKey(headerRatchetKey)
        state = await state.updateRemoteRatchetKEMPublicKey(header.ratchetKEMPublicKey)
        state = await state.updateReceivedMessagesCount(0)
        state = await state.resetAlreadyDecryptedMessageNumber()
        // The message-key lane is now on the ratchet; the PQXDH bootstrap lane is subsumed.
        state = await state.updateReceivingHandshakeFinished(true)
        return state
    }
    
    /// Performs the per-turn hybrid **sending** ratchet step (spec `DHRatchet`, sender half,
    /// with deferred key generation).
    ///
    /// Runs on the first send after the peer took a turn:
    /// 1. Generates fresh local Curve25519 + ML-KEM-1024 ratchet key pairs.
    /// 2. `dhOut = DH(newLocalRatchet, remoteRatchetPublicKey)`;
    ///    `kemCt, kemSS = encapsulate(remoteRatchetKEMPublicKey)`.
    /// 3. `(rootKey, CKs) = KDF_RK(rootKey, dhOut || kemSS)`.
    /// 4. `previousMessagesCount = sentMessagesCount`, `sentMessagesCount = 0`.
    ///
    /// The new ratchet publics and `kemCt` ride in every encrypted header of the new chain
    /// (not just the boundary frame) so the receiver can complete the matching receiving step
    /// even if the first message of the chain is lost.
    private func performSendingRatchetStep(on state: RatchetState) async throws -> RatchetState {
        guard let remoteRatchetPublicKey = state.remoteRatchetPublicKey,
              let remoteRatchetKEMPublicKey = state.remoteRatchetKEMPublicKey,
              let rootKey = state.rootKey else {
            throw RatchetError.stateUninitialized
        }
        logger.log(level: .trace, message: "Performing per-turn hybrid sending ratchet step")
        
        // 1. Fresh per-turn key pairs.
        let newRatchetPrivateKey = crypto.generateCurve25519PrivateKey()
        let newRatchetKEMPrivateKey = try MLKEM1024.PrivateKey().encode()
        
        // 2. Hybrid secrets against the peer's latest advertised ratchet keys.
        let dhOutput = try await core.ratchetDH(
            localPrivate: newRatchetPrivateKey.rawRepresentation,
            remotePublic: remoteRatchetPublicKey)
        let remoteKEM = try MLKEM1024.PublicKey(rawRepresentation: remoteRatchetKEMPublicKey)
        let kemResult = try remoteKEM.encapsulate()
        
        // 3. Root KDF step -> new root + new sending chain.
        let derived = await core.kdfRootKey(rootKey, input: dhOutput + kemResult.sharedSecret.bytes)
        
        // 4. Commit the turn into the working state.
        var state = state
        state = await state.updateRootKey(derived.rootKey)
        state = await state.updateSendingKey(derived.chainKey)
        state = await state.updateLocalRatchetPrivateKey(newRatchetPrivateKey.rawRepresentation)
        state = await state.updateLocalRatchetKEMPrivateKey(newRatchetKEMPrivateKey)
        state = await state.updateLocalRatchetKEMCiphertext(kemResult.encapsulated)
        state = await state.updateSendingChainRemoteRatchetKey(remoteRatchetPublicKey)
        state = await state.updatePreviousMessagesCount(state.sentMessagesCount)
        state = await state.updateSentMessagesCount(0)
        return state
    }
    
}

extension MessageRatchet {
    /// Encrypts a message header using the current sending header key (`HKs`).
    ///
    /// This function encrypts the `MessageHeader` under the sender's current header key.
    /// The header key is established during the initial handshake and then ratcheted
    /// (symmetrically) per message thereafter; on DH ratchet steps a new header key is
    /// derived from the PQXDH result.
    ///
    /// - Parameters:
    ///   - header: The clear (unencrypted) message header to be encrypted.
    ///   - remotePublicLongTermKey: The recipient's Curve public key.
    ///   - remoteOneTimePublicKey: The recipient's ephemeral Curve public key.
    ///   - remoteMLKEMPublicKey: The recipient's MLKEM public key.
    ///
    /// - Returns: An `EncryptedHeader` struct containing the ciphertext of the header and associated metadata.
    ///
    /// - Throws:
    ///   - `RatchetError.stateUninitialized` if the current session state is unavailable.
    ///   - `RatchetError.headerKeysNil` if the current sending header key is missing.
    ///   - `RatchetError.missingCipherText` if required ciphertext placeholders are missing.
    ///   - `RatchetError.headerEncryptionFailed` if header encryption fails.
    private func encryptHeader(
        _ header: MessageHeader,
        remoteLongTermPublicKey: RemoteLongTermPublicKey,
        remoteOneTimePublicKey: RemoteOneTimePublicKey?,
        remoteMLKEMPublicKey: RemoteMLKEMPublicKey,
        oneTimeKeyId: UUID?,
        mlKEMOneTimeKeyId: UUID,
        configuration: RatchetStateCore.SessionConfiguration
    ) async throws -> EncryptedHeader {
        
        guard let state = configuration.state else {
            throw RatchetError.stateUninitialized
        }
        
        guard let sendingHeaderKey = state.sendingHeaderKey else {
            throw RatchetError.headerKeysNil
        }
        
        guard let headerCiphertext = state.headerCiphertext else {
            throw RatchetError.missingCipherText
        }
        
        guard let messageCiphertext = state.messageCiphertext else {
            throw RatchetError.missingCipherText
        }
        
        // 1. Serialize the message header using BinaryEncoder.
        let headerPlain = try BinaryEncoder().encode(header)
        
        // 2. Construct a 96-bit nonce using the message counter.
        let counter = state.sentMessagesCount
        let nonceSize = 12
        var ctrBytes = withUnsafeBytes(of: UInt64(counter).bigEndian) { Data($0) }
        ctrBytes.append(contentsOf: [UInt8](repeating: 0, count: nonceSize - ctrBytes.count))
        
        let nonce = try AES.GCM.Nonce(data: ctrBytes)
        let messageKey = try await core.symmetricKeyRatchet(from: sendingHeaderKey)
        
        // 3. Encrypt the serialized header.
        guard let encrypted = try crypto.encrypt(
            data: headerPlain,
            symmetricKey: messageKey,
            nonce: nonce) else {
            throw RatchetError.headerEncryptionFailed
        }
        
        return EncryptedHeader(
            remoteLongTermPublicKey: remoteLongTermPublicKey,
            remoteOneTimePublicKey: remoteOneTimePublicKey,
            remoteMLKEMPublicKey: remoteMLKEMPublicKey,
            headerCiphertext: headerCiphertext,
            messageCiphertext: messageCiphertext,
            oneTimeKeyId: oneTimeKeyId,
            mlKEMOneTimeKeyId: mlKEMOneTimeKeyId,
            encrypted: encrypted)
    }
}

extension MessageRatchet {
    
    /// Decrypts an encrypted header using skipped keys and the next keys on the header chain.
    ///
    /// `receivingHeaderKey` holds the newest key that opened a frame, or the PQXDH result while the
    /// handshake is unfinished. The method attempts header decryption in the following bounded order
    /// per call:
    /// 1. All stashed header keys in `skippedHeaderMessages` (to handle out-of-order delivery). A
    ///    match removes that entry and leaves `receivingHeaderKey` untouched.
    /// 2. The next header key, advancing up to `maxSkippedMessageKeys` times. A match moves
    ///    `receivingHeaderKey` to that key and stashes only the keys scanned before it, so a key
    ///    that opened a frame never enters the stash.
    ///
    /// The stash is bounded first-in, first-out: when a new gap would pass `maxSkippedMessageKeys`,
    /// the oldest entries are dropped and the frame still decrypts. A full stash never rejects a
    /// frame; only running out of scan steps in one call does.
    ///
    /// Rows persisted before used keys stayed out of the stash keep those stale entries until later
    /// gaps evict them, which costs about `maxSkippedMessageKeys` extra AEAD attempts per frame. That
    /// cost is accepted: such a row decrypts its next frame without a lane reset.
    ///
    /// - Parameters:
    ///   - encryptedHeader: The received `EncryptedHeader` to decrypt.
    ///   - configuration: The session configuration containing ratchet state.
    /// - Returns: The same `EncryptedHeader` with its `decrypted` header populated on success, and the
    ///   working state to commit once the payload decrypts.
    /// - Throws:
    ///   - `RatchetError.stateUninitialized` if session state is unavailable.
    ///   - `RatchetError.receivingHeaderKeyIsNil` if the current header key is missing.
    ///   - `RatchetError.maxSkippedHeadersExceeded` if the bounded advancement limit is reached.
    ///
    /// - Important: Do not surface low-level crypto errors to untrusted clients; map to application-safe errors.
    private func decryptHeaderWithWorkingState(
        encryptedHeader: EncryptedHeader,
        configuration: RatchetStateCore.SessionConfiguration
    ) async throws -> (EncryptedHeader, RatchetState) {
        guard let state = configuration.state else {
            throw RatchetError.stateUninitialized
        }
        // Try any stashed header keys first
        for skipped in state.skippedHeaderMessages {
            if let header = try? await attemptHeaderDecryption(encryptedHeader: encryptedHeader, chainKey: skipped.chainKey) {
                // Evict the consumed skipped header key from the working state. Each header
                // chain key decrypts exactly one message's header, so once matched it can
                // never be needed again. The eviction only persists when the caller commits
                // this working state after a successful payload decrypt.
                let stateAfterUse = await state.removeSkippedHeaderMessage(skipped)
                return (header, stateAfterUse)
            }
        }
        guard let receivingHeaderKey = state.receivingHeaderKey else {
            throw RatchetError.receivingHeaderKeyIsNil
        }
        let ratchetConfiguration = await core.defaultRatchetConfiguration
        var candidate = receivingHeaderKey
        if state.receivingHandshakeFinished {
            candidate = try await core.deriveChainKey(from: receivingHeaderKey, configuration: ratchetConfiguration)
        }
        var scannedKeys: [SymmetricKey] = []
        // Note: `0...max` (not `0..<max`) is intentional — a gap of exactly `maxSkippedMessageKeys`
        // requires `max` advance iterations plus one final attempt with the advanced key.
        for _ in 0...ratchetConfiguration.maxSkippedMessageKeys {
            if let header = try? await attemptHeaderDecryption(encryptedHeader: encryptedHeader, chainKey: candidate) {
                var stateAfterUse = await state.updateReceivingHeaderKey(candidate)
                for scannedKey in scannedKeys {
                    stateAfterUse = await stateAfterUse.incrementSkippedHeaderIndex()
                    let skippedHeader = SkippedHeaderMessage(chainKey: scannedKey, index: stateAfterUse.headerIndex)
                    stateAfterUse = await stateAfterUse.updateSkippedHeaderMessage(skippedHeader)
                }
                stateAfterUse = await stateAfterUse.removeFirstSkippedHeaderMessages(
                    count: stateAfterUse.skippedHeaderMessages.count - ratchetConfiguration.maxSkippedMessageKeys)
                return (header, stateAfterUse)
            }
            scannedKeys.append(candidate)
            candidate = try await core.deriveChainKey(from: candidate, configuration: ratchetConfiguration)
        }
        throw RatchetError.maxSkippedHeadersExceeded
    }
    
    
    private func attemptHeaderDecryption(
        encryptedHeader: EncryptedHeader,
        chainKey: SymmetricKey
    ) async throws -> EncryptedHeader {
        var encryptedHeader = encryptedHeader
        let messageKey = try await core.symmetricKeyRatchet(from: chainKey)
        
        guard let decryptedData = try crypto.decrypt(data: encryptedHeader.encrypted, symmetricKey: messageKey) else {
            throw CryptoError.decryptionFailed
        }
        let header = try BinaryDecoder().decode(MessageHeader.self, from: decryptedData)
        encryptedHeader.setDecrypted(header)
        return encryptedHeader
    }
    
}
