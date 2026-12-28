//
//  ManyTurnsTests.swift
//  double-ratchet-kit
//

import Crypto
import Dispatch
import Foundation
import NeedleTailCrypto
import Testing
@testable import DoubleRatchetKit

/// The ratchets run on the caller's executor; this one is a serial queue.
final class TurnsQueueExecutor: SerialExecutor {
    private let queue = DispatchQueue(label: "ratchet-turns")

    func asUnownedSerialExecutor() -> UnownedSerialExecutor { UnownedSerialExecutor(complexEquality: self) }
    func checkIsolated() { dispatchPrecondition(condition: .onQueue(queue)) }

    func enqueue(_ job: consuming ExecutorJob) {
        let job = UnownedJob(job)
        queue.async { job.runSynchronously(on: self.asUnownedSerialExecutor()) }
    }
}

/// Keeps nothing: what a real store costs is not measured here.
final class TurnsNoStore: SessionIdentityDelegate {
    func updateSessionIdentity(_ identity: SessionIdentity) async throws {}
    func fetchOneTimePrivateKey(_ id: UUID?) async throws -> X25519PrivateKey? { nil }
    func updateOneTimeKey(remove id: UUID) async {}
}

/// One side of a conversation: its keys, and its ratchet.
struct TurnsSide {
    let ratchet: MessageRatchet
    let privateKeys: LocalKeys
    let publicKeys: RemoteKeys
    let signing = Curve25519.Signing.PrivateKey()
    let databaseKey = SymmetricKey(size: .bits256)

    init(executor: TurnsQueueExecutor, store: TurnsNoStore) async throws {
        let crypto = NeedleTailCrypto()
        let longTerm = crypto.generateCurve25519PrivateKey(), oneTime = crypto.generateCurve25519PrivateKey()
        let kem = try crypto.generateMLKem1024PrivateKey()
        let longTermId = UUID(), oneTimeId = UUID(), kemId = UUID()
        privateKeys = LocalKeys(
            longTerm: try X25519PrivateKey(id: longTermId, longTerm.rawRepresentation),
            oneTime: try X25519PrivateKey(id: oneTimeId, oneTime.rawRepresentation),
            mlKEM: try MLKEMPrivateKey(id: kemId, kem.encode()))
        publicKeys = RemoteKeys(
            longTerm: try X25519PublicKey(id: longTermId, longTerm.publicKey.rawRepresentation),
            oneTime: try X25519PublicKey(id: oneTimeId, oneTime.publicKey.rawRepresentation),
            mlKEM: try MLKEMPublicKey(id: kemId, kem.publicKey.rawRepresentation))
        ratchet = MessageRatchet(executor: executor)
        await ratchet.setDelegate(store)
        await ratchet.setLogLevel(.error)
    }

    /// The record that the other side keeps of this one.
    func identity(readableWith key: SymmetricKey) throws -> SessionIdentity {
        try SessionIdentity(
            id: UUID(),
            props: .init(
                secretName: "someone", deviceId: UUID(), sessionContextId: 1,
                longTermPublicKey: publicKeys.longTerm.rawRepresentation, signingPublicKey: signing.publicKey.rawRepresentation,
                mlKEMPublicKey: publicKeys.mlKEM, oneTimePublicKey: publicKeys.oneTime, deviceName: "Device", isMasterDevice: true),
            symmetricKey: key)
    }
}

/// Alice and Bob, before the first message.
struct TurnsPair {
    private let executor = TurnsQueueExecutor()
    private let store = TurnsNoStore()
    let alice: TurnsSide
    let bob: TurnsSide
    let bobAtAlice: SessionIdentity
    let aliceAtBob: SessionIdentity

    init() async throws {
        alice = try await TurnsSide(executor: executor, store: store)
        bob = try await TurnsSide(executor: executor, store: store)
        bobAtAlice = try bob.identity(readableWith: alice.databaseKey)
        aliceAtBob = try alice.identity(readableWith: bob.databaseKey)
    }

    func aliceStarts() async throws {
        try await alice.ratchet.initiateSession(
            sessionIdentity: bobAtAlice, sessionSymmetricKey: alice.databaseKey, remoteKeys: bob.publicKeys, localKeys: alice.privateKeys)
    }

    func bobAnswers(_ first: RatchetMessage) async throws {
        try await bob.ratchet.respondToSession(
            sessionIdentity: aliceAtBob, sessionSymmetricKey: bob.databaseKey, header: first.header, localKeys: bob.privateKeys)
    }

    func bobStarts() async throws {
        try await bob.ratchet.initiateSession(
            sessionIdentity: aliceAtBob, sessionSymmetricKey: bob.databaseKey, remoteKeys: alice.publicKeys, localKeys: bob.privateKeys)
    }

    func aliceReads(_ answer: RatchetMessage) async throws {
        try await alice.ratchet.respondToSession(
            sessionIdentity: bobAtAlice, sessionSymmetricKey: alice.databaseKey, header: answer.header, localKeys: alice.privateKeys)
    }

    func send(_ text: Data) async throws -> RatchetMessage { try await alice.ratchet.encrypt(plainText: text, sessionId: bobAtAlice.id) }
    func receive(_ message: RatchetMessage) async throws -> Data { try await bob.ratchet.decrypt(message, sessionId: aliceAtBob.id) }

    func close() async throws {
        try await alice.ratchet.flushAndClose()
        try await bob.ratchet.flushAndClose()
    }
}

@Suite("A long conversation with many key changes")
struct ManyTurnsTests {
    /// Every turn makes each side take new ratchet keys, so the public keys a sender puts
    /// in its headers change far more often than the ratchet keeps derived ones for.
    @Test("Every message of 120 turns is read, in both directions")
    func everyMessageIsRead() async throws {
        let pair = try await TurnsPair()
        try await pair.aliceStarts()
        let first = try await pair.alice.ratchet.encrypt(plainText: Data("first".utf8), sessionId: pair.bobAtAlice.id)
        try await pair.bobAnswers(first)
        #expect(try await pair.bob.ratchet.decrypt(first, sessionId: pair.aliceAtBob.id) == Data("first".utf8))
        for turn in 0..<120 {
            let aliceSends = turn.isMultiple(of: 2)
            let sender = aliceSends ? pair.bob : pair.alice, reader = aliceSends ? pair.alice : pair.bob
            let senderSession = aliceSends ? pair.aliceAtBob.id : pair.bobAtAlice.id
            let readerSession = aliceSends ? pair.bobAtAlice.id : pair.aliceAtBob.id
            for part in 0..<3 {
                let text = Data("turn \(turn) part \(part)".utf8)
                let message = try await sender.ratchet.encrypt(plainText: text, sessionId: senderSession)
                #expect(try await reader.ratchet.decrypt(message, sessionId: readerSession) == text)
            }
        }
        try await pair.close()
    }
}
