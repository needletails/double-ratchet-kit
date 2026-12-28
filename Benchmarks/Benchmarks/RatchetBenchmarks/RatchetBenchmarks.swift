import Benchmark
import DoubleRatchetKit
import Foundation

struct WrongResult: Error {}

let benchmarks: @Sendable () -> Void = {
    Benchmark.defaultConfiguration = .init(
        metrics: [.wallClock, .instructions, .mallocCountTotal],
        warmupIterations: 2,
        maxDuration: .seconds(1)
    )

    let text = Data("Are we still on for lunch?".utf8)

    Benchmark("Start a session and read its first message") { benchmark in
        let pair = try await Pair()
        benchmark.startMeasurement()
        try await pair.aliceStarts()
        let first = try await pair.send(text)
        try await pair.bobAnswers(first)
        let read = try await pair.receive(first)
        benchmark.stopMeasurement()
        guard read == text else { throw WrongResult() }
        try await pair.close()
    }

    // The first message back starts the other direction, with a key exchange of its own.
    Benchmark("Answer for the first time, and read the answer") { benchmark in
        let pair = try await Pair()
        try await pair.aliceStarts()
        let first = try await pair.send(text)
        try await pair.bobAnswers(first)
        _ = try await pair.receive(first)
        benchmark.startMeasurement()
        try await pair.bobStarts()
        let answer = try await pair.bob.ratchet.encrypt(plainText: text, sessionId: pair.aliceAtBob.id)
        try await pair.aliceReads(answer)
        let read = try await pair.alice.ratchet.decrypt(answer, sessionId: pair.bobAtAlice.id)
        benchmark.stopMeasurement()
        guard read == text else { throw WrongResult() }
        try await pair.close()
    }

    // An open conversation in one direction, on one ratchet chain.
    for (name, size) in [("26 bytes", 26), ("64 KB", 64 * 1_024)] {
        let body = Data(repeating: 0x41, count: size)

        Benchmark("Encrypt 10 messages, \(name)") { benchmark in
            let pair = try await Pair()
            try await pair.aliceStarts()
            _ = try await pair.send(body)
            benchmark.startMeasurement()
            for _ in 0..<10 { blackHole(try await pair.send(body)) }
            benchmark.stopMeasurement()
            try await pair.close()
        }

        Benchmark("Decrypt 10 messages, \(name)") { benchmark in
            let pair = try await Pair()
            try await pair.aliceStarts()
            let first = try await pair.send(body)
            try await pair.bobAnswers(first)
            _ = try await pair.receive(first)
            var messages: [RatchetMessage] = []
            for _ in 0..<10 { messages.append(try await pair.send(body)) }
            benchmark.startMeasurement()
            for message in messages { blackHole(try await pair.receive(message)) }
            benchmark.stopMeasurement()
            try await pair.close()
        }
    }

    // The last of 51 messages arrives first, so the keys of the 50 before it are made and kept.
    Benchmark("Decrypt a message that overtook 50 others") { benchmark in
        let pair = try await Pair()
        try await pair.aliceStarts()
        let first = try await pair.send(text)
        try await pair.bobAnswers(first)
        _ = try await pair.receive(first)
        for _ in 0..<50 { _ = try await pair.send(text) }
        let last = try await pair.send(text)
        benchmark.startMeasurement()
        let read = try await pair.receive(last)
        benchmark.stopMeasurement()
        guard read == text else { throw WrongResult() }
        try await pair.close()
    }
}
