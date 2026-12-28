// swift-tools-version: 6.4

import PackageDescription

// A package of its own, so that nothing that uses DoubleRatchetKit ever downloads the benchmark tool.
// Benchmarks/README.md says how to run it.
let package = Package(
    name: "Benchmarks",
    platforms: [.macOS("26.0")],
    dependencies: [
        .package(name: "double-ratchet-kit", path: ".."),
        .package(url: "https://github.com/ordo-one/benchmark.git", from: "1.47.0"),
        .package(url: "https://github.com/needletails/needletail-crypto.git", from: "2.0.0"),
    ],
    targets: [
        .executableTarget(
            name: "RatchetBenchmarks",
            dependencies: [
                .product(name: "DoubleRatchetKit", package: "double-ratchet-kit"),
                .product(name: "NeedleTailCrypto", package: "needletail-crypto"),
                .product(name: "Benchmark", package: "benchmark"),
            ],
            path: "Benchmarks/RatchetBenchmarks",
            plugins: [.plugin(name: "BenchmarkPlugin", package: "benchmark")]
        ),
    ]
)
