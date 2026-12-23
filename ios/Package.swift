// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SecureCrypt",
    defaultLocalization: "en",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [
        .library(name: "SecureCryptCore", targets: ["SecureCryptCore"]),
        .library(name: "SecureCryptApp", targets: ["SecureCryptApp"]),
    ],
    dependencies: [
        // Apache-2.0. Pinned exactly.
        .package(url: "https://github.com/apple/swift-crypto.git", exact: "5.4.0"),
    ],
    targets: [
        // Reference Argon2 (CC0 / Apache-2.0), commit f57e61e1 (2021-06-25). Plain C reference, supports lanes 1..N.
        .target(name: "CArgon2", path: "Sources/CArgon2",
                exclude: ["LICENSE"],
                cSettings: [.define("ARGON2_NO_THREADS")]),
        // Tarsnap scrypt reference (BSD-2), commit cbdef576 (portable code path only).
        .target(name: "CScrypt", path: "Sources/CScrypt", exclude: ["LICENSE"]),
        .target(name: "SecureCryptCore",
                dependencies: [.product(name: "Crypto", package: "swift-crypto"), "CArgon2", "CScrypt", "CGzip"]),
        .target(name: "CGzip", linkerSettings: [.linkedLibrary("z")]),
        .target(name: "SecureCryptApp", dependencies: ["SecureCryptCore"],
                resources: [.process("Resources")], swiftSettings: [.swiftLanguageMode(.v5)]),
        .testTarget(name: "SecureCryptCoreTests", dependencies: ["SecureCryptCore"],
                    resources: [.copy("Resources")]),
    ]
)
