// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MythrilWalletExchange",
    platforms: [
        .iOS(.v17)
    ],
    products: [
        .library(
            name: "MythrilWalletExchange",
            targets: ["MythrilWalletExchange"]
        )
    ],
    dependencies: [
        .package(url: "https://github.com/iCepa/Tor.framework.git", from: "409.18.1")
    ],
    targets: [
        .target(
            name: "MythrilWalletExchange",
            dependencies: [
                .product(name: "CTor", package: "Tor.framework")
            ],
            path: "Sources",
            resources: [
                .copy("Resources/www")
            ]
        )
    ]
)
