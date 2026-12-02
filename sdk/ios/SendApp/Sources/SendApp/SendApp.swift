// SPDX-License-Identifier: MIT OR Apache-2.0
import SwiftUI
import SendKit

@main
struct SoraneSendApp: App {
    @StateObject private var viewModel: SendViewModel

    init() {
        #if canImport(Security)
        let store: IdentityStore = KeychainIdentityStore()
        #else
        let store: IdentityStore = InMemoryIdentityStore()
        #endif
        _viewModel = StateObject(wrappedValue: SendViewModel(identityStore: store))
    }

    var body: some Scene {
        WindowGroup {
            SendAppScreen(viewModel: viewModel)
        }
    }
}
