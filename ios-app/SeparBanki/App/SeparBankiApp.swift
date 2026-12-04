import SwiftUI

@main
struct SeparBankiApp: App {
    @AppStorage("separ_dark_mode") private var darkMode = false

    var body: some Scene {
        WindowGroup {
            ContentView(darkMode: $darkMode)
                .environment(\.layoutDirection, .rightToLeft)
                .preferredColorScheme(darkMode ? .dark : .light)
                .task {
                    await RulesRepository.refreshInBackground()
                }
        }
    }
}
