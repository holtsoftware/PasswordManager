import SwiftUI

@main
struct Login: App {
    @State private var user = ""
    @State private var password = ""
    var body: some Scene {
        WindowGroup {
            VStack(spacing: 20) {
                TextField("User", text: $user).textContentType(.username).textInputAutocapitalization(.never)
                SecureField("Password", text: $password).textContentType(.password)
                Text("user=\(user) length=\(password.count)")
            }
            .textFieldStyle(.roundedBorder)
            .padding(40)
        }
    }
}
