import SwiftUI

@main
struct Login: App {
    @State private var user = ""
    @State private var password = ""
    @State private var code = ""
    var body: some Scene {
        WindowGroup {
            VStack(spacing: 20) {
                TextField("User", text: $user).textContentType(.username).textInputAutocapitalization(.never)
                SecureField("Password", text: $password).textContentType(.password)
                TextField("Code", text: $code).textContentType(.oneTimeCode).keyboardType(.numberPad)
                Text("code length=\(code.count)")
                Text("user=\(user) length=\(password.count)")
            }
            .textFieldStyle(.roundedBorder)
            .padding(40)
        }
    }
}
