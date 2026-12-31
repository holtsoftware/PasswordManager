import XCTest

// Uses the app in the simulator as a person would.
final class Walkthrough: XCTestCase {
    let app = XCUIApplication(bundleIdentifier: "io.github.holtsoftware.passwordmanager")
    let password = "only-a-test-password"

    override func setUp() { continueAfterFailure = false }

    func shot(_ name: String) {
        guard let out = ProcessInfo.processInfo.environment["OUT"] else { return }
        try? XCUIScreen.main.screenshot().pngRepresentation.write(to: URL(fileURLWithPath: "\(out)/\(name).png"))
        try? app.debugDescription.write(toFile: "\(out)/\(name).txt", atomically: true, encoding: .utf8)
    }
    func element(_ text: String) -> XCUIElement {
        app.descendants(matching: .any).matching(NSPredicate(format: "label ==[c] %@ OR label BEGINSWITH[c] %@", text, text + ":")).firstMatch
    }
    func tap(_ text: String, wait: TimeInterval = 15) {
        let e = element(text)
        if !e.waitForExistence(timeout: wait) {
            shot("failed")
            return XCTFail("'\(text)' isn't on the screen")
        }
        e.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).tap() // Qt's items don't always count as hittable
        sleep(1)
    }
    func tapAt(_ x: Double, _ y: Double) {
        app.coordinate(withNormalizedOffset: CGVector(dx: x, dy: y)).tap()
        sleep(2)
    }

    func testCreateAndReopen() {
        app.launch()
        sleep(10)
        shot("1-setup")
        tapAt(0.45, 0.489) // the password fields, which both have the same label
        app.typeText(password)
        shot("2-typed")
        app.typeText("\n") // closes the keyboard
        sleep(2)
        shot("3-keyboard-closed")
        tapAt(0.45, 0.604)
        app.typeText(password + "\n")
        sleep(2)
        shot("4-filled")
        tap("Create vault")
        XCTAssertTrue(element("I have saved the secret key").waitForExistence(timeout: 60))
        shot("5-secret-key")
        tap("I have saved the secret key")
        tap("Continue")
        sleep(3)
        shot("6-list")

        // The master password alone isn't enough: this needs the secret key back from the Keychain.
        app.terminate()
        app.launch()
        XCTAssertTrue(element("Unlock").waitForExistence(timeout: 60))
        shot("7-locked")
        XCTAssertFalse(element("Add").exists)
        app.typeText(password + "\n")
        XCTAssertTrue(element("Add").waitForExistence(timeout: 60))
        shot("8-unlocked")
    }
}
