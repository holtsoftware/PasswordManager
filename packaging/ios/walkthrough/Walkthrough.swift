import XCTest

// Uses the app in the simulator as a person would.
final class Walkthrough: XCTestCase {
    let app = XCUIApplication(bundleIdentifier: "io.github.holtsoftware.passwordmanager")
    let password = "onlyatestpassword" // only letters, which are all on the keyboard's first page

    override func setUp() { continueAfterFailure = false }
    override func tearDown() { shot("last") }

    func shot(_ name: String) {
        guard let out = ProcessInfo.processInfo.environment["OUT"] else { return }
        try? XCUIScreen.main.screenshot().pngRepresentation.write(to: URL(fileURLWithPath: "\(out)/\(name).png"))
        try? app.debugDescription.write(toFile: "\(out)/\(name).txt", atomically: true, encoding: .utf8)
    }
    func element(_ text: String) -> XCUIElement {
        app.descendants(matching: .any).matching(NSPredicate(format: "label ==[c] %@ OR label BEGINSWITH[c] %@", text, text + ":")).firstMatch
    }
    // The simulator can be very slow, so this waits for things to happen, as a person would.
    func waitUntil(_ what: String, _ happened: () -> Bool) {
        let end = Date().addingTimeInterval(60)
        while !happened() {
            if Date() > end { return XCTFail("Waited too long until \(what)") }
            usleep(500_000)
        }
    }
    func tap(_ text: String, wait: TimeInterval = 15) {
        let e = element(text)
        XCTAssertTrue(e.waitForExistence(timeout: wait), "'\(text)' isn't on the screen")
        waitUntil("'\(text)' can be used") { e.isEnabled }
        e.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).tap() // Qt's items don't always count as hittable
        sleep(1)
    }
    // typeText() can't tell that one of Qt's fields has the focus, so this taps the keys on the screen.
    // If the simulator hides them because it has a "real" keyboard, it uses that one.
    var keysOnScreen: Bool { app.keyboards.keys["space"].isHittable || app.keyboards.keys["a"].isHittable }
    // Decided once for each text: a hidden keyboard is still listed, and sometimes even counts as hittable.
    var tapsKeys = false
    func type(_ text: String) {
        let keyboard = app.keyboards.firstMatch
        XCTAssertTrue(keyboard.waitForExistence(timeout: 15), "There is no keyboard")
        let tip = keyboard.buttons["Continue"] // shown the first time a keyboard is used
        if tip.exists && tip.isHittable { tip.tap() }
        // The keys can't be tapped until the keyboard has finished sliding in.
        sleep(2)
        let end = Date().addingTimeInterval(10)
        while !keysOnScreen && Date() < end { usleep(500_000) }
        tapsKeys = keysOnScreen
        print("Keys on the screen: \(tapsKeys)")
        for c in text {
            if tapsKeys {
                keyboard.keys.matching(NSPredicate(format: "label ==[c] %@", String(c))).firstMatch.tap()
            } else {
                app.typeKey(String(c), modifierFlags: [])
            }
        }
    }
    func pressReturn() {
        if tapsKeys {
            let names = ["return", "done", "go", "next"]
            app.keyboards.buttons.matching(NSPredicate(format: "label IN[c] %@", names as NSArray)).firstMatch.tap()
        } else {
            app.typeKey(.return, modifierFlags: [])
        }
        sleep(1)
        // Not isHittable: that fails the test if the key goes away while it looks.
        let end = Date().addingTimeInterval(tapsKeys ? 10 : 2)
        while app.keyboards.firstMatch.exists && Date() < end { usleep(500_000) }
        sleep(1)
    }
    func showFace(matching: Bool) {
        let name = "com.apple.BiometricKit_Sim.pearl." + (matching ? "match" : "nomatch")
        CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(), CFNotificationName(name as CFString), nil, nil, true)
        sleep(4)
    }
    // A face that is shown before iOS looks for one is ignored, and a slow simulator can take long to start looking.
    func showFace(matching: Bool, until happened: XCUIElement) {
        for _ in 1...4 where !happened.exists {
            showFace(matching: matching)
            if !matching { XCTAssertFalse(element("Add").exists, "A wrong face opened the vault") }
            _ = happened.waitForExistence(timeout: 10)
        }
    }
    func tapPasswordField(_ index: Int) {
        let fields = app.textFields.matching(NSPredicate(format: "identifier CONTAINS 'PasswordField'"))
        XCTAssertGreaterThan(fields.count, index)
        fields.element(boundBy: index).coordinate(withNormalizedOffset: CGVector(dx: 0.3, dy: 0.5)).tap()
        sleep(2)
    }

    func testCreateAndReopen() {
        app.launch()
        sleep(10)
        shot("1-setup")
        tapPasswordField(0)
        shot("2-keyboard")
        type(password)
        pressReturn()
        shot("3-keyboard-closed")
        tapPasswordField(1)
        type(password)
        pressReturn()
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
        if !app.keyboards.firstMatch.exists { tapPasswordField(0) }
        type(password)
        pressReturn()
        XCTAssertTrue(element("Add").waitForExistence(timeout: 60))
        shot("8-unlocked")

        // Turn on Face ID. try-app.sh has given the simulator a face.
        tap("More Actions")
        shot("9-menu")
        tap("Unlock with Face ID")
        tap("OK")
        let allow = XCUIApplication(bundleIdentifier: "com.apple.springboard").alerts.buttons.matching(
            NSPredicate(format: "label IN %@", ["Allow", "OK"] as NSArray)).firstMatch
        if allow.waitForExistence(timeout: 10) { allow.tap() } // iOS asks once whether the app may use it
        sleep(5)
        shot("10-asking-first-time")
        for _ in 1...4 { showFace(matching: true) } // ignored unless it is being asked for, which can take a while
        shot("11-face-id-on")
        XCTAssertFalse(app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'set up'")).firstMatch.exists,
                       "Face ID couldn't be turned on")

        app.terminate()
        app.launch()
        tap("Unlock with Face ID", wait: 60)
        sleep(5)
        XCTAssertFalse(element("Add").exists, "It opened without asking for a face")
        shot("12-asking")
        showFace(matching: true, until: element("Add"))
        shot("13-right-face")
        XCTAssertTrue(element("Add").exists, "The right face didn't open the vault")

        app.terminate()
        app.launch()
        tap("Unlock with Face ID", wait: 60)
        sleep(5)
        let again = XCUIApplication(bundleIdentifier: "com.apple.springboard").buttons["Try Face ID Again"]
        showFace(matching: false, until: again)
        shot("14-wrong-face")
        XCTAssertTrue(again.exists, "iOS didn't notice the wrong face")
        XCTAssertFalse(element("Add").exists, "A wrong face opened the vault")
        again.tap()
        sleep(2)
        showFace(matching: true, until: element("Add"))
        XCTAssertTrue(element("Add").exists, "The right face didn't open the vault after a wrong one")
        shot("15-unlocked-with-face")
    }

    func tapField(_ name: String) {
        let field = app.descendants(matching: .any).matching(NSPredicate(format: "identifier ENDSWITH %@", "." + name)).firstMatch
        XCTAssertTrue(field.waitForExistence(timeout: 15), "There is no field '\(name)'")
        field.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).tap()
        sleep(2)
    }
    static var autofillIsOn = false
    // Needs the vault from above, which is why its name comes later in the alphabet.
    func testThenAutofill() throws {
        let face = unlockApp()
        tap("Add")
        sleep(3)
        shot("20-new")
        tapField("title")
        type("zebra")
        pressReturn()
        tapField("usernames")
        type("eve")
        shot("21-filled")
        tap("Save")
        sleep(5) // it also has to get to the vault's folder
        shot("22-saved")

        let settings = XCUIApplication(bundleIdentifier: "com.apple.Preferences")
        func settingsShot(_ name: String) {
            shot(name)
            guard let out = ProcessInfo.processInfo.environment["OUT"] else { return }
            try? settings.debugDescription.write(toFile: "\(out)/\(name).txt", atomically: true, encoding: .utf8)
        }
        func choose(_ text: String) {
            let row = settings.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH[c] %@", text)).firstMatch
            for _ in 1...6 where !(row.exists && row.isHittable) { settings.swipeUp(velocity: .slow) }
            guard row.exists else { settingsShot("settings-missing"); return XCTFail("Settings has no '\(text)'") }
            row.tap()
            sleep(3)
        }
        settings.launch()
        sleep(5)
        choose("General")
        settingsShot("23-general")
        choose("AutoFill & Passwords")
        settingsShot("24-autofill-settings")
        let ours = settings.switches.matching(NSPredicate(format: "label CONTAINS 'Password Manager'")).firstMatch
        XCTAssertTrue(ours.waitForExistence(timeout: 15), "iOS doesn't offer our autofill")
        // Once, iOS left it off after a tap. This shows whether it ignored the tap or turned it off again.
        for attempt in 1...3 where ours.value as? String != "1" {
            ours.coordinate(withNormalizedOffset: CGVector(dx: 0.92, dy: 0.5)).tap()
            var seen: [String] = []
            for _ in 1...10 {
                seen.append(ours.value as? String ?? "?")
                usleep(500_000)
            }
            print("Turning on autofill, attempt \(attempt): \(seen.joined(separator: " "))")
        }
        settingsShot("25-turned-on")
        XCTAssertEqual(ours.value as? String, "1", "Our autofill can't be turned on")

        Walkthrough.autofillIsOn = true

        let login = XCUIApplication(bundleIdentifier: "test.login")
        func loginShot(_ name: String) {
            shot(name)
            guard let out = ProcessInfo.processInfo.environment["OUT"] else { return }
            try? login.debugDescription.write(toFile: "\(out)/\(name).txt", atomically: true, encoding: .utf8)
        }
        login.launch()
        login.textFields["User"].tap()
        sleep(5)
        loginShot("26-offer")
        // Above the keyboard.
        let offer = login.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS[c] 'password' AND elementType != %d AND elementType != %d",
            XCUIElement.ElementType.secureTextField.rawValue, XCUIElement.ElementType.staticText.rawValue)).firstMatch
        XCTAssertTrue(offer.waitForExistence(timeout: 20), "The keyboard offers no passwords")
        let ourOffer = login.buttons["Password Manager"] // iOS asks which app to use
        // Once, iOS ignored the tap on a slow simulator.
        for attempt in 1...3 where !ourOffer.exists && offer.exists {
            print("Tapping the keyboard's offer, attempt \(attempt)")
            offer.tap()
            if ourOffer.waitForExistence(timeout: 15) { break }
        }
        loginShot("26-which-app")
        XCTAssertTrue(ourOffer.exists, "iOS doesn't offer our app")
        ourOffer.tap()
        sleep(6)
        loginShot("27-autofill")
        let search = login.searchFields.firstMatch
        if face {
            showFace(matching: true, until: search)
        } else {
            let field = login.secureTextFields["Master password"]
            XCTAssertTrue(field.waitForExistence(timeout: 20), "Autofill doesn't ask for the password")
            field.tap()
            field.typeText(password + "\n")
            _ = search.waitForExistence(timeout: 60)
        }
        loginShot("28-unlocked")
        XCTAssertTrue(search.exists, "The vault wasn't unlocked for autofill")
        search.tap()
        sleep(2)
        search.typeText("zebra")
        sleep(3)
        loginShot("29-found")
        login.staticTexts.matching(NSPredicate(format: "label ==[c] 'zebra'")).firstMatch.tap() // the keyboard starts titles with a capital
        let filled = login.staticTexts.matching(NSPredicate(format: "label BEGINSWITH 'user=eve length=' AND NOT label ENDSWITH '=0'")).firstMatch
        XCTAssertTrue(filled.waitForExistence(timeout: 20), "The login wasn't filled in")
        loginShot("30-done")
    }

    // Windows of the system can belong to any of these.
    func systemElement(_ labels: [String], in apps: [XCUIApplication]) -> XCUIElement? {
        for a in apps {
            for label in labels {
                let e = a.descendants(matching: .any).matching(NSPredicate(format: "label ==[c] %@ AND elementType IN %@", label,
                    [XCUIElement.ElementType.button.rawValue, XCUIElement.ElementType.menuItem.rawValue, XCUIElement.ElementType.cell.rawValue, XCUIElement.ElementType.staticText.rawValue] as NSArray)).allElementsBoundByIndex
                    .first { $0.exists && $0.frame.minY > 60 } // above that is the link back to the app before, with its name
                if let e { return e }
            }
        }
        return nil
    }
    func dump(_ name: String, _ apps: [XCUIApplication]) {
        shot(name)
        guard let out = ProcessInfo.processInfo.environment["OUT"] else { return }
        for (i, a) in apps.enumerated() {
            try? a.debugDescription.write(toFile: "\(out)/\(name)-\(i).txt", atomically: true, encoding: .utf8)
        }
    }
    // The program that iOS shows our autofill in. That isn't always the one that asks for it.
    func host(among apps: [XCUIApplication]) -> XCUIApplication? {
        apps.first { $0.navigationBars["Password Manager"].exists }
    }
    // Opens our autofill with Face ID or the password.
    func unlockAutofill(in host: XCUIApplication, until ready: XCUIElement) {
        let field = host.secureTextFields["Master password"]
        for _ in 1...4 where !ready.exists {
            showFace(matching: true)
            _ = ready.waitForExistence(timeout: 8)
        }
        if !ready.exists && field.exists {
            field.tap()
            field.typeText(password + "\n")
            _ = ready.waitForExistence(timeout: 60)
        }
    }

    // With a website on this computer, in Safari. Needs autofill to be turned on, as above.
    func testThenPasskeys() throws {
        try XCTSkipUnless(Walkthrough.autofillIsOn, "Autofill couldn't be turned on")
        let safari = XCUIApplication(bundleIdentifier: "com.apple.mobilesafari")
        let apps = [safari, XCUIApplication(bundleIdentifier: "com.apple.springboard"),
                    XCUIApplication(bundleIdentifier: "com.apple.AuthenticationServicesUI")]
        safari.launch()
        sleep(5)
        safari.open(URL(string: "http://localhost:8123/")!)
        let register = safari.webViews.buttons["Register"]
        // The page needs a while. Not "Close": Safari's button to stop loading is called that too.
        for _ in 1...5 where !register.waitForExistence(timeout: 20) {
            if let tip = systemElement(["Continue", "Not Now"], in: apps) { // what Safari says when it is new
                tip.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).tap()
            }
        }
        dump("40-website", apps)
        XCTAssertTrue(register.exists, "Safari doesn't show the test website")
        func result(_ text: String) -> XCUIElement {
            safari.webViews.staticTexts.matching(NSPredicate(format: "label ==[c] %@", text)).firstMatch
        }
        // Through iOS's own windows, until ours is there and has a row with this text. Taps that.
        func choose(_ row: String, _ name: String, _ buttons: [String]) {
            var shown: XCUIApplication?
            for step in 1...6 {
                sleep(4)
                dump("\(name)-\(step)", apps)
                shown = host(among: apps)
                if shown != nil { break }
                // The first is to choose, the last to go on.
                if let b = systemElement(step == 1 ? buttons : [buttons.last!], in: apps) {
                    print("iOS's window: tapping '\(b.label)'")
                    b.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).tap()
                }
            }
            guard let ours = shown else { return XCTFail("Our window isn't there (\(name))") }
            let found = ours.staticTexts.matching(NSPredicate(format: "label BEGINSWITH %@", row)).firstMatch
            unlockAutofill(in: ours, until: found)
            dump("\(name)-ours", apps)
            XCTAssertTrue(found.exists, "Our window stays locked, or doesn't have '\(row)' (\(name))")
            found.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).tap()
        }
        register.tap()
        choose("New item", "41-register", ["Continue"])
        let registered = result("passkey registered").waitForExistence(timeout: 30)
        dump("42-registered", apps)
        XCTAssertTrue(registered, "The website got no passkey")

        safari.webViews.buttons["Use passkey"].tap()
        choose("Passkey · eve", "43-sign-in", ["Password Manager…", "Continue"])
        let works = result("passkey works").waitForExistence(timeout: 30)
        dump("44-signed-in", apps)
        XCTAssertTrue(works, "The website didn't accept the passkey")

        // The app has to get it from autofill's own copy.
        unlockApp()
        let item = app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH[c] 'localhost'")).firstMatch
        XCTAssertTrue(item.waitForExistence(timeout: 60), "The app doesn't have the new passkey")
        shot("45-in-the-app")
    }

    // With the password if Face ID couldn't be turned on, so that this is tested either way. Returns which one it was.
    @discardableResult func unlockApp() -> Bool {
        app.terminate()
        app.launch()
        XCTAssertTrue(element("Unlock").waitForExistence(timeout: 60))
        let face = element("Unlock with Face ID").waitForExistence(timeout: 10)
        if face {
            // A slow simulator can take too long to show Face ID. It then has to be asked for again.
            for attempt in 1...4 where !element("Add").exists {
                print("Unlocking with Face ID, attempt \(attempt)")
                let button = element("Unlock with Face ID")
                if button.exists && button.isEnabled { tap("Unlock with Face ID") }
                sleep(5)
                showFace(matching: true, until: element("Add"))
            }
        } else {
            if !app.keyboards.firstMatch.exists { tapPasswordField(0) }
            type(password)
            pressReturn()
        }
        XCTAssertTrue(element("Add").waitForExistence(timeout: 60), "The vault stays locked")
        return face
    }

    func testThenTwoFactor() throws {
        try XCTSkipUnless(Walkthrough.autofillIsOn, "Autofill couldn't be turned on")
        unlockApp()
        tap("Add")
        sleep(3)
        tapField("title")
        type("yak")
        pressReturn()
        tap("Add field")
        sleep(1)
        shot("50-kinds")
        tap("2FA code…")
        sleep(2)
        tapField("setupKey")
        type("jbswydpehpkpxp") // only letters
        shot("51-key")
        tap("OK")
        sleep(2)
        tap("Save")
        sleep(5)
        shot("52-saved")

        // Once, iOS closed our window without putting the code in the field. So it's done several times.
        let rounds = 5
        let worked = (1...rounds).filter { insertCode(round: $0) }
        print("Autofill for codes: worked in rounds \(worked) of \(rounds)")
        XCTAssertEqual(worked.count, rounds, "The code wasn't filled in every time")
    }
    func insertCode(round: Int) -> Bool {
        let n = round == 1 ? "" : "-again\(round)"
        let login = XCUIApplication(bundleIdentifier: "test.login")
        let apps = [login, XCUIApplication(bundleIdentifier: "com.apple.springboard"),
                    XCUIApplication(bundleIdentifier: "com.apple.AuthenticationServicesUI")]
        login.terminate()
        login.launch()
        login.textFields["Code"].tap()
        sleep(5)
        dump("53-offer\(n)", apps)
        // iOS offers nothing above the keyboard, because it doesn't know that we have codes. The field's menu has AutoFill.
        var shown: XCUIApplication?
        var chose = false, tapped = false
        for step in 1...8 {
            shown = host(among: apps)
            if shown != nil { break }
            if let b = systemElement(["Password Manager", "Passwords", "AutoFill"], in: [login]) {
                print("iOS's window: tapping '\(b.label)'")
                chose = b.label == "Passwords"
                b.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).tap()
            } else if chose { // iOS asks which app to use, in a window that belongs to none of these programs
                print("iOS's window: tapping where it has our app")
                chose = false
                tapped = true
                login.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.456)).tap()
                sleep(4)
            } else if tapped { // it is there, but XCTest can't see into it
                break
            } else {
                login.textFields["Code"].press(forDuration: 1.2)
            }
            sleep(3)
            dump("54-codes-\(step)\(n)", apps)
        }
        if let ours = shown {
            print("Autofill for codes: seen in \(ours)")
            let search = ours.searchFields.firstMatch
            unlockAutofill(in: ours, until: search)
            XCTAssertTrue(search.exists, "Autofill for codes stays locked")
            search.tap()
            sleep(2)
            search.typeText("yak")
            sleep(3)
            dump("55-found\(n)", apps)
            ours.staticTexts.matching(NSPredicate(format: "label ==[c] 'yak'")).firstMatch.tap()
            let kind = ours.alerts.buttons["2FA code"]
            XCTAssertTrue(kind.waitForExistence(timeout: 15), "The item's code isn't offered")
            dump("55-kinds\(n)", apps)
            kind.tap()
        } else {
            print("Autofill for codes: by position")
            func tapAt(_ y: Double) { // in points, on a screen that is 874 high
                login.coordinate(withNormalizedOffset: CGVector(dx: 0.4, dy: y / 874)).tap()
                sleep(4)
            }
            for _ in 1...2 { showFace(matching: true) }
            sleep(4)
            shot("55-unlocked\(n)")
            tapAt(344) // the second of the three items, after "localhost"
            shot("55-kinds\(n)")
            // "2FA code". iOS puts the question higher when it leaves room for a keyboard. A tap beside it does nothing.
            // It waits in between, because the second tap could get in the way of the text on a slow simulator.
            for y in [358.0, 486.0] where !login.staticTexts["code length=6"].exists {
                tapAt(y)
                shot("55-tapped-\(Int(y))\(n)")
                if login.staticTexts["code length=6"].waitForExistence(timeout: 20) { break }
            }
            shot("55-chosen\(n)")
        }
        let filled = login.staticTexts["code length=6"].waitForExistence(timeout: 20)
        print("Autofill for codes: round \(round) \(filled ? "worked" : "FAILED") at \(Date())")
        dump("56-done\(n)", apps)
        return filled
    }
}
