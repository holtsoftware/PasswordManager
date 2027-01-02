# Everything but main(), so tests can use it too.
qt_add_library(pmapp STATIC)
qt_add_qml_module(pmapp
    URI io.github.holtsoftware.passwordmanager
    VERSION 1.0
    NO_IMPORT_SCAN
    OUTPUT_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/io/github/holtsoftware/passwordmanager
    SOURCES
        src/accessiblerefresh.cpp src/accessiblerefresh.h
        src/browserbridge.cpp src/browserbridge.h
        src/clipboard.cpp src/clipboard.h
        src/entryeditor.cpp src/entryeditor.h
        src/entrymodel.cpp src/entrymodel.h
        src/documentstorage.cpp src/documentstorage.h src/fillvaults.cpp src/fillvaults.h
        src/keyseal.cpp src/keyseal.h
        src/onedrive.cpp src/onedrive.h
        src/passkeyrequest.cpp src/passkeyrequest.h
        src/platform.h
        src/pm.h
        src/recoverysheet.cpp src/recoverysheet.h
        src/systempasskeys.cpp src/systempasskeys.h
        src/vaultcontroller.cpp src/vaultcontroller.h
    QML_FILES
        qml/BrowserDialog.qml
        qml/CategoryBox.qml
        qml/CategoryDialog.qml
        qml/CategoryDrawer.qml
        qml/EntriesPage.qml
        qml/EntryPage.qml
        qml/GeneratorDialog.qml
        qml/ImportPage.qml
        qml/Main.qml
        qml/RecoveryPage.qml
        qml/SetupPage.qml
        qml/TemplatesPage.qml
        qml/TrashPage.qml
        qml/UnlockPage.qml
        qml/VaultUnlockDialog.qml)
if(NOT ANDROID AND NOT IOS)
    target_sources(pmapp PRIVATE src/print_desktop.cpp)
    target_link_libraries(pmapp PUBLIC Qt6::Widgets PRIVATE Qt6::PrintSupport)
endif()
qt_add_resources(pmapp appicon PREFIX / BASE data FILES data/io.github.holtsoftware.passwordmanager.svg)
target_include_directories(pmapp PUBLIC src PRIVATE ../browser)
target_link_libraries(pmapp
    PUBLIC pmcore Qt6::Concurrent Qt6::Gui Qt6::Qml Qt6::Quick Qt6::QuickControls2
    PRIVATE Qt6::Network Qt6::NetworkAuth KF6::Kirigami OpenSSL::Crypto)
if(WIN32)
    target_sources(pmapp PRIVATE src/platform_win.cpp)
    target_link_libraries(pmapp PRIVATE KF6::BreezeIcons crypt32 wtsapi32 runtimeobject)
elseif(IOS)
    enable_language(OBJCXX)
    target_sources(pmapp PRIVATE src/keychain_ios.h src/keychain_ios.mm src/platform_ios.mm)
    set_source_files_properties(src/keychain_ios.mm src/platform_ios.mm PROPERTIES COMPILE_OPTIONS -fobjc-arc)
    target_link_libraries(pmapp PRIVATE KF6::BreezeIcons "-framework AuthenticationServices"
        "-framework LocalAuthentication" "-framework Security" "-framework UIKit" "-framework UniformTypeIdentifiers")
elseif(ANDROID)
    target_sources(pmapp PRIVATE src/platform_android.cpp)
    target_link_libraries(pmapp PRIVATE KF6::BreezeIcons)
    option(PM_ALLOW_SCREENSHOTS "Allow screenshots of the app, for testing" OFF)
    if(PM_ALLOW_SCREENSHOTS)
        target_compile_definitions(pmapp PRIVATE PM_ALLOW_SCREENSHOTS)
    endif()
else()
    target_sources(pmapp PRIVATE src/platform_linux.cpp)
    target_link_libraries(pmapp PRIVATE Qt6::DBus PolkitQt6-1::Core Qt6Keychain::Qt6Keychain)
endif()

# From registering the app with Microsoft. Not a secret. OneDrive is hidden without it.
set(PM_ONEDRIVE_CLIENT_ID "" CACHE STRING "Microsoft application (client) ID for OneDrive")
target_compile_definitions(pmapp PRIVATE PM_ONEDRIVE_CLIENT_ID="${PM_ONEDRIVE_CLIENT_ID}")

qt_add_executable(passwordmanager src/main.cpp)
if(WIN32)
    target_sources(passwordmanager PRIVATE data/passwordmanager.rc) # the program file's icon
endif()
set_target_properties(passwordmanager PROPERTIES WIN32_EXECUTABLE TRUE) # no console window
target_link_libraries(passwordmanager PRIVATE pmapp pmappplugin)
if(ANDROID)
    # From packaging/android/build-openssl.sh. Qt uses these for secure connections.
    set(PM_ANDROID_OPENSSL "" CACHE PATH "Folder with libcrypto_3.so and libssl_3.so")
    if(NOT EXISTS "${PM_ANDROID_OPENSSL}/libssl_3.so")
        message(FATAL_ERROR "Set PM_ANDROID_OPENSSL to the folder with libssl_3.so")
    endif()
    target_link_options(passwordmanager PRIVATE -Wl,--exclude-libs,ALL) # keep our copy of OpenSSL to ourselves
    set_target_properties(passwordmanager PROPERTIES
        QT_ANDROID_PACKAGE_NAME io.github.holtsoftware.passwordmanager
        QT_ANDROID_PACKAGE_SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/android
        QT_ANDROID_VERSION_NAME ${PROJECT_VERSION}
        QT_ANDROID_VERSION_CODE 1
        QT_ANDROID_MIN_SDK_VERSION 28
        QT_ANDROID_EXTRA_LIBS "$<TARGET_FILE:pmcore>;${PM_ANDROID_OPENSSL}/libcrypto_3.so;${PM_ANDROID_OPENSSL}/libssl_3.so"
        QT_QML_IMPORT_PATH "${CMAKE_CURRENT_BINARY_DIR};${PM_QML_IMPORT_PATH}")
    return() # nothing below is for Android
endif()
if(IOS)
    file(GLOB icons ${CMAKE_CURRENT_SOURCE_DIR}/ios/icon/*.png)
    target_sources(passwordmanager PRIVATE ${icons})
    set_source_files_properties(${icons} PROPERTIES MACOSX_PACKAGE_LOCATION Resources) # the bundle's main folder on iOS
    set_target_properties(passwordmanager PROPERTIES
        MACOSX_BUNDLE TRUE
        MACOSX_BUNDLE_INFO_PLIST ${CMAKE_CURRENT_SOURCE_DIR}/ios/Info.plist.in
        QT_QML_IMPORT_PATH "${CMAKE_CURRENT_BINARY_DIR};${PM_QML_IMPORT_PATH}")
    if(CMAKE_OSX_SYSROOT MATCHES "[Ss]imulator")
        set(PM_IOS_TEAM SIMULATOR)
        set(PM_IOS_PLATFORM iPhoneSimulator)
    else()
        set(PM_IOS_TEAM "" CACHE STRING "Team ID of the Apple developer account")
        set(PM_IOS_PLATFORM iPhoneOS)
    endif()

    if(NOT CMAKE_OSX_DEPLOYMENT_TARGET)
        set(CMAKE_OSX_DEPLOYMENT_TARGET 17.0)
    endif()

    # Autofill, which iOS runs as a program of its own.
    add_executable(autofill MACOSX_BUNDLE ios/autofill/Autofill.mm
        src/fillvaults.cpp src/fillvaults.h src/keychain_ios.h src/keychain_ios.mm src/keyseal.cpp src/keyseal.h)
    set_source_files_properties(ios/autofill/Autofill.mm PROPERTIES COMPILE_OPTIONS -fobjc-arc)
    target_include_directories(autofill PRIVATE src)
    target_compile_options(autofill PRIVATE -fapplication-extension)
    target_link_options(autofill PRIVATE -fapplication-extension -dead_strip)
    target_link_libraries(autofill PRIVATE pmcore Qt6::Core OpenSSL::Crypto "-framework AuthenticationServices"
        "-framework Foundation" "-framework LocalAuthentication" "-framework Security" "-framework UIKit"
        "-Wl,-e,_NSExtensionMain") # here, because it has to come after Qt's own -e, which is for apps
    set_target_properties(autofill PROPERTIES
        BUNDLE_EXTENSION appex
        MACOSX_BUNDLE_INFO_PLIST ${CMAKE_CURRENT_SOURCE_DIR}/ios/autofill/Info.plist.in)

    # What both are allowed to do: share the vaults' folder and the Keychain items, and fill in logins.
    foreach(target passwordmanager autofill)
        set(id io.github.holtsoftware.passwordmanager)
        if(target STREQUAL autofill)
            string(APPEND id .autofill)
        endif()
        set(entitlements ${CMAKE_CURRENT_BINARY_DIR}/${target}.entitlements)
        configure_file(ios/Entitlements.plist.in ${entitlements})
        if(PM_IOS_PLATFORM STREQUAL iPhoneSimulator) # there, they are a part of the program instead of its signature
            target_link_options(${target} PRIVATE "LINKER:-sectcreate,__TEXT,__entitlements,${entitlements}")
            set_property(TARGET ${target} APPEND PROPERTY LINK_DEPENDS ${entitlements})
        endif()
    endforeach()
    add_dependencies(passwordmanager autofill)
    set(plugin $<TARGET_BUNDLE_DIR:passwordmanager>/PlugIns/autofill.appex)
    add_custom_command(TARGET passwordmanager POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E rm -rf ${plugin}
        COMMAND ${CMAKE_COMMAND} -E copy_directory $<TARGET_BUNDLE_DIR:autofill> ${plugin})
    if(PM_IOS_PLATFORM STREQUAL iPhoneSimulator) # for a phone, it has to be signed with the developer's certificate
        add_custom_command(TARGET passwordmanager POST_BUILD
            COMMAND codesign --force --sign - ${plugin}
            COMMAND codesign --force --sign - $<TARGET_BUNDLE_DIR:passwordmanager>)
    endif()
    return() # Qt is linked in here, and its plugins are found by looking through our QML files
endif()
# Qt is linked dynamically, so there are no static plugins to find.
set_target_properties(passwordmanager PROPERTIES QT_QML_MODULE_NO_IMPORT_SCAN TRUE)

install(TARGETS passwordmanager pmcore ${KDE_INSTALL_TARGETS_DEFAULT_ARGS})
if(NOT WIN32)
    install(FILES data/io.github.holtsoftware.passwordmanager.desktop DESTINATION ${KDE_INSTALL_APPDIR})
    install(FILES data/io.github.holtsoftware.passwordmanager.svg DESTINATION ${KDE_INSTALL_ICONDIR}/hicolor/scalable/apps)
    install(FILES data/io.github.holtsoftware.passwordmanager.policy DESTINATION ${KDE_INSTALL_DATADIR}/polkit-1/actions)
endif()

if(BUILD_TESTING)
    find_package(Qt6 REQUIRED COMPONENTS Test)
    qt_add_executable(pmapp_onedrive_test tests/onedrive_test.cpp)
    target_link_libraries(pmapp_onedrive_test PRIVATE pmapp Qt6::Network Qt6::Test)
    add_test(NAME onedrive COMMAND pmapp_onedrive_test)
    qt_add_executable(pmapp_test tests/app_test.cpp ../browser/windows/appclient.cpp) # the latter is tested everywhere
    target_include_directories(pmapp_test PRIVATE ../browser/windows)
    target_link_libraries(pmapp_test PRIVATE pmapp pmappplugin Qt6::Network Qt6::PrintSupport Qt6::Test)
    target_compile_definitions(pmapp_test PRIVATE PM_QML_DIR="${CMAKE_CURRENT_SOURCE_DIR}/qml")
    set_target_properties(pmapp_test PROPERTIES QT_QML_MODULE_NO_IMPORT_SCAN TRUE)
    add_test(NAME app COMMAND pmapp_test)
    set_tests_properties(app PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software" TIMEOUT 180)
endif()
