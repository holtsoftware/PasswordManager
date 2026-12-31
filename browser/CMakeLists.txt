# The program that browsers start to reach the app. It only passes messages along.
qt_add_executable(passwordmanager-browser host.cpp)
target_link_libraries(passwordmanager-browser PRIVATE Qt6::Core Qt6::Network)
install(TARGETS passwordmanager-browser ${KDE_INSTALL_TARGETS_DEFAULT_ARGS})

if(WIN32)
    # Next to it in the same folder. The installer tells browsers about these.
    set(PM_BROWSER_HOST passwordmanager-browser.exe)
    configure_file(hosts/chromium.json.in chromium/io.github.holtsoftware.passwordmanager.json @ONLY)
    configure_file(hosts/firefox.json.in firefox/io.github.holtsoftware.passwordmanager.json @ONLY)
else()
    # Browsers only look in these fixed places.
    set(PM_BROWSER_HOST ${CMAKE_INSTALL_FULL_BINDIR}/passwordmanager-browser)
    configure_file(hosts/chromium.json.in chromium/io.github.holtsoftware.passwordmanager.json @ONLY)
    configure_file(hosts/firefox.json.in firefox/io.github.holtsoftware.passwordmanager.json @ONLY)
    foreach(dir /etc/opt/chrome /etc/chromium /etc/opt/edge)
        install(FILES ${CMAKE_CURRENT_BINARY_DIR}/chromium/io.github.holtsoftware.passwordmanager.json DESTINATION ${dir}/native-messaging-hosts)
    endforeach()
    install(FILES ${CMAKE_CURRENT_BINARY_DIR}/firefox/io.github.holtsoftware.passwordmanager.json DESTINATION /usr/lib/mozilla/native-messaging-hosts)
endif()

if(BUILD_TESTING)
    find_package(Qt6 6.8 REQUIRED COMPONENTS Test)
    qt_add_executable(passwordmanager-browser-host-test tests/host_test.cpp)
    target_include_directories(passwordmanager-browser-host-test PRIVATE .)
    target_link_libraries(passwordmanager-browser-host-test PRIVATE Qt6::Network Qt6::Test)
    target_compile_definitions(passwordmanager-browser-host-test PRIVATE PM_BROWSER_HOST_PATH="$<TARGET_FILE:passwordmanager-browser>")
    add_dependencies(passwordmanager-browser-host-test passwordmanager-browser)
    add_test(NAME browser_host COMMAND passwordmanager-browser-host-test)

    qt_add_executable(passwordmanager-browser-test-server tests/server.cpp)
    target_link_libraries(passwordmanager-browser-test-server PRIVATE pmapp Qt6::Network)
    # Needs a Chromium-based browser, so it's only added when one is named.
    set(PM_TEST_BROWSER "" CACHE STRING "Chromium-based browser for testing the extension")
    if(PM_TEST_BROWSER)
        add_test(NAME browser COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/run.py ${PM_TEST_BROWSER} ${CMAKE_BINARY_DIR})
        set_tests_properties(browser PROPERTIES TIMEOUT 150)
    endif()
endif()
