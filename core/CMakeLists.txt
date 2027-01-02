find_package(nlohmann_json 3.11 REQUIRED)

# Internal code, shared by the library and the unit tests.
add_library(pmcore_objects OBJECT
    src/cbor.cpp
    src/status.cpp
    src/crypto.cpp
    src/enpass.cpp
    src/generator.cpp
    src/model.cpp
    src/otp.cpp
    src/passkey.cpp
    src/search.cpp
    src/secret_key.cpp
    src/secure_buffer.cpp
    src/storage.cpp
    src/vault.cpp)
target_include_directories(pmcore_objects PUBLIC include src)
target_compile_definitions(pmcore_objects PUBLIC PM_BUILDING_CORE)
target_link_libraries(pmcore_objects PUBLIC OpenSSL::Crypto PRIVATE nlohmann_json::nlohmann_json pm_warnings)
set_target_properties(pmcore_objects PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON)

if(IOS) # apps there have to carry everything inside them
    set(PM_LIBRARY_TYPE STATIC)
else()
    set(PM_LIBRARY_TYPE SHARED)
endif()
add_library(pmcore ${PM_LIBRARY_TYPE} src/library.cpp src/capi.cpp)
target_include_directories(pmcore PUBLIC include)
target_compile_definitions(pmcore PRIVATE
    PM_BUILDING_CORE
    PM_VERSION_MAJOR=${PROJECT_VERSION_MAJOR}
    PM_VERSION_MINOR=${PROJECT_VERSION_MINOR}
    PM_VERSION_PATCH=${PROJECT_VERSION_PATCH})
target_link_libraries(pmcore PRIVATE pmcore_objects pm_warnings)
if(ANDROID) # OpenSSL is linked in, and shouldn't be visible to others
    target_link_options(pmcore PRIVATE -Wl,--exclude-libs,ALL)
endif()
# Only functions marked PM_API are visible outside the library.
set_target_properties(pmcore PROPERTIES
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR})

if(BUILD_TESTING)
    # Written in C, so it also proves the public header is valid C.
    add_executable(pmcore_c_api_test tests/c_api_test.c)
    target_link_libraries(pmcore_c_api_test PRIVATE pmcore pm_warnings)
    add_test(NAME c_api COMMAND pmcore_c_api_test ${CMAKE_CURRENT_BINARY_DIR}/c_api_data)
    # Each run needs an empty folder.
    add_test(NAME c_api_clean COMMAND ${CMAKE_COMMAND} -E rm -rf ${CMAKE_CURRENT_BINARY_DIR}/c_api_data)
    set_tests_properties(c_api_clean PROPERTIES FIXTURES_SETUP c_api_data)
    set_tests_properties(c_api PROPERTIES FIXTURES_REQUIRED c_api_data)
    if(WIN32)
        set_tests_properties(c_api PROPERTIES
            ENVIRONMENT_MODIFICATION "PATH=path_list_prepend:$<TARGET_FILE_DIR:pmcore>")
    endif()

    find_package(Catch2 3 REQUIRED)
    include(Catch)
    if(CMAKE_CROSSCOMPILING) # the tests can't run while building, which is when they are normally listed
        set(CMAKE_CATCH_DISCOVER_TESTS_DISCOVERY_MODE PRE_TEST)
    endif()
    add_executable(pmcore_unit_tests tests/crypto_test.cpp tests/enpass_test.cpp tests/features_test.cpp tests/passkey_test.cpp tests/vault_test.cpp)
    target_link_libraries(pmcore_unit_tests PRIVATE pmcore_objects pm_warnings Catch2::Catch2WithMain)
    catch_discover_tests(pmcore_unit_tests)
    # Uses the shared library, as apps do.
    add_executable(pmcore_capi_tests tests/capi_test.cpp)
    target_link_libraries(pmcore_capi_tests PRIVATE pmcore pm_warnings Catch2::Catch2WithMain)
    target_compile_definitions(pmcore_capi_tests PRIVATE PM_TEST_VAULT="${PROJECT_SOURCE_DIR}/packaging/android/test-vault")
    catch_discover_tests(pmcore_capi_tests)
endif()

# Needs Clang: cmake -DPM_BUILD_FUZZER=ON -DCMAKE_CXX_COMPILER=clang++ ...
option(PM_BUILD_FUZZER "Build the fuzz test" OFF)
if(PM_BUILD_FUZZER)
    target_compile_options(pmcore_objects PRIVATE -fsanitize=fuzzer-no-link,address,undefined)
    add_executable(pmcore_fuzz fuzz/fuzz.cpp)
    target_compile_options(pmcore_fuzz PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(pmcore_fuzz PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_libraries(pmcore_fuzz PRIVATE pmcore_objects pm_warnings)
endif()
