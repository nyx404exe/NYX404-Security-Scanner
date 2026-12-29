cmake_minimum_required(VERSION 3.20)
project(NYX404SecurityScanner VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    add_compile_options(/W4 /utf-8 /EHsc /permissive-)
    add_compile_definitions(
        UNICODE
        _UNICODE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        _WIN32_WINNT=0x0A00
    )
endif()

set(CORE_SOURCES
    src/core/Utils.cpp
    src/core/CryptoHash.cpp
    src/core/PeParser.cpp
    src/core/SignatureVerifier.cpp
    src/core/StringAnalyzer.cpp
    src/core/DetectionEngine.cpp
    src/core/VirusTotalClient.cpp
    src/core/AbuseChClient.cpp
    src/core/ScannerService.cpp
    src/core/RealtimeMonitor.cpp
    src/core/QuarantineManager.cpp
    src/core/Storage.cpp
)

add_library(nyx404_core STATIC ${CORE_SOURCES})
target_include_directories(nyx404_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(nyx404_core PUBLIC
    bcrypt
    crypt32
    wintrust
    winhttp
    version
    shlwapi
    shell32
    imagehlp
    advapi32
)

add_executable(NYX404Scanner WIN32
    src/main.cpp
    src/ui/D2DRenderer.cpp
    src/ui/MainWindow.cpp
    src/ui/Pages.cpp
    resources/nyx404.rc
    resources/app.manifest
)
target_include_directories(NYX404Scanner PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(NYX404Scanner PRIVATE
    nyx404_core
    d2d1
    dwrite
    windowscodecs
    dwmapi
    comctl32
    comdlg32
    uxtheme
    user32
    gdi32
)

set_target_properties(NYX404Scanner PROPERTIES
    VS_DPI_AWARENESS "PerMonitor"
)

file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/setup_payload_$<CONFIG>.rc.gen"
    CONTENT "101 ICON \"${CMAKE_CURRENT_SOURCE_DIR}/resources/nyx404.ico\"\n301 RCDATA \"$<TARGET_FILE:NYX404Scanner>\"\n")
add_custom_command(
    OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/setup_payload.rc"
    COMMAND ${CMAKE_COMMAND} -E copy "${CMAKE_CURRENT_BINARY_DIR}/setup_payload_$<CONFIG>.rc.gen" "${CMAKE_CURRENT_BINARY_DIR}/setup_payload.rc"
    DEPENDS NYX404Scanner "${CMAKE_CURRENT_SOURCE_DIR}/resources/nyx404.ico"
    COMMENT "Generating NYX404Setup embedded payload resource"
)

add_executable(NYX404Setup WIN32
    installer/SetupMain.cpp
    "${CMAKE_CURRENT_BINARY_DIR}/setup_payload.rc"
    resources/app.manifest
)
add_dependencies(NYX404Setup NYX404Scanner)
target_include_directories(NYX404Setup PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(NYX404Setup PRIVATE
    nyx404_core
    ole32
    shell32
    advapi32
    user32
)

enable_testing()
add_executable(nyx404_tests
    tests/ScannerTests.cpp
)
target_include_directories(nyx404_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(nyx404_tests PRIVATE nyx404_core)
add_test(NAME NYX404CoreTests COMMAND nyx404_tests)
