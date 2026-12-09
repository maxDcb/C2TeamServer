include_directories(../core)
include_directories(../core/modules/ModuleCmd)

set(TEAMSERVER_CORE_SOURCES
    teamServer/TeamServer.cpp
    teamServer/TeamServerAssemblyExecCommandPreparer.cpp
    teamServer/TeamServerArtifactCatalog.cpp
    teamServer/TeamServerArtifactService.cpp
    teamServer/TeamServerAuth.cpp
    teamServer/TeamServerChiselCommandPreparer.cpp
    teamServer/TeamServerCommandCatalog.cpp
    teamServer/TeamServerCommandCatalogService.cpp
    teamServer/TeamServerCommandPreparationService.cpp
    teamServer/TeamServerCredentialVaultService.cpp
    teamServer/TeamServerFileArtifactService.cpp
    teamServer/TeamServerFileTransferCommandPreparer.cpp
    teamServer/TeamServerGeneratedArtifactStore.cpp
    teamServer/TeamServerHelpService.cpp
    teamServer/TeamServerInjectCommandPreparer.cpp
    teamServer/TeamServerListenerArtifactService.cpp
    teamServer/TeamServerModuleLoader.cpp
    teamServer/TeamServerMiniDumpCommandPreparer.cpp
    teamServer/TeamServerModuleArtifactCommandPreparer.cpp
    teamServer/TeamServerScriptCommandPreparer.cpp
    teamServer/TeamServerShellcodeService.cpp
    teamServer/TeamServerSocksService.cpp
    teamServer/TeamServerLocalOperationService.cpp
    teamServer/TeamServerRuntimeConfig.cpp
    teamServer/TeamServerBootstrap.cpp
    teamServer/TeamServerListenerSessionService.cpp
)

set(SERVER_LISTENER_TRANSPORT_SOURCES
    ../core/listener/Listener.cpp
    ../core/listener/ListenerTcp.cpp
    ../core/listener/ListenerHttp.cpp
    ../core/listener/ListenerDns.cpp
)

if(C2_ENABLE_GITHUB_TRANSPORT)
    list(APPEND SERVER_LISTENER_TRANSPORT_SOURCES
        ../core/listener/ListenerGithub.cpp
    )
endif()

set(SERVER_LISTENER_TRANSPORT_LINK_LIBS
    Dnscommunication
    SocketHandler
    openssl::openssl
    spdlog::spdlog
    httplib::httplib
    pthread
    dl
    rt
)

find_library(C2_SQLITE3_LIBRARY NAMES sqlite3 sqlite3.so.0 libsqlite3.so.0 REQUIRED)
find_library(C2_ARGON2_LIBRARY NAMES argon2 libargon2.so.1 REQUIRED)

set(TEAMSERVER_CORE_LINK_LIBS
    GrpcMessages
    pthread
    openssl::openssl
    ZLIB::ZLIB
    grpc::grpc
    spdlog::spdlog
    SocksServer
    Donut
    ${aplib64}
    dl
    rt
    job_application
    job_sqlite
    ${C2_ARGON2_LIBRARY}
)

add_library(job_application STATIC teamServer/JobApplicationService.cpp)
target_include_directories(job_application PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/teamServer)
target_link_libraries(job_application PUBLIC openssl::openssl nlohmann_json::nlohmann_json)

add_library(job_sqlite STATIC teamServer/SqliteJobRepository.cpp)
target_include_directories(job_sqlite PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/teamServer)
target_link_libraries(job_sqlite PUBLIC GrpcMessages ${C2_SQLITE3_LIBRARY})

add_library(server_listener_transport STATIC ${SERVER_LISTENER_TRANSPORT_SOURCES})
target_include_directories(server_listener_transport
    PUBLIC
        ${CMAKE_SOURCE_DIR}/core
        ${CMAKE_SOURCE_DIR}/core/listener
        ${CMAKE_SOURCE_DIR}/core/modules/ModuleCmd
)
target_link_libraries(server_listener_transport
    PUBLIC
        ${SERVER_LISTENER_TRANSPORT_LINK_LIBS}
        nlohmann_json::nlohmann_json
    PRIVATE
        c2_base64
)

add_library(server_core STATIC ${TEAMSERVER_CORE_SOURCES})
find_package(Git QUIET)
set(C2_TEAMSERVER_SOURCE_REVISION "unknown")
set(C2_TEAMSERVER_SOURCE_DIRTY 1)
if(GIT_FOUND)
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" -C "${CMAKE_SOURCE_DIR}" rev-parse --verify HEAD
        OUTPUT_VARIABLE C2_TEAMSERVER_SOURCE_REVISION
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET
        RESULT_VARIABLE C2_TEAMSERVER_REVISION_RESULT)
    if(NOT C2_TEAMSERVER_REVISION_RESULT EQUAL 0)
        set(C2_TEAMSERVER_SOURCE_REVISION "unknown")
    endif()
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" -C "${CMAKE_SOURCE_DIR}" status --porcelain --untracked-files=no
        OUTPUT_VARIABLE C2_TEAMSERVER_WORKTREE_CHANGES
        ERROR_QUIET
        RESULT_VARIABLE C2_TEAMSERVER_STATUS_RESULT)
    if(C2_TEAMSERVER_STATUS_RESULT EQUAL 0 AND C2_TEAMSERVER_WORKTREE_CHANGES STREQUAL "")
        set(C2_TEAMSERVER_SOURCE_DIRTY 0)
    endif()
endif()
target_compile_definitions(server_core PRIVATE
    C2_TEAMSERVER_VERSION="${PROJECT_VERSION}"
    C2_TEAMSERVER_SOURCE_REVISION="${C2_TEAMSERVER_SOURCE_REVISION}"
    C2_TEAMSERVER_SOURCE_DIRTY=${C2_TEAMSERVER_SOURCE_DIRTY})
target_include_directories(server_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/teamServer
        ${CMAKE_SOURCE_DIR}/core
        ${CMAKE_SOURCE_DIR}/core/modules/ModuleCmd
)
target_link_libraries(server_core
    PUBLIC
        server_listener_transport
        ${TEAMSERVER_CORE_LINK_LIBS}
)

add_executable(TeamServer teamServer/main.cpp)
target_link_libraries(TeamServer PRIVATE server_core)

set(C2_COMMON_COMMAND_SPEC_ROOT "${CMAKE_SOURCE_DIR}/core/modules/ModuleCmd/CommandSpecs")
file(GLOB_RECURSE C2_COMMON_COMMAND_SPEC_FILES CONFIGURE_DEPENDS
    "${C2_COMMON_COMMAND_SPEC_ROOT}/*.json")
file(GLOB C2_MODULE_COMMAND_SPEC_FILES CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/core/modules/*/*.json")
set(C2_COPY_MODULE_COMMAND_SPEC_COMMANDS)
foreach(C2_MODULE_COMMAND_SPEC_FILE IN LISTS C2_MODULE_COMMAND_SPEC_FILES)
    get_filename_component(C2_MODULE_COMMAND_SPEC_NAME "${C2_MODULE_COMMAND_SPEC_FILE}" NAME)
    list(APPEND C2_COPY_MODULE_COMMAND_SPEC_COMMANDS
        COMMAND ${CMAKE_COMMAND} -E copy
            "${C2_MODULE_COMMAND_SPEC_FILE}" "${C2_RUNTIME_ROOT}/CommandSpecs/modules/${C2_MODULE_COMMAND_SPEC_NAME}")
endforeach()
add_custom_target(teamserver_copy_command_specs
    COMMAND ${CMAKE_COMMAND} -E make_directory "${C2_RUNTIME_ROOT}"
    COMMAND ${CMAKE_COMMAND} -E remove_directory "${C2_RUNTIME_ROOT}/CommandSpecs"
    COMMAND ${CMAKE_COMMAND} -E copy_directory
        "${C2_COMMON_COMMAND_SPEC_ROOT}" "${C2_RUNTIME_ROOT}/CommandSpecs"
    COMMAND ${CMAKE_COMMAND} -E make_directory
        "${C2_RUNTIME_ROOT}/CommandSpecs/modules"
    ${C2_COPY_MODULE_COMMAND_SPEC_COMMANDS}
    DEPENDS ${C2_COMMON_COMMAND_SPEC_FILES} ${C2_MODULE_COMMAND_SPEC_FILES}
    VERBATIM
)
add_dependencies(TeamServer teamserver_copy_command_specs)

add_custom_command(TARGET TeamServer POST_BUILD COMMAND ${CMAKE_COMMAND} -E copy
    $<TARGET_FILE:TeamServer> "${C2_TEAMSERVER_RUNTIME_OUTPUT_DIR}/$<TARGET_FILE_NAME:TeamServer>")
add_custom_command(TARGET TeamServer POST_BUILD COMMAND ${CMAKE_COMMAND} -E copy
    ${CMAKE_SOURCE_DIR}/teamServer/teamServer/TeamServerConfig.json "${C2_TEAMSERVER_RUNTIME_OUTPUT_DIR}/TeamServerConfig.json")
add_custom_command(TARGET TeamServer POST_BUILD COMMAND ${CMAKE_COMMAND} -E copy
    ${CMAKE_SOURCE_DIR}/teamServer/teamServer/auth_credentials.json "${C2_TEAMSERVER_RUNTIME_OUTPUT_DIR}/auth_credentials.json")

function(teamserver_add_test target_name link_target)
    add_executable(${target_name} ${ARGN})
    target_link_libraries(${target_name} PRIVATE ${link_target})
    if(MSVC)
        target_compile_options(${target_name} PRIVATE /UNDEBUG)
    else()
        target_compile_options(${target_name} PRIVATE -UNDEBUG)
    endif()
    add_custom_command(TARGET ${target_name} POST_BUILD COMMAND ${CMAKE_COMMAND} -E copy
        $<TARGET_FILE:${target_name}> "${C2_TEST_BIN_OUTPUT_DIR}/$<TARGET_FILE_NAME:${target_name}>")
    add_test(NAME ${target_name} COMMAND "${C2_TEST_BIN_OUTPUT_DIR}/$<TARGET_FILE_NAME:${target_name}>")
endfunction()

if(WITH_TESTS)
    teamserver_add_test(testsJobRepository job_application
        tests/JobRepositoryTests.cpp
    )
    target_link_libraries(testsJobRepository PRIVATE job_sqlite)

    teamserver_add_test(testsTestServer
        server_core
        tests/testsTestServer.cpp
    )

    teamserver_add_test(testsTeamServerHelpService
        server_core
        tests/TeamServerHelpServiceTests.cpp
    )

    teamserver_add_test(testsTeamServerCommandPreparationService
        server_core
        tests/TeamServerCommandPreparationServiceTests.cpp
    )

    teamserver_add_test(testsTeamServerListenerArtifactService
        server_core
        tests/TeamServerListenerArtifactServiceTests.cpp
    )

    teamserver_add_test(testsTeamServerArtifactCatalog
        server_core
        tests/TeamServerArtifactCatalogTests.cpp
    )

    teamserver_add_test(testsTeamServerCommandCatalog
        server_core
        tests/TeamServerCommandCatalogTests.cpp
    )

    teamserver_add_test(testsTeamServerCredentialVaultService
        server_core
        tests/TeamServerCredentialVaultServiceTests.cpp
    )

    teamserver_add_test(testsTeamServerSocksService
        server_core
        tests/TeamServerSocksServiceTests.cpp
    )

    teamserver_add_test(testsTeamServerSocksContract
        server_core
        tests/TeamServerSocksContractTests.cpp
        ../core/beacon/Beacon.cpp
    )
    target_link_libraries(testsTeamServerSocksContract PRIVATE MemoryModule PipeHandler)
    set_tests_properties(testsTeamServerSocksContract PROPERTIES TIMEOUT 30 LABELS "functional;transport;socks")

    teamserver_add_test(testsTeamServerLocalOperationService
        server_core
        tests/TeamServerLocalOperationServiceTests.cpp
    )

    teamserver_add_test(testsTeamServerListenerSessionService
        server_core
        tests/TeamServerListenerSessionServiceTests.cpp
    )

    teamserver_add_test(testsTeamServerHttpListenerTransport
        server_listener_transport
        tests/TeamServerHttpListenerTransportTests.cpp
    )
endif()
