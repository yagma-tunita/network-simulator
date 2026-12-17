cmake_minimum_required(VERSION 3.16)
project(ysn LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

file(GLOB_RECURSE YSN_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/core/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/device/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/link/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/engine/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/topo/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/netstack/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/app/*.cpp")

file(GLOB LUA_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/third_party/lua/*.c")
add_library(yanas_lua STATIC ${LUA_SOURCES})
target_include_directories(yanas_lua PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/third_party/lua")
target_compile_options(yanas_lua PRIVATE -w)

if(WIN32)
    set(YANAS_WERROR_DEFAULT OFF)
else()
    set(YANAS_WERROR_DEFAULT ON)
endif()
option(YANAS_WERROR "Treat warnings as errors" ${YANAS_WERROR_DEFAULT})

add_executable(ysn ${YSN_SOURCES}
    "${CMAKE_CURRENT_SOURCE_DIR}/script/LuaScript.cpp")
target_compile_options(ysn PRIVATE -Wall -Wextra)
if(YANAS_WERROR)
    target_compile_options(ysn PRIVATE -Werror)
endif()
target_include_directories(ysn PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/third_party/lua")
target_compile_definitions(ysn PRIVATE HAVE_LUA)
target_link_libraries(ysn PRIVATE yanas_lua)

option(YANAS_BUILD_TESTS "Build the unit test binary" ON)
if(YANAS_BUILD_TESTS)
    enable_testing()
    set(YANAS_LIB_SOURCES ${YSN_SOURCES})
    list(FILTER YANAS_LIB_SOURCES EXCLUDE REGEX "/app/main\\.cpp$")
    file(GLOB YANAS_UNIT_SOURCES CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/*.cpp")
    add_executable(unit_tests
        ${YANAS_UNIT_SOURCES}
        ${YANAS_LIB_SOURCES}
        "${CMAKE_CURRENT_SOURCE_DIR}/script/LuaScript.cpp")
    target_compile_options(unit_tests PRIVATE -Wall -Wextra)
    if(YANAS_WERROR)
        target_compile_options(unit_tests PRIVATE -Werror)
    endif()
    target_include_directories(unit_tests PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_SOURCE_DIR}/third_party/lua")
    target_compile_definitions(unit_tests PRIVATE HAVE_LUA)
    target_link_libraries(unit_tests PRIVATE yanas_lua)
    if(UNIX)
        target_link_libraries(unit_tests PRIVATE m)
    endif()
    add_test(NAME unit COMMAND unit_tests)
    set_tests_properties(unit PROPERTIES
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")
    if(UNIX)
        add_test(NAME scenarios
            COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/run_tests_parallel.sh" -j 4)
        set_tests_properties(scenarios PROPERTIES
            WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME golden
            COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/golden.sh")
        set_tests_properties(golden PROPERTIES
            WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")
    endif()
endif()

if(UNIX)
    target_link_libraries(ysn PRIVATE m)
endif()

install(TARGETS ysn RUNTIME DESTINATION bin)
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/docs/ysn.1"
        DESTINATION share/man/man1)
