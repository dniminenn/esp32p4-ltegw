cmake_minimum_required(VERSION 3.22)
# The board refuses a network update older than what it runs: the version is version-base plus the commit count.
file(STRINGS ${CMAKE_CURRENT_LIST_DIR}/version-base VERSION_BASE LIMIT_COUNT 1)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${CMAKE_CURRENT_LIST_DIR}/version-base)
execute_process(COMMAND git rev-list --count HEAD WORKING_DIRECTORY ${CMAKE_CURRENT_LIST_DIR}
                OUTPUT_VARIABLE COMMIT_COUNT OUTPUT_STRIP_TRAILING_WHITESPACE)
if(NOT COMMIT_COUNT)
    message(FATAL_ERROR "git rev-list failed: the version needs a git checkout")
endif()
math(EXPR PROJECT_VER "${VERSION_BASE} + ${COMMIT_COUNT}")
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(esp32p4-ltegw)
