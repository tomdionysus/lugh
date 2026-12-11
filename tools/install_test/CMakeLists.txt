#
# Lugh - The Directory
#
# Copyright (C) 2026 Tom Cully <mail@tomcully.com>
# Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
#
# A consumer of the installed lugh-dev and lugh-topics-dev, as docs/client.md tells one to link them.
# Not part of Lugh's build: run.sh builds it against the packages.

cmake_minimum_required(VERSION 3.25)
project(lugh_install_test LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(lugh ${LUGH_VERSION} CONFIG REQUIRED COMPONENTS topics)

add_executable(relying_party relying_party.cpp)
target_link_libraries(relying_party PRIVATE lugh::client)

add_executable(broker broker.cpp)
target_link_libraries(broker PRIVATE lugh::client lugh::client_topics)
