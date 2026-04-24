cmake_minimum_required(VERSION 3.20)

project(LanProxyMesh VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)

add_library(lpm_common
    src/common/channel.cpp
    src/common/config.cpp
    src/common/crypto.cpp
    src/common/log.cpp
    src/common/net.cpp
    src/common/protocol.cpp
)

target_include_directories(lpm_common PUBLIC src)
target_link_libraries(lpm_common PUBLIC Threads::Threads OpenSSL::SSL OpenSSL::Crypto)

if(WIN32)
    target_link_libraries(lpm_common PUBLIC ws2_32)
endif()

add_executable(mesh-controller
    src/controller/main.cpp
)
target_link_libraries(mesh-controller PRIVATE lpm_common)

add_executable(mesh-node
    src/node/main.cpp
)
target_link_libraries(mesh-node PRIVATE lpm_common)
