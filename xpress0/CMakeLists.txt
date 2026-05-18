cmake_minimum_required(VERSION 3.10)
project(xpress0)

set(CMAKE_CXX_STANDARD 17)

if(ANDROID)
	set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Os -fomit-frame-pointer -fvisibility=hidden -fdata-sections -ffunction-sections -fstack-protector-strong -fPIC -fPIE")
	set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Os -fomit-frame-pointer -fvisibility=hidden -fdata-sections -ffunction-sections -fstack-protector-strong -fPIC -fPIE")
	set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,--gc-sections -Wl,-z,relro -Wl,-z,now -s")
	set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,--gc-sections -Wl,-z,relro -Wl,-z,now -s -pie")
else()
	set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Os -fomit-frame-pointer -fvisibility=hidden -fdata-sections -ffunction-sections")
	set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Os -fomit-frame-pointer -fvisibility=hidden -fdata-sections -ffunction-sections")
	set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,--gc-sections -s")
endif()

include_directories(${CMAKE_SOURCE_DIR}/include)

add_executable(xpress0
    src/main.cpp
    src/client.cpp
    src/serverconn.cpp
    src/persistence.cpp
    src/spreader.cpp
    src/emulator.cpp
)

if(NOT ANDROID)
	target_link_libraries(xpress0 pthread)
endif()
