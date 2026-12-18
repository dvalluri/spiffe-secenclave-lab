cmake_minimum_required(VERSION 3.22)
include(${SdkRootDirPath}/cmake/extension/mcux.cmake)

# Use the SDK board support, without pulling in the cryptography examples.
project(key_proof LANGUAGES C CXX ASM
    PROJECT_BOARD_PORT_PATH ${board_root}/${board}/demo_apps/hello_world)
include(${SdkRootDirPath}/CMakeLists.txt)

mcux_add_source(BASE_PATH ${CMAKE_CURRENT_LIST_DIR} SOURCES main.c storage.c)
mcux_add_linker_symbol(SYMBOLS "__stack_size__=0x2000")

# The probe also checks every load address before touching the board.
set(ld_prefix ${device_root}/${soc_portfolio}/${soc_series}/${device}/gcc/${CONFIG_MCUX_TOOLCHAIN_LINKER_DEVICE_PREFIX})
mcux_remove_armgcc_linker_script(TARGETS debug release BASE_PATH ${SdkRootDirPath} LINKER ${ld_prefix}_flash.ld)
mcux_add_armgcc_linker_script(TARGETS debug release BASE_PATH ${SdkRootDirPath} LINKER ${ld_prefix}_ram.ld)
