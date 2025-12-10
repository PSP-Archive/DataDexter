cmake_minimum_required(VERSION 3.10)

project(DataDexter)

include_directories(${CMAKE_CURRENT_SOURCE_DIR})

add_definitions(
    -Os
    -Wall
    -ffast-math
    -fomit-frame-pointer
    -fno-strict-aliasing
    -mno-check-zero-division
    -flto
    -fdata-sections
    -ffunction-sections
    -Wl,--gc-sections
    -DLODEPNG_NO_COMPILE_DECODER
    -DLODEPNG_NO_COMPILE_ANCILLARY_CHUNKS
    -DLODEPNG_NO_COMPILE_ERROR_TEXT
    -DLODEPNG_NO_COMPILE_CPP
    -G0
)

set(BUILD_DATE "direct" CACHE STRING "Build date")
set(BUILD_NUM "0" CACHE STRING "Build number")
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/Resources/buildinfo.c.in ${CMAKE_CURRENT_BINARY_DIR}/buildinfo.c @ONLY)

set(SOURCES
    main.c
    utils.c
    hwdetect.c
    libs/lodepng.c
    ${CMAKE_CURRENT_BINARY_DIR}/buildinfo.c
)

add_executable(DataDexter ${SOURCES})

target_link_directories(DataDexter PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/libs)

target_link_libraries(DataDexter
    pspexploit
    psprtc
    psputility
    psppower
    pspdebug
    pspdisplay
    pspge
    pspctrl
    pspsdk
    m
)

create_pbp_file(
    TARGET DataDexter
    ICON_PATH "${CMAKE_CURRENT_SOURCE_DIR}/Resources/ICON0.PNG"
    MUSIC_PATH "${CMAKE_CURRENT_SOURCE_DIR}/Resources/doit.at3"
    TITLE "DataDexter"
)

add_custom_command(TARGET DataDexter POST_BUILD
    COMMAND psp-packer -s ${CMAKE_CURRENT_BINARY_DIR}/EBOOT.PBP
    COMMENT "Compressing EBOOT.PBP"
)
