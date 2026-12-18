cmake_minimum_required(VERSION 3.16)

## Vita toolchain must be selected before project()
if(NOT DEFINED CMAKE_TOOLCHAIN_FILE)
  if(DEFINED ENV{VITASDK})
    set(CMAKE_TOOLCHAIN_FILE "$ENV{VITASDK}/share/vita.toolchain.cmake" CACHE PATH "toolchain file")
  else()
    message(FATAL_ERROR "Please define VITASDK to point to your SDK path!")
  endif()
endif()

# Muse Gadget Phase 3 milestone 2: network stack + link state machine.
# Packages (vdpm): libvita2d, mbedtls. jansson is vendored under
# third_party/ (vdpm build is PIC and vita-elf-create rejects its
# GOT relocations; vendoring also matches the host test build).
# wslay/curl-mbedtls evaluated and not used (see README).
# cacert.pem (Mozilla CA bundle)
# ships in the VPK as app0:/cacert.pem.
project(muse_gadget C)
include("${VITASDK}/share/vita.cmake" REQUIRED)

set(VITA_APP_NAME "Muse Gadget")
set(VITA_TITLEID  "MUSEV0002")
set(VITA_VERSION  "00.40")

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Os")
include_directories(third_party/jansson/src)
add_compile_definitions(HAVE_CONFIG_H)

file(GLOB JANSSON_SOURCES third_party/jansson/src/*.c)
add_executable(${PROJECT_NAME}
  ${JANSSON_SOURCES}
  src/main.c
  src/muse_crypto.c
  src/muse_proto.c
  src/muse_platform.c
  src/muse_store.c
  src/muse_transport.c
  src/muse_http.c
  src/muse_ws.c
  src/muse_api.c
  src/muse_link.c
  src/muse_tls_vita.c
  src/muse_mp3.c
)

target_link_libraries(${PROJECT_NAME}
  vita2d
  mbedtls
  mbedx509
  mbedcrypto
  SceNet_stub
  SceNetCtl_stub
  SceAppMgr_stub
  SceDisplay_stub
  SceGxm_stub
  SceSysmodule_stub
  SceCtrl_stub
  ScePgf_stub
  SceCommonDialog_stub
  SceIme_stub
  SceAppUtil_stub
  SceTouch_stub
  SceAudioIn_stub
  SceAudio_stub
  freetype
  png
  jpeg
  z
  pthread
  m
)

vita_create_self(${PROJECT_NAME}.self ${PROJECT_NAME})

## LiveArea icons are generated (stdlib Python, 8-bit indexed PNG -
## 24-bit truecolour makes install fail with 0x8010113D).
find_package(Python3 COMPONENTS Interpreter REQUIRED)
set(GEN_ASSETS ${CMAKE_CURRENT_BINARY_DIR}/assets)
add_custom_command(
  OUTPUT ${GEN_ASSETS}/sce_sys/icon0.png
         ${GEN_ASSETS}/sce_sys/livearea/contents/bg.png
         ${GEN_ASSETS}/sce_sys/livearea/contents/startup.png
  COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/tools/gen_icons.py ${GEN_ASSETS}
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tools/gen_icons.py
  COMMENT "Generating LiveArea icons"
)
add_custom_target(gen_icons DEPENDS ${GEN_ASSETS}/sce_sys/icon0.png)

vita_create_vpk(${PROJECT_NAME}.vpk ${VITA_TITLEID} ${PROJECT_NAME}.self
  VERSION ${VITA_VERSION}
  NAME ${VITA_APP_NAME}
  FILE ${GEN_ASSETS}/sce_sys/icon0.png sce_sys/icon0.png
  FILE ${GEN_ASSETS}/sce_sys/livearea/contents/bg.png sce_sys/livearea/contents/bg.png
  FILE ${GEN_ASSETS}/sce_sys/livearea/contents/startup.png sce_sys/livearea/contents/startup.png
  FILE sce_sys/livearea/contents/template.xml sce_sys/livearea/contents/template.xml
  FILE cacert.pem cacert.pem
)
add_dependencies(${PROJECT_NAME}.vpk-vpk gen_icons)
