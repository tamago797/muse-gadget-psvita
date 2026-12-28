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
set(VITA_VERSION  "00.60")

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Os")

# Clean release build for public distribution: no official pixel
# avatar sheets and no plush portrait (hatch.jpg derivatives) -
# both are Meta's character and outside the SDK licence. Generic
# sparkle icons instead; the user's own ux0:/data/muse/avatar.png
# custom style still works at runtime. Default (personal) build
# is unchanged.
option(MUSE_CLEAN_RELEASE "Build without official avatar assets" OFF)
if(MUSE_CLEAN_RELEASE)
  add_compile_definitions(MUSE_CLEAN_RELEASE=1)
  message(STATUS "Clean release build: no official avatar assets")
endif()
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

## Avatar texture + LiveArea icons are generated from
## assets/hatch.jpg by tools/gen_assets.py (needs Pillow).
## LiveArea PNGs must be 8-bit indexed (color type 3) - 24-bit
## truecolour makes install fail with 0x8010113D; avatar.png is a
## normal RGBA texture packaged as app0:/avatar.png.
find_package(Python3 COMPONENTS Interpreter REQUIRED)
set(GEN_ASSETS ${CMAKE_CURRENT_BINARY_DIR}/assets)
set(VPK_EXTRA_FILES "")
if(NOT MUSE_CLEAN_RELEASE AND EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/assets/hatch.jpg)
  add_custom_command(
    OUTPUT ${GEN_ASSETS}/avatar.png
           ${GEN_ASSETS}/sce_sys/icon0.png
           ${GEN_ASSETS}/sce_sys/livearea/contents/bg.png
           ${GEN_ASSETS}/sce_sys/livearea/contents/startup.png
    COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/tools/gen_assets.py
            ${CMAKE_CURRENT_SOURCE_DIR}/assets/hatch.jpg ${GEN_ASSETS}
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tools/gen_assets.py
            ${CMAKE_CURRENT_SOURCE_DIR}/assets/hatch.jpg
    COMMENT "Generating avatar + LiveArea icons"
  )
  # Plush portrait texture for the in-app avatar style setting.
  list(APPEND VPK_EXTRA_FILES FILE ${GEN_ASSETS}/avatar.png avatar.png)
else()
  # No portrait source (fresh clone): stdlib-only sparkle icons,
  # no plush texture; the app falls back to pixel/none avatar.
  if(NOT MUSE_CLEAN_RELEASE)
    message(WARNING "assets/hatch.jpg not found: building without "
                    "plush avatar texture (fallback icons)")
  endif()
  add_custom_command(
    OUTPUT ${GEN_ASSETS}/sce_sys/icon0.png
           ${GEN_ASSETS}/sce_sys/livearea/contents/bg.png
           ${GEN_ASSETS}/sce_sys/livearea/contents/startup.png
    COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/tools/gen_icons.py
            ${GEN_ASSETS}
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tools/gen_icons.py
    COMMENT "Generating fallback LiveArea icons"
  )
endif()
add_custom_target(gen_icons DEPENDS ${GEN_ASSETS}/sce_sys/icon0.png)

## Plush rabbit secretary texture (00.59, personal build only):
## generated from a locally supplied assets/rabbit.webp|png|jpg
## by tools/gen_rabbit.py. The image is derived from the official
## Muse style, so it is gitignored and excluded from the clean
## release, like the official avatar clips/plush portrait.
set(RABBIT_SRC "")
foreach(ext webp png jpg)
  if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/assets/rabbit.${ext})
    set(RABBIT_SRC ${CMAKE_CURRENT_SOURCE_DIR}/assets/rabbit.${ext})
  endif()
endforeach()
if(NOT MUSE_CLEAN_RELEASE AND RABBIT_SRC)
  set(RABBIT_FILES "")
  foreach(fur bw gw ow brw)
    list(APPEND RABBIT_FILES
         ${GEN_ASSETS}/rabbit_${fur}.png
         ${GEN_ASSETS}/rabbit_paw_${fur}.png
         ${GEN_ASSETS}/rabbit_paw_r_${fur}.png)
    list(APPEND VPK_EXTRA_FILES
         FILE ${GEN_ASSETS}/rabbit_${fur}.png rabbit_${fur}.png
         FILE ${GEN_ASSETS}/rabbit_paw_${fur}.png rabbit_paw_${fur}.png
         FILE ${GEN_ASSETS}/rabbit_paw_r_${fur}.png rabbit_paw_r_${fur}.png)
  endforeach()
  add_custom_command(
    OUTPUT ${RABBIT_FILES}
    COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/tools/gen_rabbit.py
            ${RABBIT_SRC} ${GEN_ASSETS}
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tools/gen_rabbit.py ${RABBIT_SRC}
    COMMENT "Generating plush rabbit textures (personal build)"
  )
  add_custom_target(gen_rabbit DEPENDS ${RABBIT_FILES})
else()
  add_custom_target(gen_rabbit)
endif()

## Avatar mood clips are rendered from the Muse Gadget SDK's
## default character by tools/gen_avatar.py. The character is
## Meta's and not covered by the SDK licence, so the clips are
## generated locally from your own SDK copy, gitignored, and must
## never be committed or attached to a Release.
if(NOT DEFINED MUSE_GADGET_SDK)
  if(DEFINED ENV{MUSE_GADGET_SDK})
    set(MUSE_GADGET_SDK "$ENV{MUSE_GADGET_SDK}")
  else()
    set(MUSE_GADGET_SDK "$ENV{HOME}/workspace/twatch-muse-gadget/muse-gadget-sdk")
  endif()
endif()
set(AVATAR_CLIPS boot idle listening thinking speaking happy error off)
if(NOT MUSE_CLEAN_RELEASE AND EXISTS ${MUSE_GADGET_SDK}/esp32/avatar/muse_pixel.c)
  set(AVATAR_SHEETS "")
  foreach(clip ${AVATAR_CLIPS})
    list(APPEND AVATAR_SHEETS ${GEN_ASSETS}/avatar/${clip}.png)
    list(APPEND VPK_EXTRA_FILES
         FILE ${GEN_ASSETS}/avatar/${clip}.png avatar/${clip}.png)
  endforeach()
  add_custom_command(
    OUTPUT ${AVATAR_SHEETS}
    COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/tools/gen_avatar.py
            ${MUSE_GADGET_SDK} ${GEN_ASSETS}/avatar
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tools/gen_avatar.py
    COMMENT "Rendering avatar mood clips from SDK"
  )
  add_custom_target(gen_avatar DEPENDS ${AVATAR_SHEETS})
else()
  # No SDK copy: build still succeeds; the app detects the missing
  # pixel clips at runtime and falls back to plush/no avatar.
  # Clone https://github.com/facebookincubator/muse-gadget-sdk and
  # set MUSE_GADGET_SDK to include the official pixel avatar.
  if(NOT MUSE_CLEAN_RELEASE)
    message(WARNING "Muse Gadget SDK not found at ${MUSE_GADGET_SDK}: "
                    "building without pixel avatar clips (fallback)")
  endif()
  add_custom_target(gen_avatar)
endif()

vita_create_vpk(${PROJECT_NAME}.vpk ${VITA_TITLEID} ${PROJECT_NAME}.self
  VERSION ${VITA_VERSION}
  NAME ${VITA_APP_NAME}
  FILE ${GEN_ASSETS}/sce_sys/icon0.png sce_sys/icon0.png
  FILE ${GEN_ASSETS}/sce_sys/livearea/contents/bg.png sce_sys/livearea/contents/bg.png
  FILE ${GEN_ASSETS}/sce_sys/livearea/contents/startup.png sce_sys/livearea/contents/startup.png
  FILE sce_sys/livearea/contents/template.xml sce_sys/livearea/contents/template.xml
  ${VPK_EXTRA_FILES}
  FILE cacert.pem cacert.pem
)
add_dependencies(${PROJECT_NAME}.vpk-vpk gen_icons gen_avatar gen_rabbit)
