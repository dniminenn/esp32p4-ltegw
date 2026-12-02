# The gateway's Rust code. Cargo builds a static library for the chip's instruction set and it is linked like any
# other component. The toolchain is the isolated one under ~/esp/rust (see README). The library is the whole gateway
# and shim.c is its C side, app_main included.
set(rust_home "$ENV{HOME}/esp/rust")
set(rust_dir "${PROJECT_DIR}/rust/ltegw-fw")

# The phone's adb key, when present on the build machine, is embedded so the board can read the phone's state.
set(adb_key "$ENV{HOME}/.config/ltegw/phone-adb-key.pem")
if(EXISTS ${adb_key})
    list(APPEND embed ${adb_key})
endif()
# A settings change for boards in the field, applied while the image is on trial. Never in the repository.
set(override "${PROJECT_DIR}/settings-override.txt")
if(EXISTS ${override})
    list(APPEND embed ${override})
endif()
if(embed)
    set(embed_arg EMBED_TXTFILES ${embed})
endif()
# make build PROF=1 adds profile.c: where the processor time goes, in the log.
if(LTEGW_PROF)
    set(prof_src "profile.c")
endif()
# chacha20_pie.S and poly1305_pie.S are the vector unit's ChaCha20 and Poly1305, called from Rust (sys.rs), and
# copy_pie.S its copy loop, called from shim.c; for chip revision 3 all three are stubs.
idf_component_register(SRCS "shim.c" "chacha20_pie.S" "poly1305_pie.S" "copy_pie.S" ${prof_src} INCLUDE_DIRS "." ${embed_arg})
if(LTEGW_PROF)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE LTEGW_PROF=1)
endif()
if(EXISTS ${override})
    target_compile_definitions(${COMPONENT_LIB} PRIVATE LTEGW_OVERRIDE=1)
endif()
idf_component_optional_requires(PRIVATE esp_eth esp_event nvs_flash esp_timer esp_driver_gpio esp_driver_uart
                                app_update esp_app_format bootloader_support mbedtls espressif__usb esp_driver_gptimer esp_mm)
if(EXISTS ${adb_key})
    target_compile_definitions(${COMPONENT_LIB} PRIVATE LTEGW_ADB=1)
endif()
set(rust_target "${rust_dir}/target/board")
# The chip reads and writes words at any address at full speed. The compiler is told so (the flag below), and the
# cipher is built to take packet data in place (the feature). Without the flag the compiler takes packet bytes one at
# a time. The compiler calls the flag unstable: should a later one refuse it, drop the flag and the feature together;
# everything still works, about a tenth slower.
set(rust_flags CARGO_TARGET_RISCV32IMAFC_UNKNOWN_NONE_ELF_RUSTFLAGS=-Ctarget-feature=+unaligned-scalar-mem)
set(rust_features --features unaligned)
# make build PROF=1: the timing probes on /metrics and the cipher benchmark at boot.
if(LTEGW_PROF)
    set(rust_features --features unaligned,prof)
endif()

set(rust_out "${rust_target}/riscv32imafc-unknown-none-elf/release/libltegw_fw.a")
set(rust_lib "${CMAKE_CURRENT_BINARY_DIR}/libltegw_fw.a")

# Always asks cargo; it rebuilds only what changed. The archive is then cleaned of objects built for another float ABI.
add_custom_target(ltegw_rust_build ALL
    COMMAND ${CMAKE_COMMAND} -E env RUSTUP_HOME=${rust_home}/rustup CARGO_HOME=${rust_home}/cargo ${rust_flags}
            ${rust_home}/cargo/bin/cargo build --release --target riscv32imafc-unknown-none-elf
            --manifest-path ${rust_dir}/Cargo.toml --target-dir ${rust_target} ${rust_features}
    COMMAND ${PROJECT_DIR}/tools/rust-archive-for-idf.sh ${rust_out} ${rust_lib}
    BYPRODUCTS ${rust_lib}
    COMMENT "cargo build (ltegw-fw)")

add_prebuilt_library(ltegw_fw_lib ${rust_lib})
add_dependencies(ltegw_fw_lib ltegw_rust_build)
target_link_libraries(${COMPONENT_LIB} INTERFACE ltegw_fw_lib)
# Only the Rust library calls the assembly, and it comes after this component on the link line.
target_link_libraries(${COMPONENT_LIB} INTERFACE "-u ltegw_chacha20_blocks" "-u ltegw_poly1305_chunks" "-u ltegw_chacha20_xor")
# shim.c records where C code gives up before the board restarts.
target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=abort" "-Wl,--wrap=__assert_func"
                      "-Wl,--wrap=_esp_error_check_failed" "-Wl,--wrap=esp_panic_handler")
# shim.c gives cache syncs and FreeRTOS's critical sections a shorter path, and copies and zeroes large blocks on the
# vector unit in the two tasks that own one.
target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=esp_cache_msync"
                      "-Wl,--wrap=memcpy" "-Wl,--wrap=memset" "-Wl,--wrap=xPortEnterCriticalTimeout"
                      "-Wl,--wrap=vPortExitCriticalMultiCore" "-Wl,--wrap=xPortInIsrContext")
# shim.c takes received frames from the Ethernet MAC's ring in the gateway task.
target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=emac_hal_set_rx_tx_desc_addr" "-Wl,--wrap=emac_esp_dma_reset"
                      "-Wl,--wrap=emac_esp_dma_alloc_recv_buf" "-Wl,--wrap=emac_esp_dma_get_remain_frames")
# hot.ld (tools/hot-order.py) links the code a packet runs through first and together, most used first.
target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--section-ordering-file=${CMAKE_CURRENT_LIST_DIR}/hot.ld")
