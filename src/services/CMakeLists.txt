# ebpf_compile() 宏定义
# 功能: 编译一个给定的 eBPF 程序
# 参数一 source: 表示要编译的 eBPF 源文件的名称, 如 example.bpf.c
# 参数二 id_map_first_column: 需要与 id.map 文件的第一列属性保持一致, 即这个要编译的 eBPF 程序是实现了 id.map 某一行的定义
macro(ebpf_compile source id_map_first_column)
  get_property(prog_id GLOBAL PROPERTY EBPF_PROG_ID_${id_map_first_column})
  if(NOT prog_id)
    message(FATAL_ERROR "    Program '${id_map_first_column}' not found in ebpf_id.map, "
                        "which from the first column of ebpf_id.map file\n"
                        "    Please add an entry in ebpf_id.map before calling ebpf_compile().")
  endif()

  get_filename_component(source_file ${source} NAME_WE)

  set(TEMP_SOURCE "${CMAKE_CURRENT_BINARY_DIR}/${source_file}_tmp.bpf.c")
  set(ABS_SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/${source}")

  add_custom_command(
    OUTPUT ${TEMP_SOURCE}
    COMMAND ${CMAKE_COMMAND} -E echo "#include \"generated/ebpf_ids.h\"" > ${TEMP_SOURCE}
    COMMAND ${CMAKE_COMMAND} -E echo "#define THIS_ID EBPF_ID_${id_map_first_column}" >> ${TEMP_SOURCE}
    COMMAND ${CMAKE_COMMAND} -E echo "" >> ${TEMP_SOURCE}
    COMMAND ${CMAKE_COMMAND} -E echo "#line 1 \"${source}\"" >> ${TEMP_SOURCE}
    COMMAND ${CMAKE_COMMAND} -E cat ${ABS_SOURCE} >> ${TEMP_SOURCE}
    VERBATIM
    DEPENDS ${ABS_SOURCE}
    COMMENT "Generating temporary BPF source for ${TEMP_SOURCE}"
  )
  set_source_files_properties(${TEMP_SOURCE} PROPERTIES GENERATED TRUE)

  set(skel_file "${CMAKE_CURRENT_BINARY_DIR}/${source_file}.skel.h")
  if(NOT EXISTS ${skel_file})
    file(WRITE ${skel_file} "// Placeholder\n")
  endif()
  set_source_files_properties(${skel_file} PROPERTIES GENERATED TRUE)

  set(BPF_O_FILE "${CMAKE_CURRENT_BINARY_DIR}/${source_file}.bpf.o")
  add_custom_command(
    OUTPUT ${BPF_O_FILE}
    COMMAND ${BPFOBJECT_CLANG_EXE} -g -O2 -target bpf -D__TARGET_ARCH_${ARCH}
            ${CLANG_SYSTEM_INCLUDES} -isystem ${GENERATED_VMLINUX_DIR}
            -I${CMAKE_SOURCE_DIR} -I${CMAKE_BINARY_DIR}
            -I${CMAKE_CURRENT_SOURCE_DIR}
            -isystem ${LIBBPF_INCLUDE_DIRS}
            -c ${TEMP_SOURCE} -o ${BPF_O_FILE}
    COMMAND_EXPAND_LISTS
    VERBATIM
    DEPENDS ${TEMP_SOURCE} generate_vmlinux
    COMMENT "Compiling eBPF object ${source_file}"
  )
  add_custom_target(${source_file}_bpf ALL DEPENDS ${BPF_O_FILE})

  # 生成 skeleton 头文件
  set(BPF_SKEL_FILE "${CMAKE_CURRENT_BINARY_DIR}/${source_file}.skel.h")
  add_custom_command(
    OUTPUT ${BPF_SKEL_FILE}
    COMMAND bash -c "${BPFOBJECT_BPFTOOL_EXE} gen skeleton ${BPF_O_FILE} > ${BPF_SKEL_FILE}"
    VERBATIM
    DEPENDS ${BPF_O_FILE}
    COMMENT "Generating skeleton for ${source_file}"
  )
  set(OUTPUT_TARGET ${source_file}_skel)
  add_library(${OUTPUT_TARGET} INTERFACE)
  target_sources(${OUTPUT_TARGET} INTERFACE ${BPF_SKEL_FILE})
  target_include_directories(${OUTPUT_TARGET} INTERFACE ${CMAKE_CURRENT_BINARY_DIR})
  target_include_directories(${OUTPUT_TARGET} SYSTEM INTERFACE ${LIBBPF_INCLUDE_DIRS})
  target_link_libraries(${OUTPUT_TARGET} INTERFACE ${LIBBPF_LIBRARIES} -lelf -lz)
  add_dependencies(${OUTPUT_TARGET} ${BPF_SKEL_FILE})

  if("${id_map_first_column}" MATCHES "SCHEDULER")
    set(LIB_TYPE STATIC) # scheduler 则需要将 eBPF 程序编译为静态库
  else()
    set(LIB_TYPE SHARED) # hebpf 项目的动态加载机制需要将 eBPF 程序编译为动态库
  endif()

  string(TOLOWER "${id_map_first_column}" id_lower)
  set(LIB_NAME ${PROJECT_NAME}_${id_lower})
  add_library(${LIB_NAME}
    ${LIB_TYPE}
    ${source_file}.cc
  )
  set_target_properties(${LIB_NAME}
    PROPERTIES
    POSITION_INDEPENDENT_CODE # 动态库需要与位置无关即编译加上 PIC
    ON
  )
  add_dependencies(${LIB_NAME} ${source_file}_skel)
  target_link_libraries(${LIB_NAME}
    PRIVATE
    ${source_file}_skel
    ${PROJECT_NAME}::core
  )
endmacro()

# Generate vmlinux.h
set(GENERATED_VMLINUX_DIR ${CMAKE_BINARY_DIR}/vmlinux)
set(BPFOBJECT_VMLINUX_H ${GENERATED_VMLINUX_DIR}/vmlinux.h)
set(VMLINUX_PINNED ${CMAKE_SOURCE_DIR}/cmake/vmlinux_515.h)
if(EXISTS ${VMLINUX_PINNED})
  add_custom_command(OUTPUT ${BPFOBJECT_VMLINUX_H}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${GENERATED_VMLINUX_DIR}
    COMMAND ${CMAKE_COMMAND} -E copy_if_different ${VMLINUX_PINNED} ${BPFOBJECT_VMLINUX_H}
    VERBATIM
    COMMENT "[vmlinux] 使用仓库内固定的 vmlinux_515.h"
  )
else()
  add_custom_command(OUTPUT ${BPFOBJECT_VMLINUX_H}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${GENERATED_VMLINUX_DIR}
    COMMAND ${BPFOBJECT_BPFTOOL_EXE} btf dump file /sys/kernel/btf/vmlinux format c > ${BPFOBJECT_VMLINUX_H}
    DEPENDS ${BPFOBJECT_BPFTOOL_EXE}
    VERBATIM
    DEPENDS bpftool-build
    COMMENT "[vmlinux] Generating header: ${BPFOBJECT_VMLINUX_H}"
  )
endif()
add_custom_target(generate_vmlinux DEPENDS ${BPFOBJECT_VMLINUX_H})

add_subdirectory(acl)
add_subdirectory(examples)
add_subdirectory(iotrace)
add_subdirectory(klog)
add_subdirectory(lb)
add_subdirectory(runqlat)
add_subdirectory(scheduler)
add_subdirectory(tcpconn)
add_subdirectory(top)
add_subdirectory(traffic)
