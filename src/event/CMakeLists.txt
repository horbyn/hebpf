file(GLOB sources *.cc)
add_library(event
  ${sources}
)
add_dependencies(event
  libbpf-build
)
