file(GLOB sources *.cc)

add_library(collector
  ${sources}
)
target_link_libraries(collector
  PRIVATE
  data
)
