cmake_minimum_required(VERSION 3.20)
project(WooPatch LANGUAGES CXX)

add_library(WooPatch SHARED woo_patch.cpp)
target_compile_features(WooPatch PRIVATE cxx_std_17)
set_target_properties(WooPatch PROPERTIES
    PREFIX ""
    SUFFIX ".asi"
)

add_custom_command(TARGET WooPatch POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_CURRENT_SOURCE_DIR}/WooPatch.ini"
            "$<TARGET_FILE_DIR:WooPatch>/WooPatch.ini"
)
