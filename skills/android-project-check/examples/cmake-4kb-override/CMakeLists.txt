# Intentionally injected 4KB linker override; test fixture only.
cmake_minimum_required(VERSION 3.22)
project(device C)
add_library(device SHARED device.c)
target_link_options(device PRIVATE "-Wl,-z,max-page-size=4096")
