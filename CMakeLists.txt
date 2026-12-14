# 配置期把页面压成 gz，再交给 EMBED_TXTFILES 嵌入。
#   -9  最大压缩
#   -n  不写文件名/时间戳，产物可复现
# copy_if_different：内容没变就不覆盖，避免每次配置刷新 mtime 触发无谓重链。
# 路径必须用 CMAKE_CURRENT_LIST_DIR：IDF 的 requirements 预扫描阶段会 include
# 本文件，此时 CMAKE_CURRENT_SOURCE_DIR 指向 build 目录而不是组件目录。
set(HTML_DIR "${CMAKE_CURRENT_LIST_DIR}/assets")
set(HTML_FILES
    "index.html"
    "done.html"
)

find_program(MY_WIFI_GZIP gzip)
if(NOT MY_WIFI_GZIP)
    message(FATAL_ERROR "my-wifi: 未找到 gzip，无法生成内嵌压缩页面")
endif()

set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${HTML_DIR}/index.html"
    "${HTML_DIR}/done.html"
)

foreach(html_file ${HTML_FILES})
    set(html_path "${HTML_DIR}/${html_file}")
    set(gz_path   "${HTML_DIR}/${html_file}.gz")

    if(NOT EXISTS "${html_path}")
        message(FATAL_ERROR "my-wifi: 缺少 ${html_path}")
    endif()

    execute_process(
        COMMAND "${MY_WIFI_GZIP}" -9 -n -c "${html_path}"
        OUTPUT_FILE "${gz_path}.tmp"
        RESULT_VARIABLE MY_WIFI_GZ_RET
    )
    if(NOT MY_WIFI_GZ_RET EQUAL 0)
        message(FATAL_ERROR "my-wifi: gzip ${html_file} 失败（ret=${MY_WIFI_GZ_RET}）")
    endif()

    execute_process(COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                            "${gz_path}.tmp" "${gz_path}")
    file(REMOVE "${gz_path}.tmp")
endforeach()

# 配网时的本地 DNS 劫持由 CONFIG_MY_WIFI_LOCAL_DNS 控制（只管运行时启不启）。
# my-dns 必须无条件列进 REQUIRES：IDF 的需求预扫描阶段读不到 Kconfig 值，
# 写成 if(CONFIG_...) 时预扫描会把它漏掉，真编译时找不到 my_dns.h。

idf_component_register(
    SRCS
        "src/my_wifi.cc"
        "src/server.cc"
    INCLUDE_DIRS
        "include"
    EMBED_TXTFILES
        "assets/index.html.gz"
        "assets/done.html.gz"
    REQUIRES
        "esp_event"
        "esp_wifi"
        "esp_timer"
        "my-nvs"
        "my-storage"
        "my-dns"
        "my-asyncwebserver"
)
