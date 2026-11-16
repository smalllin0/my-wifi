set(HTML_DIR "${CMAKE_CURRENT_SOURCE_DIR}/assets")
set(HTML_FILES
    "index.html"
    "done.html"
)


foreach(html_file ${HTML_FILES})
    set(html_path "${HTML_DIR}/${html_file}")
    set(gz_path "${HTML_DIR}/${html_file}.gz")

    if(NOT EXISTS "${gz_path}")
        execute_process(
            COMMAND gzip -9 -c ${html_path}
            OUTPUT_FILE ${gz_path}
        )
    endif()
endforeach()

idf_component_register(
    SRCS
        "src/my_wifi.cc"
    INCLUDE_DIRS
        "include"
    EMBED_TXTFILES
        "assets/index.html.gz"
        "assets/done.html.gz"
        "assets/CA/cert.pem"
        "assets/CA/key.pem"
    REQUIRES
        "esp_event"
        "esp_wifi"
        "esp_timer"
        "my-nvs"
        "my-storage"
        "my-asyncwebserver"
)
