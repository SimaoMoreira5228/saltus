# cmake -P packages/mbedtls/update.cmake
set(version 4.1.2)
set(sha256 392215e5e4846df04e2f4c4516079303bd73edde837d8f3e68fb4d4d7ddf0126)

set(name mbedtls-${version})
set(url https://github.com/Mbed-TLS/mbedtls/releases/download/${name}/${name}.tar.bz2)
set(work ${CMAKE_CURRENT_LIST_DIR}/.update)
set(upstream ${CMAKE_CURRENT_LIST_DIR}/upstream)

file(REMOVE_RECURSE ${work} ${upstream})
file(DOWNLOAD ${url} ${work}/${name}.tar.bz2 EXPECTED_HASH SHA256=${sha256} TLS_VERIFY ON)
file(ARCHIVE_EXTRACT INPUT ${work}/${name}.tar.bz2 DESTINATION ${work})

foreach(directory
    include
    library
    tf-psa-crypto/core
    tf-psa-crypto/dispatch
    tf-psa-crypto/drivers/builtin
    tf-psa-crypto/extras
    tf-psa-crypto/include
    tf-psa-crypto/platform
    tf-psa-crypto/utilities)
    file(COPY ${work}/${name}/${directory}/
        DESTINATION ${upstream}/${directory}
        FILES_MATCHING PATTERN "*.c" PATTERN "*.h")
endforeach()

file(COPY ${work}/${name}/LICENSE DESTINATION ${upstream})
file(REMOVE_RECURSE ${work})
