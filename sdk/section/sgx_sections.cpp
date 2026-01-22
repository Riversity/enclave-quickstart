#include "sgx_sections.h"

const uint8_t __attribute__((section(SGX_HASH_SEC_NAME))) sgx_hash_sec_buf[SGX_HASH_SEC_SIZE] __attribute__((used, aligned (MUSE_PAGE_SIZE))) = {};

const uint8_t* get_hash_sec_ptr()
{
    return sgx_hash_sec_buf;
}

