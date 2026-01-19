
#include "sgx_sections.h"

const uint8_t __attribute__((section(SGX_HASH_SEC_NAME))) sgx_hash_sec_buf[SGX_HASH_SEC_SIZE] __attribute__((aligned (MUSE_PAGE_SIZE))) = {};