// sgx_sections.h
#pragma once

#include <stdint.h>
#include <sgx_report.h>

#define SGX_CORE_SEC_NAME      ".sgx_core"
#define SGX_MUSE_SEC_NAME      ".sgx_muse"
#define SGX_HASH_SEC_NAME      ".sgx_hash"

#define SGX_HASH_SEC_SIZE (1<<30) // hash for 16G memory
#define MUSE_PAGE_SIZE 0x1000  // 4KB

typedef struct _muse_page_hash_t {
    uint64_t page_va;   // enclave VA, page-aligned
    uint8_t  hash[32];  // SHA256
} muse_page_hash_t;


/*
    // enum { _muse_hash_count = (SGX_MUSE_SIZE) / (MUSE_PAGE_SIZE) };
    defined by user
    // extern const struct muse_page_hash muse_hash[_muse_hash_count];
*/

// ask for a sgx_muse_hash_max_size/page_size bytes SGX_HASH section 
// to hold all page hashes