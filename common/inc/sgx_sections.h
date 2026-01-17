// sgx_sections.h
#pragma once

#include <stdint.h>
#include <sgx_report.h>

#define SGX_CORE      __attribute__((section(".sgx_core"), used))
#define SGX_MUSE      __attribute__((section(".sgx_muse"), used))
#define SGX_HASH      __attribute__((section(".sgx_hash"), used))

#define MUSE_PAGE_SIZE 0x1000  // 4KB

struct muse_page_hash {
    uint64_t page_va;   // enclave VA, page-aligned
    uint8_t  hash[32];  // SHA256
};


/*
    defined by user
    // enum { _muse_hash_count = (SGX_MUSE_SIZE) / (MUSE_PAGE_SIZE) };
    // extern const struct muse_page_hash muse_hash[_muse_hash_count];
*/

// ask for a sgx_muse_hash_max_size/page_size bytes SGX_HASH section 
// to hold all page hashes