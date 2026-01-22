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

typedef struct _sgx_hash_section_t {
    uint64_t num_entries;
    muse_page_hash_t entries[]; // variable length array
} sgx_hash_section_t;

// Declaration only; definition with section/used/aligned attributes lives in sdk/section/sgx_sections.cpp
extern const uint8_t sgx_hash_sec_buf[SGX_HASH_SEC_SIZE];

const uint8_t* get_hash_sec_ptr(); // returns sgx_hash_sec_buf
