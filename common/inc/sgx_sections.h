// sgx_sections.h
#ifndef _SGX_SECTION_H_
#define _SGX_SECTION_H_

#ifdef __cplusplus
extern "C" {
#endif

#include <sgx_report.h>
#include <sgx_error.h>
#include <sgx_mm.h>

#define SGX_CORE_SEC_NAME      ".sgx_core"
#define SGX_MUSE_SEC_NAME      ".sgx_muse"
#define SGX_HASH_SEC_NAME      ".sgx_hash"

#define SGX_HASH_SEC_SIZE (1<<20) // hash for 1MB memory
#define SGX_HASH_PAGE_SHIFT_MIN 12
#define SGX_HASH_PAGE_SHIFT_MAX 31
#define SGX_HASH_PAGE_SHIFT_DEFAULT SGX_HASH_PAGE_SHIFT_MIN
#define MUSE_PAGE_SIZE (1ULL<<SGX_HASH_PAGE_SHIFT_DEFAULT)  // 4KB

typedef struct _muse_page_hash_t {
    uint64_t page_va;   // enclave VA, page-aligned
    uint8_t  hash[32];  // SHA256
    uint64_t sec_info_flags; // SGX SECINFO flags for this page
} muse_page_hash_t;

typedef struct _sgx_hash_section_t {
    uint8_t num_entries;
    muse_page_hash_t entries[]; // variable length array
} sgx_hash_section_t;

// Declaration only; definition with section/used/aligned attributes lives in sdk/section/sgx_sections.cpp
extern const uint8_t sgx_hash_sec_buf[SGX_HASH_SEC_SIZE];

const uint8_t* get_hash_sec_ptr(); // returns sgx_hash_sec_buf

sgx_status_t sgx_hash_derive_page_va_hash(
    uint64_t page_va,
    uint32_t page_shift,
    uint8_t* hash,
    uint64_t* sec_info_flags);

/*
 * Verify that the page content in shared enclave_ptr matches the hash section
 * entry for faulting page `page_va` and then execute EACCEPTCOPY.
 *
 * sec_info_flags uses SGX SECINFO flag encoding. Pass 0 to derive from hash entry.
 * page_shift follows genhash -k semantics (2^k bytes), default k=12.
 */
sgx_status_t sgx_pf_eacceptcopy_from_enclave_ptr_ex(uint64_t page_va, uint64_t sec_info_flags, uint32_t page_shift);

/*
 * Register enclave_ptr page-fault logic as a VEH exception handler so it is
 * traversed via sgx_register_exception_handler path.
 */
sgx_status_t sgx_register_pf_exception_handler(void);

#ifdef __cplusplus
}
#endif

#endif
