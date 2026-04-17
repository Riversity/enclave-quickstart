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
} muse_page_hash_t;

typedef struct _sgx_hash_section_t {
    uint8_t num_entries;
    muse_page_hash_t entries[]; // variable length array
} sgx_hash_section_t;

// Declaration only; definition with section/used/aligned attributes lives in sdk/section/sgx_sections.cpp
extern const uint8_t sgx_hash_sec_buf[SGX_HASH_SEC_SIZE];

const uint8_t* get_hash_sec_ptr(); // returns sgx_hash_sec_buf

sgx_status_t sgx_hash_derive_page_va_hash(uint64_t page_va, uint32_t page_shift, uint8_t* hash);

/*
 * Verify that the page content in shared enclave_ptr matches the hash section
 * entry for faulting page `page_va` and then execute EACCEPTCOPY.
 *
 * sec_info_flags uses SGX SECINFO flag encoding. Pass 0 to use default RW REG.
 * page_shift follows genhash -k semantics (2^k bytes), default k=12.
 */
sgx_status_t sgx_pf_eacceptcopy_from_enclave_ptr_ex(uint64_t page_va, uint64_t sec_info_flags, uint32_t page_shift);

/*
 * Default PF handler helper for SGX_MM COMMIT_ON_DEMAND flows.
 * `private_data` can be NULL (default flags/default shift) or point to
 * sgx_pf_handler_param_t.
 */
int sgx_pf_handle_enclave_ptr(const sgx_pfinfo* pfinfo, void* private_data);

typedef struct _sgx_pf_handler_param_t {
    uint64_t sec_info_flags; // 0 => default SI_FLAGS_RW
    uint32_t page_shift;     // 0 => default SGX_HASH_PAGE_SHIFT_DEFAULT
} sgx_pf_handler_param_t;

#ifdef __cplusplus
}
#endif

#endif
