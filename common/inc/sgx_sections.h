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

#define SGX_HASH_SEC_SIZE (1<<15) // hash for 32KB memory
#define SGX_HASH_PAGE_SHIFT_MIN 12
#define SGX_HASH_PAGE_SHIFT_MAX 31
#define SGX_HASH_PAGE_SHIFT_DEFAULT SGX_HASH_PAGE_SHIFT_MIN
#define MUSE_PAGE_SIZE (0x1000)  // 4KB

typedef struct _muse_page_seg_t {
    uint64_t page_va;          // enclave VA where this segment starts
    uint64_t size;             // segment length in bytes
    uint64_t sec_info_flags;   // SGX SECINFO flags for this segment
} muse_page_seg_t;

typedef struct _muse_page_hash_t {
    uint64_t page_va;          // enclave VA, hash-unit-aligned
    uint8_t  hash[32];         // SHA256
    uint64_t sec_info_flags;   // primary flags; equals segs[seg_idx].sec_info_flags when seg_count > 0
    uint32_t seg_idx;          // index into sgx_hash_section_t segs[] for the first segment
    uint32_t seg_count;        // number of consecutive segs that belong to this entry
} muse_page_hash_t;

typedef struct _sgx_hash_section_t {
    uint64_t num_entries;          // number of valid records in entries[]
    uint64_t num_segs;             // number of valid records in segs[]
    uint64_t bitmap_base_page_idx; // 4K page index for bitmap bit 0
    uint64_t bitmap_num_pages;     // number of 4K pages described by bitmap
    uint64_t bitmap_size;          // bitmap bytes, expected ceil(bitmap_num_pages / 8)
    muse_page_hash_t entries[];    // layout: [entries][segs][bitmap]
} sgx_hash_section_t;

static inline muse_page_hash_t* sgx_hash_section_entries(sgx_hash_section_t* sec)
{
    return sec->entries;
}

static inline const muse_page_hash_t* sgx_hash_section_entries_const(const sgx_hash_section_t* sec)
{
    return sec->entries;
}

static inline muse_page_seg_t* sgx_hash_section_segs(sgx_hash_section_t* sec)
{
    // Cast via void* to suppress alignment warning: sizeof(sgx_hash_section_t)
    // and sizeof(muse_page_hash_t) are both multiples of 8, and sec itself is
    // 8-byte aligned, so the resulting address satisfies muse_page_seg_t's
    // alignment requirement.
    void* p = (uint8_t*)sec + sizeof(sgx_hash_section_t)
              + (size_t)sec->num_entries * sizeof(muse_page_hash_t);
    return (muse_page_seg_t*)p;
}

static inline const muse_page_seg_t* sgx_hash_section_segs_const(const sgx_hash_section_t* sec)
{
    const void* p = (const uint8_t*)sec + sizeof(sgx_hash_section_t)
                    + (size_t)sec->num_entries * sizeof(muse_page_hash_t);
    return (const muse_page_seg_t*)p;
}

static inline uint8_t* sgx_hash_section_bitmap(sgx_hash_section_t* sec)
{
    return (uint8_t*)sec + sizeof(sgx_hash_section_t)
           + (size_t)sec->num_entries * sizeof(muse_page_hash_t)
           + (size_t)sec->num_segs * sizeof(muse_page_seg_t);
}

static inline const uint8_t* sgx_hash_section_bitmap_const(const sgx_hash_section_t* sec)
{
    return (const uint8_t*)sec + sizeof(sgx_hash_section_t)
           + (size_t)sec->num_entries * sizeof(muse_page_hash_t)
           + (size_t)sec->num_segs * sizeof(muse_page_seg_t);
}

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
sgx_status_t sgx_pf_eacceptcopy_from_enclave_ptr(uint64_t page_va, uint32_t page_shift);
// sgx_status_t sgx_pf_eacceptcopy_from_enclave_ptr_ex(uint64_t page_va, uint64_t sec_info_flags, uint32_t page_shift);

/*
 * Register enclave_ptr page-fault VEH (hash / EACCEPTCOPY).
 * 默认在 sdk/section/sgx_sections.cpp；SampleEnclaveData 在 Enclave/Enclave.cpp 实现（编译 sgx_sections 时 -DSGX_PF_HANDLER_IN_ENCLAVE）。
 */
sgx_status_t sgx_muse_trusted_register_pf_exception_handler(void);

#ifdef __cplusplus
}
#endif

#endif
