#include "sgx_sections.h"
#include "sgx_error.h"
#include "sgx_tcrypto.h"
#include "mbusafecrt.h"
#include "sgx_trts.h"
#include "arch.h"
#include "trts_inst.h"
#include <string.h>

extern uint64_t *enclave_ptr;
extern uint64_t enclave_ptr_size;

/* SI_FLAG_PENDING in arch.h matches EMA pending bit used by sgx-emm (ema_t / sgx_mm_commit_data path). */
const uint8_t __attribute__((section(SGX_HASH_SEC_NAME))) sgx_hash_sec_buf[SGX_HASH_SEC_SIZE] __attribute__((used, aligned (MUSE_PAGE_SIZE))) = {};

const uint8_t* get_hash_sec_ptr()
{
    return sgx_hash_sec_buf;
}

static bool is_valid_page_shift(uint32_t page_shift)
{
    return page_shift >= SGX_HASH_PAGE_SHIFT_MIN && page_shift <= SGX_HASH_PAGE_SHIFT_MAX;
}

static sgx_status_t find_hash_entry(
    const sgx_hash_section_t* hash_sec,
    uint64_t aligned_page_va,
    const muse_page_hash_t** out_entry)
{
    if (hash_sec == NULL || out_entry == NULL || hash_sec->num_entries == 0)
    {
        return SGX_ERROR_INVALID_PARAMETER;
    }

    const muse_page_hash_t* entries = sgx_hash_section_entries_const(hash_sec);
    uint64_t offset = 1ULL << (63 - __builtin_clzll(hash_sec->num_entries));
    uint64_t index = 0;
    while (offset > 0)
    {
        if (index + offset - 1 < hash_sec->num_entries &&
            entries[index + offset - 1].page_va <= aligned_page_va)
        {
            index += offset;
        }
        offset >>= 1;
    }
    if (index == 0 || entries[index - 1].page_va != aligned_page_va)
    {
        return SGX_ERROR_INVALID_PARAMETER;
    }

    *out_entry = &entries[index - 1];
    return SGX_SUCCESS;
}

static sgx_status_t derive_4k_page_sec_info_flags(
    const sgx_hash_section_t* hash_sec,
    const muse_page_hash_t* entry,
    uint64_t page_va_4k,
    uint64_t* sec_info_flags)
{
    if (hash_sec == NULL || entry == NULL || sec_info_flags == NULL)
    {
        return SGX_ERROR_INVALID_PARAMETER;
    }

    uint64_t derived_flags = SI_FLAG_NONE;
    bool has_overlap = false;
    const uint64_t page_end = page_va_4k + MUSE_PAGE_SIZE;
    // TODO simplify segs logic
    if (entry->seg_count > 0)
    {
        const uint64_t seg_begin = (uint64_t)entry->seg_idx;
        const uint64_t seg_end = seg_begin + (uint64_t)entry->seg_count;

        const muse_page_seg_t* segs = sgx_hash_section_segs_const(hash_sec);
        for (uint64_t i = seg_begin; i < seg_end; ++i)
        {
            const muse_page_seg_t* seg = &segs[i];
            if (seg->size == 0)
            {
                continue;
            }

            const uint64_t seg_end_va = seg->page_va + seg->size;
            if (seg->page_va >= page_end || seg_end_va <= page_va_4k)
            {
                continue;
            }

            if (!has_overlap)
            {
                derived_flags = seg->sec_info_flags;
                has_overlap = true;
                break;
            }
            else if (derived_flags != seg->sec_info_flags)
            {
                return SGX_ERROR_INVALID_PARAMETER;
            }
        }
    }

    *sec_info_flags = derived_flags;
    return SGX_SUCCESS;
}

static bool hash_bitmap_has_page_4k(const sgx_hash_section_t* hash_sec, uint64_t page_va_4k)
{
    if (hash_sec == NULL || hash_sec->bitmap_size == 0 || hash_sec->bitmap_num_pages == 0)
    {
        return false;
    }

    const uint64_t page_idx_4k = page_va_4k >> 12;
    if (page_idx_4k < hash_sec->bitmap_base_page_idx)
    {
        return false;
    }

    const uint64_t bit_idx = page_idx_4k - hash_sec->bitmap_base_page_idx;
    if (bit_idx >= hash_sec->bitmap_num_pages)
    {
        return false;
    }
    if ((bit_idx >> 3U) >= hash_sec->bitmap_size)
    {
        return false;
    }

    const uint8_t* bitmap = sgx_hash_section_bitmap_const(hash_sec);
    return (bitmap[bit_idx >> 3U] & (uint8_t)(1U << (bit_idx & 7U))) != 0;
}

// derive page_va hash and optional sec_info flags
sgx_status_t sgx_hash_derive_page_va_hash(
    uint64_t page_va,
    uint32_t page_shift,
    uint8_t *hash,
    const muse_page_hash_t** out_entry)
{
    sgx_status_t ret = SGX_SUCCESS;    

    sgx_hash_section_t* hash_sec = (sgx_hash_section_t*)sgx_hash_sec_buf;
    if (hash == nullptr || !is_valid_page_shift(page_shift)) {
        return SGX_ERROR_INVALID_PARAMETER;
    }
    // pf handler logic: skip thorough validation checks

    const uint64_t page_size = 1ULL << page_shift;
    const uint64_t page_mask = ~(page_size - 1);
    const uint64_t aligned_page_va = page_va & page_mask;

    if ((ret = find_hash_entry(hash_sec, aligned_page_va, out_entry)) != SGX_SUCCESS)
    {
        return ret;
    }
    memcpy_s(hash, SGX_HASH_SIZE, (*out_entry)->hash, SGX_HASH_SIZE);
    return SGX_SUCCESS;
}



// enclave_ptr is untrusted host memory; copy it into trusted memory first.
SE_DECLSPEC_ALIGN(MUSE_PAGE_SIZE) uint8_t trusted_page_copy[MUSE_PAGE_SIZE] = {0};


static sgx_status_t verify_enclave_ptr_page(uint64_t page_va, uint32_t page_shift, const muse_page_hash_t** out_entry)
{
    if (!is_valid_page_shift(page_shift))
    {
        return SGX_ERROR_INVALID_PARAMETER;
    }

    const uint64_t page_size = 1ULL << page_shift;
    if (page_size > UINT32_MAX)
    {
        return SGX_ERROR_INVALID_PARAMETER;
    }

    if (enclave_ptr == NULL || enclave_ptr_size < page_size)
    {
        return SGX_ERROR_UNEXPECTED;
    }
    if (!sgx_is_outside_enclave((const void *)enclave_ptr, page_size))
    {
        return SGX_ERROR_INVALID_PARAMETER;
    }

    if (page_size > sizeof(trusted_page_copy))
    {
        return SGX_ERROR_INVALID_PARAMETER;
    }
    if (memcpy_s(trusted_page_copy, sizeof(trusted_page_copy), (const void *)enclave_ptr, page_size) != 0)
    {
        return SGX_ERROR_UNEXPECTED;
    }

    uint8_t expected_hash[SGX_HASH_SIZE] = {0};
    sgx_status_t ret = sgx_hash_derive_page_va_hash(page_va, page_shift, expected_hash, out_entry);
    if (ret != SGX_SUCCESS)
    {
        return ret;
    }

    sgx_sha256_hash_t actual_hash = {0};
    ret = sgx_sha256_msg(trusted_page_copy, (uint32_t)page_size, &actual_hash);
    if (ret != SGX_SUCCESS)
    {
        return ret;
    }

    if (memcmp(expected_hash, actual_hash, SGX_HASH_SIZE) != 0)
    {
        return SGX_ERROR_MAC_MISMATCH;
    }

    return SGX_SUCCESS;
}

sgx_status_t sgx_pf_eacceptcopy_from_enclave_ptr(uint64_t page_va, uint32_t page_shift)
{
    if (!is_valid_page_shift(page_shift))
    {
        return SGX_ERROR_INVALID_PARAMETER;
    }

    const uint64_t page_size = 1ULL << page_shift;
    const uint64_t aligned_page_va = page_va & ~(page_size - 1);
    const muse_page_hash_t* entry = NULL;
    /*
     * sgx-emm (design_docs/SGX_EMM.md): on #PF in a MUSE/EDMM region, the trusted path verifies
     * the page then commits the EAUG’d pending EPC with EACCEPTCOPY — same role as sgx_mm_commit_data.
     * do_eacceptcopy @ trts_inst.h: (sec_info, dest enclave VA, src linear address of 4K copy).
     */
    sgx_status_t ret = verify_enclave_ptr_page(aligned_page_va, page_shift, &entry);
    if (ret != SGX_SUCCESS)
    {
        return ret;
    }

    const sgx_hash_section_t* hash_sec = (const sgx_hash_section_t*)sgx_hash_sec_buf;
    const uint8_t* const src_base = (const uint8_t*)(const void*)enclave_ptr;

    for (uint64_t page_off = 0; page_off < page_size; page_off += MUSE_PAGE_SIZE)
    {
        const uint64_t page_va_4k = aligned_page_va + page_off;
        if (!hash_bitmap_has_page_4k(hash_sec, page_va_4k))
        {
            continue;
        }

        uint64_t page_sec_info_flags = entry->sec_info_flags;
        ret = derive_4k_page_sec_info_flags(hash_sec, entry, page_va_4k, &page_sec_info_flags);
        if (ret != SGX_SUCCESS)
        {
            return ret;
        }

        SE_DECLSPEC_ALIGN(sizeof(sec_info_t)) sec_info_t sec_info;
        memset(&sec_info, 0, sizeof(sec_info));
        /* Final REG page perms from hash; OR PENDING to accept the EAUG’d slot (see mm_vrd accept_pending_pages). */
        sec_info.flags = (si_flags_t)(page_sec_info_flags | SI_FLAG_PENDING);

        const size_t src = (size_t)(src_base + page_off);
        if (do_eacceptcopy(&sec_info, (size_t)page_va_4k, src) != 0)
        {
            return SGX_ERROR_UNEXPECTED;
        }
    }
    return SGX_SUCCESS;
}

#ifndef SGX_PF_HANDLER_IN_ENCLAVE
#include "sgx_trts_exception.h"

static int pf_exception_handler(sgx_exception_info_t* info)
{
    if (info == NULL || info->exception_valid == 0 ||
        info->exception_vector != SGX_EXCEPTION_VECTOR_PF)
    {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    if (sgx_pf_eacceptcopy_from_enclave_ptr(
            info->exinfo.faulting_address,
            SGX_HASH_PAGE_SHIFT_DEFAULT) == SGX_SUCCESS)
    {
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    return EXCEPTION_CONTINUE_SEARCH;
}

sgx_status_t sgx_muse_trusted_register_pf_exception_handler(void)
{
    static void* s_pf_handler_token = NULL;

    if (s_pf_handler_token != NULL)
    {
        return SGX_SUCCESS;
    }

    s_pf_handler_token = sgx_register_exception_handler(1, pf_exception_handler);
    if (s_pf_handler_token == NULL)
    {
        return SGX_ERROR_OUT_OF_MEMORY;
    }

    return SGX_SUCCESS;
}

extern "C" void register_pf_exception_handler(void)
{
    (void)sgx_muse_trusted_register_pf_exception_handler();
}
#endif /* !SGX_PF_HANDLER_IN_ENCLAVE — SampleEnclaveData Makefile 定义该宏，PF 在 Enclave/Enclave.cpp */

