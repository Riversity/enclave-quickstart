#include "sgx_sections.h"
#include "sgx_tcrypto.h"
#include "mbusafecrt.h"
#include "sgx_trts.h"
#include "arch.h"
#include "trts_inst.h"
#include <string.h>

extern uint64_t *enclave_ptr;
extern uint64_t enclave_ptr_size;

const uint8_t __attribute__((section(SGX_HASH_SEC_NAME))) sgx_hash_sec_buf[SGX_HASH_SEC_SIZE] __attribute__((used, aligned (MUSE_PAGE_SIZE))) = {};

const uint8_t* get_hash_sec_ptr()
{
    return sgx_hash_sec_buf;
}

// derive page_va hash

sgx_status_t sgx_hash_derive_page_va_hash(uint64_t page_va, uint32_t page_shift, uint8_t *hash)
{
    sgx_status_t ret = SGX_SUCCESS;    

    sgx_hash_section_t* hash_sec = (sgx_hash_section_t*)sgx_hash_sec_buf;
    if (hash == nullptr || page_shift < 12 || page_shift >= 64) {
        return SGX_ERROR_INVALID_PARAMETER;
    }
    if (hash_sec->num_entries * sizeof(muse_page_hash_t) + sizeof(sgx_hash_section_t) > SGX_HASH_SEC_SIZE) {
        return SGX_ERROR_UNEXPECTED;
    }

    const uint64_t page_size = 1ULL << page_shift;
    const uint64_t page_mask = ~(page_size - 1);
    const uint64_t aligned_page_va = page_va & page_mask;

    if (hash_sec->num_entries == 0) {
        return SGX_ERROR_INVALID_PARAMETER;
    }

    // search the page_va via binary lifting
    int offset = 1 << (31 - __builtin_clz(hash_sec->num_entries)), index = 0;
    while(offset > 0) {
        if (index + offset -1 < (int)hash_sec->num_entries && hash_sec->entries[index + offset -1].page_va <= aligned_page_va) {
            index += offset;
        }
        offset >>= 1;
    }
    if (index == 0 || hash_sec->entries[index - 1].page_va != aligned_page_va) {
        return SGX_ERROR_INVALID_PARAMETER;
    }
    // copy the hash
    memcpy_s(hash, SGX_HASH_SIZE, hash_sec->entries[index - 1].hash, SGX_HASH_SIZE);
    return ret;
}

static bool is_valid_page_shift(uint32_t page_shift)
{
    return page_shift >= SGX_HASH_PAGE_SHIFT_MIN && page_shift <= SGX_HASH_PAGE_SHIFT_MAX;
}

// enclave_ptr is untrusted host memory; copy it into trusted memory first.
SE_DECLSPEC_ALIGN(MUSE_PAGE_SIZE) uint8_t trusted_page_copy[MUSE_PAGE_SIZE] = {0};


static sgx_status_t verify_enclave_ptr_page(uint64_t page_va, uint32_t page_shift)
{
    if (!is_valid_page_shift(page_shift))
    {
        return SGX_ERROR_INVALID_PARAMETER;
    }

    const uint64_t page_size_u64 = 1ULL << page_shift;
    if (page_size_u64 > UINT32_MAX)
    {
        return SGX_ERROR_INVALID_PARAMETER;
    }
    const size_t page_size = (size_t)page_size_u64;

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
    sgx_status_t ret = sgx_hash_derive_page_va_hash(page_va, page_shift, expected_hash);
    if (ret != SGX_SUCCESS)
    {
        return ret;
    }

    sgx_sha256_hash_t actual_hash = {{0}};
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

sgx_status_t sgx_pf_eacceptcopy_from_enclave_ptr_ex(uint64_t page_va, uint32_t page_shift)
{
    if (!is_valid_page_shift(page_shift))
    {
        return SGX_ERROR_INVALID_PARAMETER;
    }

    const uint64_t page_size = 1ULL << page_shift;
    const uint64_t aligned_page_va = page_va & ~(page_size - 1);
    sgx_status_t ret = verify_enclave_ptr_page(aligned_page_va, page_shift);
    if (ret != SGX_SUCCESS)
    {
        return ret;
    }

    /*
     * EACCEPTCOPY is page-granular (4KB). Keep current behavior for k=12 and
     * reserve the shift parameter for future extension.
     */
    if (page_size != MUSE_PAGE_SIZE)
    {
        return SGX_ERROR_INVALID_PARAMETER;
    }

    sec_info_t sec_info;
    // [TODO] get attr from layout_table and do batched eaccept 
    memset(&sec_info, 0, sizeof(sec_info));
    sec_info.flags = (sec_info_flags != 0) ? sec_info_flags : SI_FLAGS_RW;

    do_eacceptcopy(&sec_info, (size_t)aligned_page_va, (size_t)enclave_ptr);
    return SGX_SUCCESS;
}

int sgx_pf_handle_enclave_ptr(const sgx_pfinfo* pfinfo, void* private_data)
{
    if (pfinfo == NULL)
    {
        return SGX_MM_EXCEPTION_CONTINUE_SEARCH;
    }

    uint64_t sec_info_flags = SI_FLAGS_RW;
    uint32_t page_shift = SGX_HASH_PAGE_SHIFT_DEFAULT;

    if (sgx_pf_eacceptcopy_from_enclave_ptr_ex(pfinfo->maddr, page_shift) != SGX_SUCCESS)
    {
        return SGX_MM_EXCEPTION_CONTINUE_SEARCH;
    }

    return SGX_MM_EXCEPTION_CONTINUE_EXECUTION;
}

