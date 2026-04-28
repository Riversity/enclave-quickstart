/*
 * Copyright (C) 2011-2021 Intel Corporation. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *   * Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *   * Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in
 *     the documentation and/or other materials provided with the
 *     distribution.
 *   * Neither the name of Intel Corporation nor the names of its
 *     contributors may be used to endorse or promote products derived
 *     from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 */

#include "Enclave.h"
#include "Enclave_t.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "sgx_error.h"
#include "sgx_sections.h"

/*
 * MUSE #PF VEH：仅本 sample 在 Enclave.cpp 实现；Makefile 对 sgx_sections.o 传入 -DSGX_PF_HANDLER_IN_ENCLAVE，
 * 以省略 sdk/section/sgx_sections.cpp 内同符号。其它 sample 仍用 sdk 内默认实现。
 */
// #include "sgx_trts.h"
// #include "sgx_trts_exception.h"

// static int pf_exception_handler(sgx_exception_info_t* info)
// {
//     if (info == NULL || info->exception_valid == 0 ||
//         info->exception_vector != SGX_EXCEPTION_VECTOR_PF)
//     {
//         return EXCEPTION_CONTINUE_SEARCH;
//     }

//     const uint64_t fault_va = info->exinfo.faulting_address;
//     printf("[enclave][Enclave.cpp pf_handler] #PF fault_va=0x%llx\n",
//            (unsigned long long)fault_va);

//     if (sgx_pf_eacceptcopy_from_enclave_ptr(
//             fault_va,
//             SGX_HASH_PAGE_SHIFT_DEFAULT) == SGX_SUCCESS)
//     {
//         printf("[enclave][Enclave.cpp pf_handler] eacceptcopy ok va=0x%llx\n",
//                (unsigned long long)fault_va);
//         return EXCEPTION_CONTINUE_EXECUTION;
//     }

//     printf("[enclave][Enclave.cpp pf_handler] eacceptcopy failed va=0x%llx\n",
//            (unsigned long long)fault_va);
//     return EXCEPTION_CONTINUE_SEARCH;
// }

// sgx_status_t sgx_muse_trusted_register_pf_exception_handler(void)
// {
//     static void* s_pf_handler_token = NULL;

//     if (s_pf_handler_token != NULL)
//     {
//         return SGX_SUCCESS;
//     }

//     s_pf_handler_token = sgx_register_exception_handler(1, pf_exception_handler);
//     if (s_pf_handler_token == NULL)
//     {
//         return SGX_ERROR_OUT_OF_MEMORY;
//     }

//     return SGX_SUCCESS;
// }

extern "C" void register_pf_exception_handler(void)
{
    (void)sgx_muse_trusted_register_pf_exception_handler();
}

enum {
    k_sgx_muse_page_size = 4096,
    k_sgx_muse_buf_pages = 16,
};

/* keep sgx_hash_sec_buf referenced to avoid being optimized out */
// volatile const uint8_t* keep = get_hash_sec_ptr();

/* MUSE-backed region: ecall_main touches this to trigger page faults. */

__attribute__((section(".sgx_muse"))) uint8_t val[4096] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f};

__attribute__((section(".sgx_core"))) int add (int a, int b)
{
  // asm(".rept 4072 ; nop ; .endr");
  // int v = val[0];
  // printf("Value from val array: %d\n", v);
  // return a + b;
  int ans = a+b;
  for (int i = 0; i < 4096; i++) {
    ans += val[i];
  }
  return ans;
}

__attribute__((section(".sgx_muse"))) int g_sgx_muse_buf[k_sgx_muse_buf_pages * k_sgx_muse_page_size];

__attribute__((section(".sgx_core")))
sgx_status_t ecall_main(void)
{
    printf("[enclave] ecall_main: touching .sgx_muse buffer (page faults expected)\n");
    printf("%d", add(1,1));
    return SGX_SUCCESS;
}

/*
 * printf: OCALL-based print for the rest of the enclave (.sgx_core), not in .sgx_muse.
 */
int printf(const char* fmt, ...)
{
    char buf[BUFSIZ] = { '\0' };
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, BUFSIZ, fmt, ap);
    va_end(ap);
    ocall_print_string(buf);
    return (int)strnlen(buf, BUFSIZ - 1) + 1;
}
