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
#include "Enclave_t.h" /* print_string */
#include <stdarg.h>
#include <stdio.h> /* vsnprintf */
#include <string.h>
#include "sgx_error.h"
#include "sgx_sections.h"

/*
 * Whitelist-only-loaded sample layout:
 *   - SGX_CORE_SECTION is the eager-load whitelist used during enclave creation.
 *   - LAZY_* sections are ordinary PT_LOAD-backed enclave image pages.  They are
 *     intentionally not named .sgx_muse_*; inverse policy should classify them
 *     as lazy because they are outside the whitelist.
 */
#define SGX_CORE_SECTION        __attribute__((section(".sgx_core")))
#define LAZY_TEXT_SECTION       __attribute__((section(".muse_lazy_text"), aligned(4096)))
#define LAZY_RODATA_SECTION     __attribute__((section(".muse_lazy_rodata"), aligned(4096)))
#define LAZY_DATA_SECTION       __attribute__((section(".muse_lazy_data"), aligned(4096)))
#define SGX_MUSE_POLICY_SECTION __attribute__((used, section(".sgx_muse_policy"), aligned(4096)))

extern "C" SGX_MUSE_POLICY_SECTION volatile const uint8_t g_sgx_muse_inverse_policy = 1;

__attribute__((used, section(".sgx_dumm"))) volatile uint8_t dummy[3*4096];

LAZY_TEXT_SECTION
int addfunc(int a, int b)
{
    printf("[enclave] addfunc: entered lazy text\n");
    asm(".rept 15432 ; nop ; .endr");
    printf("[enclave] addfunc: after lazy text nop sled\n");
    return a + b;
}

LAZY_RODATA_SECTION
const char g_lazy_message[4096] = "[enclave] lazy text/rodata/data touched; bss is not MUSE-hashed\n";

LAZY_DATA_SECTION
uint8_t val[4096] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
    0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f
};

__attribute__((aligned(4096)))
int g_sgx_muse_buf[16 * 4096];

SGX_CORE_SECTION
sgx_status_t ecall_main(void)
{
    printf("[enclave] ecall_main: entered\n");
    printf("[enclave] ecall_main: before addfunc lazy text\n");
    int c = addfunc(1, 2);
    printf("[enclave] ecall_main: after addfunc lazy text, c = %d\n", c);
    printf("[enclave] ecall_main: before policy byte\n");
    c += g_sgx_muse_inverse_policy;
    printf("[enclave] ecall_main: after policy byte, c = %d\n", c);
    printf("[enclave] ecall_main: before lazy data val loop\n");
    for (int i = 0; i < 4096; i++) {
        c += val[i];
    }
    printf("[enclave] ecall_main: after lazy data val loop, c = %d\n", c);
    printf("[enclave] ecall_main: before bss write\n");
    g_sgx_muse_buf[0] = c;
    printf("[enclave] ecall_main: after bss write\n");
    printf("[enclave] ecall_main: before lazy rodata print\n");
    printf("%s", g_lazy_message);
    printf("[enclave] ecall_main: after lazy rodata print\n");
    printf("[enclave] ecall_main: whitelist-only-loaded, c = %d\n", c);
    return SGX_SUCCESS;
}

SGX_CORE_SECTION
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
