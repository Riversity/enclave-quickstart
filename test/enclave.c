#include "enclave_t.h"
#include "stdio.h"
#include "sgx_trts_exception.h"
#include "sgx_trts.h"
#include "sgx_mm.h"

#define NUM_PAGES 3
#define SGX_MUSE_SEC_NAME ".sgx_muse"
#define SGX_MUSE_SEC_SIZE 4096*NUM_PAGES

extern uint64_t g_enclave_base;
extern uint64_t g_enclave_size;
typedef int (*sgx_mm_pfhandler_t)(const sgx_pfinfo* pfinfo);
extern "C" bool sgx_mm_register_pfhandler(sgx_mm_pfhandler_t pfhandler);
extern "C" bool sgx_mm_unregister_pfhandler(sgx_mm_pfhandler_t pfhandler);
extern "C" int sgx_mm_enclave_pfhandler(const sgx_pfinfo* pfinfo);
extern sgx_mm_pfhandler_t g_mm_pfhandler;

uint8_t __attribute__((section(SGX_MUSE_SEC_NAME))) sgx_muse_sec_buf[SGX_MUSE_SEC_SIZE] __attribute__((aligned (4096))) = {};

int printf(const char *fmt, ...)
{
  char buf[BUFSIZ] = {'\0'};
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, BUFSIZ, fmt, ap);
  va_end(ap);
  ocall_print_string(buf);
  return 0;
}

int custom_exception_handler(const sgx_pfinfo* pfinfo)
{
  printf("enclave_base %x\n", reinterpret_cast<uint64_t>(g_enclave_base));
  printf("sgx_muse_sec_buf addr %x\n", reinterpret_cast<uint64_t>(sgx_muse_sec_buf));
  // Log exception details (be careful with I/O in ve_ve)
  printf("Exception occurred in enclave:\n");
  printf("  maddr   : 0x%x\n", pfinfo->maddr);
  printf("  pfec.p  : 0x%x\n", pfinfo->pfec.p);
  printf("  pfec.rw : 0x%x\n", pfinfo->pfec.rw);
  printf("  pfec.sgx: 0x%x\n", pfinfo->pfec.sgx);
  
  // printf("  Exception type: 0x%x\n", info->exception_type);
  // printf("  Exception vector: %d\n", info->exception_vector);
  // printf("  rax: 0x%lx\n", info->cpu_context.rax);
  // printf("  rbx: 0x%lx\n", info->cpu_context.rbx);
  // printf("  rcx: 0x%lx\n", info->cpu_context.rcx);
  // printf("  rdx: 0x%lx\n", info->cpu_context.rdx);
  
  // switch (info->exception_vector)
  // {
  //   case SGX_EXCEPTION_VECTOR_PF:
  //     printf("  Faulting address: 0x%lx\n", info->exinfo.faulting_address);
  //     printf("  Error code: 0x%lx\n", info->exinfo.error_code);
  //     // Return EXCEPTION_CONTINUE_SEARCH to stop the infinite fault loop when
  //     // we cannot fix the page (e.g., via EAUG). Returning EXCEPTION_CONTINUE_EXECUTION
  //     // without fixing the fault causes the same instruction to fault again indefinitely.
  //     return EXCEPTION_CONTINUE_SEARCH;
  //     break;
    
  //   default:
  //     return EXCEPTION_CONTINUE_SEARCH;
  // }

  // Handle specific exception types
  // switch(info->exception_type) {
  //   case SGX_EXCEPTION_HARDWARE:
  //     printf("Hardware exception detected\n");
  //     // For hardware exceptions, we typically want to abort
  //     return EXCEPTION_CONTINUE_SEARCH;
  //   case SGX_EXCEPTION_SOFTWARE:
  //     printf("Software exception detected\n");
  //     // Might attempt recovery for some software exceptions
  //     return EXCEPTION_CONTINUE_SEARCH;
  //   default:
  //     printf("Unknown exception type\n");
  //     return EXCEPTION_CONTINUE_SEARCH;
  // }
  return EXCEPTION_CONTINUE_SEARCH;
}

void register_exception_handler()
{
  sgx_mm_unregister_pfhandler(sgx_mm_enclave_pfhandler);
  bool ret = sgx_mm_register_pfhandler((sgx_mm_pfhandler_t) custom_exception_handler);

  if (ret == 0) {
  printf("Failed to register exception handler!\n");
  return;
  }

  printf("Exception handler registered successfully.\n");
  return;
}

int add (int a, int b)
{
	register_exception_handler();
  printf("0x%x\n", sgx_muse_sec_buf - 4096);
  *((int *) (sgx_muse_sec_buf - 4096)) = 0;
  return a + b;
}
