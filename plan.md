# Plan

## 1. [DONE] implement genhash
  <!-- - makefile add GENHASH command, seg fault 
    - (due to misused dynamic_cast of parser ptr)
  - [validate_elf_header elfparser.cpp:115] Incorrect magic number 
    - (append file -> in&out mode)
  - hash calc but not written into file
    - number_of_entries correct in file
    - buf_offset not &, now work properly -->
  - [DONE] GENHASH sdk/sign_tool/SignTool/sign_tool.cpp:hash_muse_sections
  - [TODO] per 2^k pages hash, k input argument


## 2. [TODO] implement verification in sdk_sections
  - [DONE] addr: sgx_mage_sec_buf 

  - [DONE] API: sgx_hash_derive_page_va_hash 
  - [TODO] original page attr
    

## 3. [TODO] pf_handler
  - [DONE] basic flow: 
    - build_muse_pages: enclave_alloc
      - [TODO] attr
        - REG 0x200
        - R: 0x01 W: 0x02 X: 0x04 
    - Host-side
      - sgx_urts_vdso_handler psw/urts/linux/sig_handler.cpp
        - [TODO] load page data from enclave->get_write_buffer
    - Enclave-side  
      - [TODO] internal_handle_exception pf_handler
      - [TODO] customized_pfhandler
        - [TODO] get host-side buffer and copy
          - [DONE] CEnclave initialize buffer and map_handle
          - [TESTING] test buffer memcpy.
          - [TODO] sig_handler read content
        - [TODO] verify attributes? (during alloc)
        - [DONE] verify content
        - [DONE] issue eaccept

## Structure:

### 1. enclave-quickstart (git repo)

### 2. confidential-computing.sgx (local directory)

- [TODO] test sig_handler buffer passed to enclave side.
  - [DONE] initialization: [init_enclave.cpp] system_features_t enclave_ptr, enclave_ptr_size
  - [DONE] assignment: [sig_handler.cpp]
  - [TODO] host-side enclave_ptr -> 
  - [DONE] verification: [sgx_sections.cpp]



  <!-- - implement a basic example: trigger PF -> redirect to customized PF handler -> get HASH and verify -> load code

  - learn internal_handle_exception
    - Ref: https://deepwiki.com/intel/linux-sgx/3.1-exception-handling
    - register g_mm_handler in sgx_emm.c pf_handler
  - hack g_mm_handler and prioritize it as the first choice
    - do_eaccept and do_eaug is asm code atomically
  - how to get the content to verify when loading into the enclave?
    - aex -> aep -> kernel page fault handler, iret back to aep
      - In sig_handler()(kernel pf handler), it set rax=EENTER, and return to AEP. the siginfo addr stores the page fault address
    - a buffer called in shared space, verified later.
      - use ecall to transmit shared buffer ptr, when launching enclave
    - preserve the map_handle when loading the enclave.
      - urts_com.h mh = map_file(pfile, &file_size); pfile come from  -->

## Mark create_enclave
  - [DONE] 

## cmds

<!-- - first build sgxsdk in current directory
  - make sdk_install_pkg DEBUG=1 -j$(nproc) >build.log 2>&1
  - 进build.log 最后一行，将 sgxsdk 安装在当前文件夹下
- 编译整个sdk太慢，为修改减少时间直接编译对应的.a 或.so然后复制进sgxsdk的环境下
- rebuild psw/urts linux
  - cd /data1/cjh/enclave-quickstart/psw/urts/linux && make clean && make DEBUG=1 && cp ./libsgx_urts.so /data1/cjh/enclave-quickstart/sgxsdk/sdk_libs/libsgx_urts.so.2
- rerun app
  - source /data1/cjh/enclave-quickstart/sgxsdk/environment && cd /data1/tmpref/SampleEnclave && make clean && make DEBUG=1 && ./app >app.log 2>&1
- rebuild sdk/trts
  - cd /data1/cjh/enclave-quickstart/sdk/trts && make clean && make > trts.log && cp ../../build/linux/libsgx_trts.a $SGX_SDK/lib64/libsgx_trts.a
- check libsgx_urts.so
  - LD_DEBUG=libs ../SampleEnclave/app >lib.log 2>&1
  - ldd ./app -->