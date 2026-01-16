# Procedures

- Make preparation
  - /* (changed .gitmodules) */

- Parser
  - ./psw/urts/parser/elfparser
  - /* add m_core_section, m_hash_section. */

- Loader
  - build_sections: (normal path) 
  - example: (build_mage_sections) first skip, then build
  - build_core_sections and build_hash_sections: same way, not skip
  - TODO: the rest muse sections not adding, invoking load_enclave error?
- Sign_tool 
  - cmd (GENHASH) 
    - build the per-page hash value, write to copied output file
    - TODO: update Makefile, test GENHASH
- Source Code Changes
  - 1. /psw/urts/linux/enter_enclave.S /* .section .sgx_core */
  - 2. reserved muse_sections per page hash /* .section .sgx_hash*/ (continuous last section, like mage) 
    
  
- make sdk
  - make sdk_install_pkg
  - install in /data1/cjh
  - source /data1/cjh/sgxsdk/environment


## Current work

cjh: 
  - how to find section by name
    parser elfparser.cpp build_muse_section get_section_by_name get_section filter compare

  - build_pages: only add
  - how to sign codes

  mage: sign_tool/SignTool/sign_tool.cpp measure_enclave, measure the whole, but we want to sign codes with specified sections.

这几天在想hash_section的实现有几个问题：
1. 老师mage里的sign_tool是直接调用measure_enclave生成MRENCLAVE，如果只想生成哈希或者MAC，是不是调用crypto的API就行？
2. muse_section 在 build_pages 可以



## Problems



- page_fault_handler

  - reading [sgx_aex_flow](https://notes.sjtu.edu.cn/-CTJLy9kS3iQaPeIYXLaUw) section AEX 

  - where? 

- tests:

  - muse_sections:  all except core and 
  - hash_section
  - enclave sign INVALID_ENCLAVE_ERROR error 
    line 333, load_enclave -> build_image -> build_hash_pages

    hash section 
      - 怎样只节选一部分？ 模仿measure_enclave
        - 访问Parser的信息，按需执行hash

    
      

## useful cmd

find ./external -name '*.sh' -print0 | xargs -0 chmod +x







