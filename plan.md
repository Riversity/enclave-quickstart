## Plan

- 1. implement genhash
  - makefile add command, seg fault
    - sgx_status_t status = elf_parser->run_parser();
    - namespace? no need to dynamic cast
  - debug sign_tool
    - [validate_elf_header elfparser.cpp:115] Incorrect magic number
      - [run_parser elfparser.cpp:663] Header invalid
      - Line 220 INVALID_ENCLAVE_ERRORError happened while signing the enclave.
      - elf magic number should preserved (.core section)
        - validate_elf_header offset 0x0
        - validate segent (e_phoff)
        - get_bin_fmt elf_hdr->e_machine 
        - 

- 2. test genhash

- 3. try to figure out the interaction between code and pf_handler