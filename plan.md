## Plan

- 1. implement genhash
  - makefile add command, seg fault (due to misused dynamic_cast of parser ptr)
  - [validate_elf_header elfparser.cpp:115] Incorrect magic number
    - add m_valid_range for prg_hdr...
    - the merging is unavailable, and bss filled regions should be preserved.
    - no need to keep those section info, we just need the addr range! still easy for debug

- 2. test genhash

- 3. try to figure out the interaction between code and pf_handler
  - implement a basic example: trigger PF -> redirect to customized PF handler -> get HASH and verify -> load code
