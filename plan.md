# Plan

## 1. implement genhash
  - makefile add GENHASH command, seg fault 
    - (due to misused dynamic_cast of parser ptr)
  - [validate_elf_header elfparser.cpp:115] Incorrect magic number 
    - (append file -> in&out mode)
  - hash calc but not written into file
    - number_of_entries correct in file
    - buf_offset not &, now work properly

## 2. try to figure out the interaction between code and pf_handler
  - implement a basic example: trigger PF -> redirect to customized PF handler -> get HASH and verify -> load code
