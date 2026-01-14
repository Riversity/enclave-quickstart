SECTIONS
{
    .myj.core ALIGN(0x1000) :
    {
        __core_text_start = .;
        /* *(.text.do_ecall) */
        /* Example: a function by section */
        *trts_veh*.o(.text*)
        *trts_ecall*.o(.text*)
        /* Example: the whole exception handling object */
        __core_text_end = .;
    }
} INSERT BEFORE .text;

SECTIONS
{
    .myj.user ALIGN(0x1000) :
    {
        __user_text_start = .;
        Enclave/Enclave.o(.text*)
        Enclave/Enclave_t.o(.text*)
        __user_text_end = .;
    }
} INSERT BEFORE .text;

/* This script collects all user functions into .user section;
   collects necessary files for PF handling into .core;
   while leaving other lib functions from SDK in .text */
/* Usage: Add -Wl,-T,section.lds to the linking options */