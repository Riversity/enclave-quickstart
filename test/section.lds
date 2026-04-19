SECTIONS
{
    .myj.user ALIGN(0x1000) :
    {
        __user_text_start = .;
        enclave.o(.text*)
        enclave_t.o(.text*)
        __user_text_end = .;
    }
} INSERT BEFORE .text;

/* This script collects all user functions into the custom section, while leaving lib functions from SDK in .text */
/* Usage: Add -Wl,-T,section.lds to the linking options */