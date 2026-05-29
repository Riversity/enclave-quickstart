SECTIONS
{
    .sgx_core_text ALIGN(0x1000):
    {
        *(.sgx_core*)
        *(.nipx*)
        *(EXCLUDE_FILE(Enclave/sqlite3.o *sqlite3.o) .text)
        *(EXCLUDE_FILE(Enclave/sqlite3.o *sqlite3.o) .text.*)
    }

    .sgx_muse_policy ALIGN(0x1000):
    {
        BYTE(1)
    }
} INSERT BEFORE .text;

SECTIONS
{
    .sgx_core_rodata ALIGN(0x1000):
    {
        *(.niprod*)
        *(EXCLUDE_FILE(Enclave/sqlite3.o *sqlite3.o) .rodata)
        *(EXCLUDE_FILE(Enclave/sqlite3.o *sqlite3.o) .rodata.*)
        *(EXCLUDE_FILE(Enclave/sqlite3.o *sqlite3.o) .srodata)
        *(EXCLUDE_FILE(Enclave/sqlite3.o *sqlite3.o) .srodata.*)
        *(.eh_frame_hdr)
        *(.eh_frame)
        *(.gcc_except_table)
    }
} INSERT BEFORE .rodata;

SECTIONS
{
    .sgx_core_data ALIGN(0x1000):
    {
        *(.nipd*)
    }
} INSERT AFTER .data;

SECTIONS
{
    .sgx_hash ALIGN(0x1000):
    {
        KEEP(*(.sgx_hash))
    }
} INSERT AFTER .bss;
