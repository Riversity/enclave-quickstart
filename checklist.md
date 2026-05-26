Current commit: `fa35382ebf9b6c79e3e6f0196799e24972c4ffe1`

## 2026-05-26 inverse whitelist implementation log

- Added inverse whitelist-only-loaded policy using `.sgx_muse_policy`.
- Parser inverse mode now walks `PT_LOAD` program headers, subtracts whitelist/core ranges, and adds the remaining file-backed ranges with `add_muse_range`.
- `.bss` remains excluded because inverse ranges stop at `p_filesz`; pure `NOBITS` pages are not hashed or EACCEPTCOPY-loaded.
- Fixed lazy R-only/RX permission flow: loader gives lazy pages temporary writable PTEs, PF handler runs `EACCEPTCOPY`, then URTS finalizes PTE permissions (`RWX -> RX`, `RW -> R`).
- Created `SampleCode/SampleEnclaveInverse` from the SGX-style sample and tested lazy text, rodata, data, and non-hashed `.bss`.
- HW validation command used `SGX_MODE=HW MUSE_MODE=data` with local `sgxsdk`.
- Latest HW result: `ecall_main succeeds`, MUSE ranges `[0x3e000,0x42000)`, `[0x47000,0x48000)`, `[0x55000,0x56000)`, six hashed pages, no `0x1009`.

<!-- # Problem

work/newsdk/environment + sampleenclave data-only succeed,

enclave-quickstart/sgxsdk/environment + sampleenclave data-only create failed (sign process)

# Checklist

1. page-shift constant 12, 没问题

2. psw/urts/ 

parser
loader


3. sdk/signtool 没问题 -->

## problem & fix 

1. create failed: trts outdated

2. rva/offset aligned 1<<14, rva != offset

find load_segment and 

psw/urts/enclave.cpp:164 copies bytes for an enclave RVA range out of the
  mapped enclave ELF file, but correctly translates RVA to file offset using ELF
  PT_LOAD program headers.

  What it does:

  1. Starts at enclave_rva, wants to fill buffer with size bytes.
  2. For each chunk, computes:

  current_rva = enclave_rva + copied;

  3. Finds the PT_LOAD segment whose virtual address range contains that RVA:

  segment = find_load_segment_containing_rva(map, current_rva);

  4. Computes the RVA’s offset inside that segment:

  segment_delta = current_rva - segment->p_vaddr;

  5. Translates to real file offset:

  file_offset = segment->p_offset + segment_delta;

  That is the core fix. For your reproduced case:

  .sgx_muse_data RVA      = 0x40000
  PT_LOAD p_vaddr         = 0x40000
  PT_LOAD p_offset        = 0x3c000
  segment_delta           = 0
  correct file_offset     = 0x3c000

  Previously the code effectively used:

  file_offset = enclave_rva; // wrong when RVA != file offset

  So it read 0x40000 instead of 0x3c000.

  The function also handles two edge cases:

  - If the requested range crosses a PT_LOAD segment boundary, it copies one
    segment-sized chunk at a time.
  - If the RVA points into memory-backed but not file-backed part of a segment,
    where segment_delta >= p_filesz, it zero-fills the destination, matching
    normal ELF loader behavior for BSS-like regions.

  It returns true if the whole range was copied/zero-filled successfully;
  otherwise false, and the caller falls back to the old direct-offset behavior.
