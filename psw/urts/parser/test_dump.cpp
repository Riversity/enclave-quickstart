#include "elfparser.h"
#include "se_trace.h"
#include <iostream>
#include <vector>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdarg.h>
#include <stdio.h>

// Mocking trace requirements
extern "C" {
    void se_trace_internal(int level, const char* fmt, ...) {
        // va_list args;
        // va_start(args, fmt);
        // vprintf(fmt, args);
        // va_end(args);
    }
    
    void sgx_proc_log_report(int level, const char* format, ...) {
    }

    int is_se_supported() {
        return 0;
    }
}
const char* layout_id_str[256] = { "stub" };

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "Usage: " << argv[0] << " <enclave.so>" << std::endl;
        return 1;
    }

    const char* filename = argv[1];
    int fd = open(filename, O_RDONLY);
    if (fd < 0) {
        perror("open");
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) < 0) {
        perror("fstat");
        close(fd);
        return 1;
    }

    void* map = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (map == MAP_FAILED) {
        perror("mmap");
        close(fd);
        return 1;
    }

    ElfParser parser(static_cast<const uint8_t*>(map), st.st_size);
    
    std::vector<std::pair<uint64_t, uint64_t>> ranges;
    parser.build_validate_ranges(ranges);

    std::cout << "Validate ranges for " << filename << ":" << std::endl;
    for (const auto& p : ranges) {
        std::cout << "Start: 0x" << std::hex << p.first << ", End: 0x" << p.second << std::dec << std::endl;
    }

    munmap(map, st.st_size);
    close(fd);
    return 0;
}
