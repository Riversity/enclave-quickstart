make preparation
// changed .gitmodules

make sdk DEBUG=1 -j64
make sdk_install_pkg DEBUG=1 -j64

./sgx_linux_x64_sdk_2.27.100.1.bin
(Please input the directory which you want to install in : /data1/work/)

source /data1/work/sgxsdk/environment

// The output SDK is in ./linux/installer/common/sdk/output/package ?

sgx-gdb ./app

/opt/intel/sgxsdk/bin/sgx-gdb ./app

EAUG

用简单的minimal-sgx example当测试，https://github.com/wuyongzheng/minimal-sgx

enclave.config.xml中需要改

```XML
  <MiscSelect>1</MiscSelect>
  <MiscMask>0xFFFFFFFF</MiscMask>
```

Page Fault Handling in Intel SGX
Program faults such as division by zero, breakpoint instructions, undefined instructions, and floating point/SIMD exceptions are reported in the EXITINFO in the SSA.GPR area.
In SGX2, Page faults (#PF) and general-protection faults (#GP) may also be reported to an enclave by configuring MISCSELECT. (Details on MISCSELECT are provided in Section 38.7 of the Intel® 64 and IA-32 Architectures Software Developer’s Manual: Volume 3D.) When a #PF occurs, the page that the #PF occurred on is written to CR2 so that the OS can process it. The lower 12 bits are cleared so that it only points to the base of the 4kb page (the OS only needs the page in which the fault occurred). If MISCSELECT is configured to record #PF inside the enclave, then the #PF code and address will be recorded in the SSA EXITINFO structure.
In SGX2, the Enclave Dynamic Memory Management (EDMM) feature will give SGX support for adding pages to running enclaves and for changing enclave page attributes such as access permissions. Page Fault information within the EXITINFO structure of the SSA will help the enclave run-time respond to Page Faults.

gdb用法：b <funcname>; s; n; finish.
对于中途异常退出的enclave程序支持太差，只能先写一个能跑的流程再追踪。

vDSO需要注意，The EMM relies on vDSO interface to guarantee that fault handler is called on the same OS thread where fault happened.
This is due to the use of the global recursive mutex. If fault handler comes in from different thread while the mutex is held, it will deadlock.
Note a #PF could happen when more stack is needed inside EMM functions while the mutex is locked.
vDSO user handler should ensure it re-enters enclave with the original TCS and on the same OS thread.
To avoid potential deadlocks, no other mutex/lock should be used in this path from user handler to first phase exception handler inside enclave.

测试external/sgx-emm/api_tests发现SEGFAULT，原来没有vDSO，去除相关代码后发现>30线程就有很大概率死锁，符合其描述。

1/14
今日考查：
因为elfparser只支持以section为粒度的parse，想办法如何把需要的function塞进一处？

我们在生成enclave.so一步的link步骤下手。
利用 sgxsdk/lib64/libsgx_trts.a（`-Wl,--whole-archive -l$(Trts_Library_Name) -Wl,--no-whole-archive`真正被全部链接入的文件）dump出的信息，实则很多通过-ffunction-sections在section名保留了函数名，可以在lds中匹配。

另外，也可以通过 ar -x libsgx_trts.a 提取出的.o来筛选加入的函数。例如trts_veh.o，几乎都关于exception handling.

必须要保留的函数应该都在libsgx_trts.a中。之后再收集

readelf
objdump

使用linker script见section.lds。

另外.so中关于需要保留哪些section研究了一下。
注意到有些section中有关于符号位置、relocation等的信息，不能够在PF时加入，elf一读入就应该建立。
encryptip.cpp中static char const* const non_ip_sec_names[NUM_NON_IP_OR_DEBUG_SEC_NAMES]可以参考。

.interp
.dynamic
.dynsym
.dynstr
.gnu.hash
.hash
.rela.dyn
.rela.plt
/*
.rel.data
.rel.rodata
.rel.init
.rel.fini
.rel.dyn (这一系列都有.rel, .rela两种)
*/
.got
.plt
.plt.got
.pcltbl
.shstrtab

.note.sgxmeta

.sgx_core //(我们自定义的section)
.nipx

还可以用lds把这些放到一起去。目前估计这一系列仅仅10k左右，几个页大小。

ASLR
Enable:
echo 2 | sudo tee /proc/sys/kernel/randomize_va_space
Disable:
echo 0 | sudo tee /proc/sys/kernel/randomize_va_space

typedef int (*sgx_mm_pfhandler_t)(const sgx_pfinfo* pfinfo);
extern "C" bool sgx_mm_register_pfhandler(sgx_mm_pfhandler_t pfhandler);

就可以避免mangling然后成功使用内部函数声明。