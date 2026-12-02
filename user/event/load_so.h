typedef unsigned long uint64_t;

struct UnwindBuf {
    uint64_t abi;
    uint64_t regs[33];
    uint64_t size;
    uint64_t dyn_size;
};

const char* get_stack(char* dl_path, char* map_buffer, void* opt, void* unwind_buf, void* stack_buf);

/* StackPlzV2：带 pid 的版本，内部用 AndroidUnwinder + RemoteMaps + DexFiles，
 * 能解析 ART/Java 帧（jstack）。 */
const char* get_stackv2(char* dl_path, int pid, void* opt, void* unwind_buf, void* stack_buf);