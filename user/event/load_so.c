#include "load_so.h"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef const char* (*FPTR)(char*, void*, void*, void*);
FPTR fptr = NULL;
int has_dlopen = 0;

const char* get_stack(char* dl_path, char* map_buffer, void* opt, void* unwind_buf, void* stack_buf)
{
    // printf("[get_stack], has_dlopen:%d\n", has_dlopen);
    // fflush(stdout);
    if (has_dlopen == 1) {
        return (*fptr)(map_buffer, opt, unwind_buf, stack_buf);
    }
    
    void* handle;
    // char dl_path[] = "/data/local/tmp/preload_libs";

    char full_path[256];
    sprintf(full_path, "%s/%s", dl_path, "libbase.so");
    handle = dlopen(full_path, RTLD_NOW);
    // printf("enter, step:%d %s handle:%d\n", 0, full_path, handle==NULL);
    // fflush(stdout);

    sprintf(full_path, "%s/%s", dl_path, "liblzma.so");
    handle = dlopen(full_path, RTLD_NOW);
    // printf("enter, step:%d %s handle:%d\n", 0, full_path, handle==NULL);
    // fflush(stdout);

    sprintf(full_path, "%s/%s", dl_path, "libunwindstack.so");
    handle = dlopen(full_path, RTLD_NOW);
    // printf("enter, step:%d %s handle:%d\n", 1, full_path, handle==NULL);
    // fflush(stdout);

    sprintf(full_path, "%s/%s", dl_path, "libstackplz.so");
    handle = dlopen(full_path, RTLD_NOW);
    // printf("enter, step:%d %s handle:%d\n", 2, full_path, handle==NULL);
    // fflush(stdout);

    fptr = (FPTR)dlsym(handle, "StackPlz");
    // printf("enter, step:%d StackPlz fptr:%p\n", 2, &fptr);
    // fflush(stdout);

    if (has_dlopen == 0) {
        has_dlopen = 1;
    }

    return (*fptr)(map_buffer, opt, unwind_buf, stack_buf);
}

/* ---------------- StackPlzV2（jstack） ---------------- */
typedef const char* (*FPTR2)(int, void*, void*, void*);
FPTR2 fptr2 = NULL;

static void* stackplz_handle(char* dl_path)
{
    static void* cached = NULL;
    if (cached != NULL) {
        return cached;
    }
    char full_path[256];
    sprintf(full_path, "%s/%s", dl_path, "libbase.so");
    dlopen(full_path, RTLD_NOW);
    sprintf(full_path, "%s/%s", dl_path, "liblzma.so");
    dlopen(full_path, RTLD_NOW);
    sprintf(full_path, "%s/%s", dl_path, "libunwindstack.so");
    dlopen(full_path, RTLD_NOW);
    sprintf(full_path, "%s/%s", dl_path, "libstackplz.so");
    cached = dlopen(full_path, RTLD_NOW);
    return cached;
}

/* 运行期探测 libstackplz.so 的能力：旧库只有 StackPlz（UnwindOption 是
 * {reg_mask, show_pc}），新库还导出 StackPlzV2（UnwindOption 是
 * {abi, stack_size, dyn_size, reg_mask, show_pc}）。两者 ABI 不兼容，
 * 必须先探测再选调用方式，否则会出现 can't get sp reg value。 */
int lib_has_stackv2(char* dl_path)
{
    static int cached = -1;
    if (cached >= 0) {
        return cached;
    }
    void* handle = stackplz_handle(dl_path);
    cached = (handle != NULL && dlsym(handle, "StackPlzV2") != NULL) ? 1 : 0;
    return cached;
}

const char* get_stackv2(char* dl_path, int pid, void* opt, void* unwind_buf, void* stack_buf)
{
    if (fptr2 == NULL) {
        void* handle = stackplz_handle(dl_path);
        fptr2 = (FPTR2)dlsym(handle, "StackPlzV2");
        if (fptr2 == NULL) {
            char* empty_result = (char*)malloc(1);
            if (empty_result) {
                empty_result[0] = '\0';
            }
            return empty_result;
        }
    }
    return (*fptr2)(pid, opt, unwind_buf, stack_buf);
}

/* libstackplz 的 StackPlz/StackPlzV2 用 malloc 返回字符串（每次解栈一份），
 * Go 侧 C.GoString 拷贝后必须调用本函数释放，否则每事件泄漏数 KB（高负载 --stack RSS 持续上涨）。
 * 本函数与 libstackplz 同进程同 bionic libc 堆。 */
void stackplz_free(void* p)
{
    if (p != NULL) {
        free(p);
    }
}