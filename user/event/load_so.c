#include "load_so.h"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>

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

const char* get_stackv2(char* dl_path, int pid, void* opt, void* unwind_buf, void* stack_buf)
{
    if (fptr2 == NULL) {
        char full_path[256];
        void* handle;
        sprintf(full_path, "%s/%s", dl_path, "libbase.so");
        dlopen(full_path, RTLD_NOW);
        sprintf(full_path, "%s/%s", dl_path, "liblzma.so");
        dlopen(full_path, RTLD_NOW);
        sprintf(full_path, "%s/%s", dl_path, "libunwindstack.so");
        dlopen(full_path, RTLD_NOW);
        sprintf(full_path, "%s/%s", dl_path, "libstackplz.so");
        handle = dlopen(full_path, RTLD_NOW);
        fptr2 = (FPTR2)dlsym(handle, "StackPlzV2");
        if (fptr2 == NULL) {
            return "";
        }
    }
    return (*fptr2)(pid, opt, unwind_buf, stack_buf);
}