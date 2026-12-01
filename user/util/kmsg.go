package util

import (
    "fmt"
    "os"
)

// Kmsgf 把关键阶段写进内核日志。
// 设备硬挂死时磁盘日志可能来不及落盘（ext4 延迟分配连目录项都会丢），
// 但 dmesg 已经被另一侧（adb/USB 串口）实时读走，复位后仍然可查。
func Kmsgf(format string, args ...interface{}) {
    f, err := os.OpenFile("/dev/kmsg", os.O_WRONLY, 0)
    if err != nil {
        return
    }
    defer f.Close()
    _, _ = f.WriteString("stackplz: " + fmt.Sprintf(format, args...) + "\n")
}
