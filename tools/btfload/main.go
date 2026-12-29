package main

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// Linux arm64 __NR_bpf = 280 (asm-generic/unistd.h)
const sysBPF = 280

// Linux 4.19 enum bpf_cmd: BPF_BTF_LOAD = 18
const bpfBTFLoad = 18

// union bpf_attr (BPF_BTF_LOAD anonymous struct), include/uapi/linux/bpf.h:635
type attrBTFLoad struct {
	BTF      uint64
	LogBuf   uint64
	BTFSize  uint32
	LogSize  uint32
	LogLevel uint32
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: btfload <detached.btf>")
		os.Exit(2)
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "read %q failed: %v\n", os.Args[1], err)
		os.Exit(1)
	}
	attr := attrBTFLoad{
		BTF:     uint64(uintptr(unsafe.Pointer(&data[0]))),
		BTFSize: uint32(len(data)),
	}
	fd, _, errno := syscall.Syscall(sysBPF, bpfBTFLoad,
		uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	if errno != 0 {
		fmt.Fprintf(os.Stderr, "BPF_BTF_LOAD failed: %v\n", errno)
		os.Exit(1)
	}
	fmt.Printf("BPF_BTF_LOAD ok: fd=%d size=%d\n", fd, len(data))
	_ = syscall.Close(int(fd))
}
