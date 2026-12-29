# Mystic-Kernel-BTF

面向 [scllqk/Mystic-Kernel](https://github.com/scllqk/Mystic-Kernel)（OnePlus 8T / kebab，Linux 4.19.325）的 **detached external BTF** 构建仓库。

不刷 boot、不改设备内核镜像：用与内核构建完全一致的工具链和 config 编出带 DWARF 的 `vmlinux`，再由 `pahole --btf_encode_detached` 导出独立 `.btf`，供 eBPF 加载器在用户态做 CO-RE 重定位。

## 能力边界

| 能力 | 支持 |
|---|---|
| 用户态 CO-RE 重定位（libbpf `btf_custom_path` / cilium-ebpf `KernelTypes`） | ✅ |
| BTF-defined maps（`.maps` / `.rodata`） | ✅ |
| `BPF_BTF_LOAD`（受 16MB 与 `BTF_KIND_MAX=15` 限制） | ✅ |
| `/sys/kernel/btf/vmlinux`、`tp_btf`、`fentry`/`fexit`、kfunc、struct_ops、`PTR_TO_BTF_ID` | ❌（需内嵌 `CONFIG_DEBUG_INFO_BTF=y` + `resolve_btfids`） |

内嵌 BTF 在该机既往实测会因高通 ABL 的解压后 Image 尺寸窗口导致卡 logo / 9008，已回退，故本仓库只做 detached BTF。

## 构建

GitHub Actions（不本地编译）：`.github/workflows/build-detached-btf.yml`

```bash
gh workflow run build-detached-btf.yml -R scllqk/Mystic-Kernel-BTF
```

可选输入（均有默认值）：

| 输入 | 默认 | 说明 |
|---|---|---|
| `kernel_repo` | `scllqk/Mystic-Kernel` | 内核源码仓库 |
| `kernel_ref` | `main` | `kernel_repo` 的 ref |
| `target_rom` | `oos` | `oos` / `cos` / `aosp` |
| `expected_release` | `4.19.325-perf-kebab-scllqk` | 目标 `kernelrelease`（不含末尾 `+`） |

生成匹配当前设备（如 `4.19.325-perf-Mystic-Kona-myzanori-OOS-v1.0.65.7+`）的 BTF：

```bash
gh workflow run build-detached-btf.yml -R scllqk/Mystic-Kernel-BTF \
  -f kernel_repo=myzanori/Mystic-Kernel \
  -f kernel_ref=mystic-v1.0.65.7 \
  -f expected_release=4.19.325-perf-Mystic-Kona-myzanori-OOS-v1.0.65.7
```

产物 `detached-btf-419` 包含：

- `kebab-419-detached.btf` — raw detached BTF
- `vmlinux.h` — `bpftool btf dump ... format c` 生成的头文件
- `SHA256SUMS` — `.btf` 与 `vmlinux.h` 的校验和
- `kernel.config` — 构建时的 `.config`
- `kernelrelease.txt` / `build-info.txt` — 内核版本、源码 SHA、pahole 版本、BTF 大小与类型数

## 门禁

1. `kernelrelease` 必须与 `expected_release` 一致（保证 BTF 与运行内核 1:1 对应）
2. `CONFIG_DEBUG_INFO=y` 且 `CONFIG_DEBUG_INFO_BTF` 未开
3. `vmlinux` 含 `.debug_info`
4. pahole ≥1.24 时自动加 `--skip_encoding_btf_enum64 --skip_encoding_btf_decl_tag --skip_encoding_btf_type_tag`（4.19 `BTF_KIND_MAX=15`）
5. `.btf` ≤ 16MB（`BTF_MAX_SIZE`），raw dump 不含 `ENUM64`/`DECL_TAG`/`TYPE_TAG`，含 `struct task_struct`

## 使用

```sh
# 用户态 CO-RE（libbpf C）
LIBBPF_OPTS(bpf_object_open_opts, opts, .btf_custom_path = "/data/local/tmp/kebab-419-detached.btf");
obj = bpf_object__open_file("prog.o", &opts);

# Go (cilium/ebpf)
spec, _ := btf.LoadSpec("/data/local/tmp/kebab-419-detached.btf")
opts := ebpf.CollectionOptions{Programs: ebpf.ProgramOptions{KernelTypes: spec}}

# 按具体 BPF 对象裁剪（几 KB，便于内嵌）
bpftool gen min_core_btf kebab-419-detached.btf min.btf prog.o

# bpftrace 0.25+ 读取 tracepoint args
BPFTRACE_BTF=/data/local/tmp/kebab-419-detached.btf bpftrace ...
```

**一致性硬约束**：BTF 与内核构建 1:1 绑定。设备 `uname -r` 去掉末尾 `+` 必须等于 `kernelrelease.txt`，否则 CO-RE 偏移会错。
