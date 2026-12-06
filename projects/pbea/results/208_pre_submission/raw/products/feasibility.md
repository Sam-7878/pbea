# Product feasibility (Task 208 W05) — kernel and permission checks

Checked 2026-12-06T13:31:25+09:00 on 6.18.33.2-microsoft-standard-WSL2. Read-only checks; nothing installed in this step.

```
$ sudo -n true
sudo: interactive authentication is required
$ id -nG
sam adm cdrom sudo dip plugdev users ollaya docker
$ cat /proc/sys/kernel/unprivileged_bpf_disabled
2
$ zcat /proc/config.gz | grep (selected)
CONFIG_BPF=y
CONFIG_BPF_SYSCALL=y
CONFIG_BPF_JIT=y
CONFIG_BPF_LSM=y
CONFIG_KPROBES=y
CONFIG_HAVE_FUNCTION_ERROR_INJECTION=y
CONFIG_SECURITYFS=y
CONFIG_SECURITY_SELINUX=y
CONFIG_SECURITY_APPARMOR=y
CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,integrity,selinux,apparmor,tomoyo"
CONFIG_DEBUG_INFO_BTF=y
# CONFIG_FUNCTION_ERROR_INJECTION is not set
$ ls /sys/kernel/btf/vmlinux
/sys/kernel/btf/vmlinux
$ cat /sys/kernel/security/lsm
cat: /sys/kernel/security/lsm: No such file or directory
$ mount | grep -E 'securityfs|bpf on'
(none)
$ docker version (server)
29.9.3 kernel 6.18.33.2-microsoft-standard-WSL2
```

## Reading

- BPF, BPF JIT, kprobes, and BTF are available, so eBPF tracing (Falco modern eBPF driver, Tetragon kprobe/tracepoint sensors) can load in principle; this needs root or a privileged container (the user is in the docker group; sudo needs a password).
- `CONFIG_FUNCTION_ERROR_INJECTION` is not set (and no `CONFIG_BPF_KPROBE_OVERRIDE`), so Tetragon's `Override` action (change a syscall's return value) cannot work on this kernel; only `Sigkill` enforcement remains possible.
- `CONFIG_BPF_LSM=y` but `CONFIG_LSM` does not list `bpf` and securityfs is not mounted, so BPF-LSM policies (Tetragon LSM hooks, KubeArmor BPF-LSM) and AppArmor/SELinux enforcement are not active (207's reason holds for these).
- The product run itself (privileged containers) is done after the timing campaigns, so that eBPF probes do not disturb them.
