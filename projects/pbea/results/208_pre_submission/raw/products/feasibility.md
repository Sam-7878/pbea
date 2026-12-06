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

## Product runs (2026-12-06, after the timing campaigns)

Images (official registries; Falco: Apache-2.0, Tetragon: Apache-2.0):
- Falco: `sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e falcosecurity/falco@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e 2026-10-29T17:09:24.888528648Z`
- Tetragon: `quay.io/cilium/tetragon@sha256:5ed9088a1582131d71b06c98e0d549a37a71ae63ab13aabefc7a47553c822a9d 2026-10-30T15:19:22.181976588Z`
- Trigger container: `alpine@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc`

| Tool | Command (abridged) | Result |
| --- | --- | --- |
| Falco 0.45.2, modern eBPF | `docker run --privileged ... falcosecurity/falco falco -o engine.kind=modern_ebpf` (60 s) | probe opened on 6.18.33.2-microsoft-standard-WSL2; 0 dropped events (`falco_run.log`) |
| Falco detection | same, while `docker run alpine cat /etc/shadow` | default rule "Read sensitive file untrusted" fired once (`falco_run2.log`) |
| Tetragon v1.8.0, kprobe + Sigkill | `docker run --pid=host --privileged -v /sys/kernel/btf/vmlinux:... tetragon --tracing-policy-dir` with `tetragon_policy.yaml` (kprobe on `security_file_open`, Sigkill when the file is `/tmp/pbea208-tetragon-probe`) | policy loaded; `cat` of that file killed (exit 137), control file unaffected (`tetragon_probe_result.txt`, `tetragon_run.log`). Tetragon reports `override_return: false`, `lsm: false` |

## Conclusion

Detection (Falco) and kill-based enforcement (Tetragon Sigkill) run on this WSL2 kernel; return-value override and BPF-LSM do not (kernel configuration). Running the scenarios with a separately managed eBPF policy (W05.3) needs its own frozen specification (which policy version the eBPF layer holds in each scenario, and how a kill is counted against SF/AF). That campaign is left as the next W05 step (target 2027-01-16 in the work order); until it runs, the K5 cells of Table 10 stay "by construction", now with the reason narrowed: the mechanism runs here, but it was not configured as a separately managed policy layer in this study.
