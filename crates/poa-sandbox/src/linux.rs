//! Linux runtime backend (Task 205 W05): Landlock for pathname and TCP-port
//! authority, seccomp-bpf for syscall classes whose pledge promise is absent.
//!
//! This is a mapping of the PBEA runtime plan, not an emulation of pledge(2).
//! Differences that matter for claims are listed in `LINUX_SEMANTIC_GAPS` and in
//! the Task 205 mapping table:
//! * seccomp here is a deny-list for modeled promise classes (inet, unix, exec,
//!   proc); syscalls outside those classes stay allowed, whereas pledge is an
//!   allow-list.
//! * Violations return EACCES (Landlock) or EPERM (seccomp); pledge aborts.
//! * Landlock network rules restrict TCP bind/connect by port only; the address
//!   part of an endpoint rule stays an application predicate. UDP is not covered
//!   by Landlock and is only removed when `inet` is absent.
//! * Restrictions apply to the calling thread and its future children; the
//!   worker installs them while single-threaded.
use poa_protocol::{EffectivePolicy, NetworkPolicy, OsBackend, ProcessConstraints};
use serde::Serialize;

use crate::mapper::{normalized_unveil, pledge_string};
use crate::{EnforcementError, ProcessConstraintBackend};

pub const LINUX_BACKEND_ID: &str = "linux-landlock-v5-seccomp-v1";

pub const LINUX_SEMANTIC_GAPS: &[&str] = &[
    "seccomp deny-list covers only promise classes inet, unix, exec, proc(fork/vfork); other syscalls remain allowed",
    "proc mapping does not filter clone/clone3",
    "violation returns errno (EACCES/EPERM) instead of pledge SIGABRT",
    "Landlock TCP rules are port-only; endpoint address remains an application check",
    "UDP and raw sockets are not covered by Landlock; only removed when inet is absent",
    "restrictions are per-thread at installation; worker installs them single-threaded",
];

/// Promises the Linux mapping understands. Others are accepted for OpenBSD
/// compatibility but recorded as `unmapped` in the plan.
const MODELED_PROMISES: &[&str] = &[
    "stdio", "rpath", "wpath", "cpath", "inet", "unix", "exec", "proc",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LandlockPathRule {
    pub path: String,
    pub access: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinuxPlan {
    pub backend: &'static str,
    pub landlock_abi: u8,
    pub fs_rules: Vec<LandlockPathRule>,
    pub tcp_connect_ports: Vec<u16>,
    pub tcp_bind_ports: Vec<u16>,
    pub seccomp_denied: Vec<&'static str>,
    pub unmapped_promises: Vec<String>,
}

fn fs_access_names(permissions: &str, promises: &[String]) -> Vec<&'static str> {
    let has = |p: &str| promises.iter().any(|x| x == p);
    let mut out = Vec::new();
    if permissions.contains('r') && has("rpath") {
        out.extend(["read_file", "read_dir"]);
    }
    if permissions.contains('w') && has("wpath") {
        out.extend(["write_file", "truncate", "ioctl_dev"]);
    }
    if permissions.contains('x') && has("exec") {
        out.push("execute");
    }
    if permissions.contains('c') && has("cpath") {
        out.extend([
            "make_char",
            "make_dir",
            "make_reg",
            "make_sock",
            "make_fifo",
            "make_block",
            "make_sym",
            "remove_dir",
            "remove_file",
            "refer",
        ]);
    }
    out
}

fn tcp_ports(rules: &[poa_protocol::EndpointRule]) -> Vec<u16> {
    let mut ports: Vec<u16> = rules
        .iter()
        .filter(|r| r.protocol == "tcp")
        .map(|r| r.port)
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// Deterministic description of the calls this backend will make. Its
/// canonical hash is the Linux runtime plan ID.
pub fn linux_plan(
    constraints: &ProcessConstraints,
    network: Option<&NetworkPolicy>,
) -> Result<LinuxPlan, EnforcementError> {
    let promises: Vec<String> = pledge_string(constraints)?
        .split(' ')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let has = |p: &str| promises.iter().any(|x| x == p);
    let fs_rules = normalized_unveil(constraints)?
        .into_iter()
        .map(|u| LandlockPathRule {
            access: fs_access_names(&u.permissions, &promises),
            path: u.path,
        })
        .collect();
    let (tcp_connect_ports, tcp_bind_ports) = match network {
        Some(n) => (tcp_ports(&n.outbound), tcp_ports(&n.inbound)),
        None => (Vec::new(), Vec::new()),
    };
    let mut seccomp_denied = Vec::new();
    if !has("inet") {
        seccomp_denied.extend(["socket(AF_INET)", "socket(AF_INET6)"]);
    }
    if !has("unix") {
        seccomp_denied.push("socket(AF_UNIX)");
    }
    if !has("exec") {
        seccomp_denied.extend(["execve", "execveat"]);
    }
    if !has("proc") {
        seccomp_denied.extend(["fork", "vfork"]);
    }
    Ok(LinuxPlan {
        backend: LINUX_BACKEND_ID,
        landlock_abi: 5,
        fs_rules,
        tcp_connect_ports,
        tcp_bind_ports,
        seccomp_denied,
        unmapped_promises: promises
            .iter()
            .filter(|p| !MODELED_PROMISES.contains(&p.as_str()))
            .cloned()
            .collect(),
    })
}

#[derive(Debug, Default)]
pub struct LinuxBackend;

impl LinuxBackend {
    /// Kernel Landlock ABI version, or an error if Landlock is unavailable.
    #[cfg(target_os = "linux")]
    pub fn kernel_landlock_abi() -> Result<i64, EnforcementError> {
        // landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)
        let r = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<u8>(),
                0usize,
                1u32,
            )
        };
        if r < 0 {
            Err(EnforcementError::Unsupported(format!(
                "Landlock unavailable: errno={}",
                std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
            )))
        } else {
            Ok(r)
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn kernel_landlock_abi() -> Result<i64, EnforcementError> {
        Err(EnforcementError::Unsupported(
            "Landlock is Linux-only".into(),
        ))
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use landlock::{
        ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, NetPort, PathBeneath,
        PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
    };
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, TargetArch,
    };
    use std::collections::BTreeMap;

    const TARGET: ABI = ABI::V5;

    fn access_flag(name: &str) -> AccessFs {
        match name {
            "read_file" => AccessFs::ReadFile,
            "read_dir" => AccessFs::ReadDir,
            "write_file" => AccessFs::WriteFile,
            "truncate" => AccessFs::Truncate,
            "ioctl_dev" => AccessFs::IoctlDev,
            "execute" => AccessFs::Execute,
            "make_char" => AccessFs::MakeChar,
            "make_dir" => AccessFs::MakeDir,
            "make_reg" => AccessFs::MakeReg,
            "make_sock" => AccessFs::MakeSock,
            "make_fifo" => AccessFs::MakeFifo,
            "make_block" => AccessFs::MakeBlock,
            "make_sym" => AccessFs::MakeSym,
            "remove_dir" => AccessFs::RemoveDir,
            "remove_file" => AccessFs::RemoveFile,
            "refer" => AccessFs::Refer,
            other => unreachable!("unknown access {other}"),
        }
    }

    fn ll_err(e: impl std::fmt::Display) -> EnforcementError {
        EnforcementError::Resource(format!("landlock: {e}"))
    }

    pub fn apply_fs(plan: &LinuxPlan) -> Result<(), EnforcementError> {
        let mut created = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(TARGET))
            .map_err(ll_err)?
            .create()
            .map_err(ll_err)?;
        for rule in &plan.fs_rules {
            let mut access: BitFlags<AccessFs> = BitFlags::EMPTY;
            for name in &rule.access {
                access |= access_flag(name);
            }
            if std::fs::metadata(&rule.path)
                .map(|m| !m.is_dir())
                .unwrap_or(false)
            {
                access &= AccessFs::from_file(TARGET);
            }
            if access.is_empty() {
                continue;
            }
            let fd = PathFd::new(&rule.path).map_err(ll_err)?;
            created = created
                .add_rule(PathBeneath::new(fd, access))
                .map_err(ll_err)?;
        }
        let status = created.restrict_self().map_err(ll_err)?;
        if status.ruleset != RulesetStatus::FullyEnforced {
            return Err(ll_err(format!(
                "ruleset not fully enforced: {:?}",
                status.ruleset
            )));
        }
        Ok(())
    }

    pub fn apply_net(plan: &LinuxPlan) -> Result<(), EnforcementError> {
        let mut created = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessNet::from_all(TARGET))
            .map_err(ll_err)?
            .create()
            .map_err(ll_err)?;
        for port in &plan.tcp_connect_ports {
            created = created
                .add_rule(NetPort::new(*port, AccessNet::ConnectTcp))
                .map_err(ll_err)?;
        }
        for port in &plan.tcp_bind_ports {
            created = created
                .add_rule(NetPort::new(*port, AccessNet::BindTcp))
                .map_err(ll_err)?;
        }
        let status = created.restrict_self().map_err(ll_err)?;
        if status.ruleset != RulesetStatus::FullyEnforced {
            return Err(ll_err(format!(
                "net ruleset not fully enforced: {:?}",
                status.ruleset
            )));
        }
        Ok(())
    }

    fn sc_err(e: impl std::fmt::Display) -> EnforcementError {
        EnforcementError::Resource(format!("seccomp: {e}"))
    }

    pub fn apply_seccomp(plan: &LinuxPlan) -> Result<(), EnforcementError> {
        let arch = TargetArch::try_from(std::env::consts::ARCH).map_err(sc_err)?;
        let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
        let domain = |d: i32| -> Result<SeccompRule, EnforcementError> {
            SeccompRule::new(vec![
                SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, d as u64)
                    .map_err(sc_err)?,
            ])
            .map_err(sc_err)
        };
        let mut socket_rules = Vec::new();
        for item in &plan.seccomp_denied {
            match *item {
                "socket(AF_INET)" => socket_rules.push(domain(libc::AF_INET)?),
                "socket(AF_INET6)" => socket_rules.push(domain(libc::AF_INET6)?),
                "socket(AF_UNIX)" => socket_rules.push(domain(libc::AF_UNIX)?),
                "execve" => {
                    rules.insert(libc::SYS_execve, vec![]);
                }
                "execveat" => {
                    rules.insert(libc::SYS_execveat, vec![]);
                }
                #[cfg(target_arch = "x86_64")]
                "fork" => {
                    rules.insert(libc::SYS_fork, vec![]);
                }
                #[cfg(target_arch = "x86_64")]
                "vfork" => {
                    rules.insert(libc::SYS_vfork, vec![]);
                }
                _ => {}
            }
        }
        if !socket_rules.is_empty() {
            rules.insert(libc::SYS_socket, socket_rules);
        }
        if rules.is_empty() {
            return Ok(());
        }
        let filter = SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::Errno(libc::EPERM as u32),
            arch,
        )
        .map_err(sc_err)?;
        let program: BpfProgram = filter.try_into().map_err(sc_err)?;
        seccompiler::apply_filter_all_threads(&program).map_err(sc_err)
    }
}

impl ProcessConstraintBackend for LinuxBackend {
    fn name(&self) -> &'static str {
        LINUX_BACKEND_ID
    }

    fn validate_policy(&self, policy: &EffectivePolicy) -> Result<(), EnforcementError> {
        if !matches!(policy.process_constraints.os_backend, OsBackend::Linux) {
            return Err(EnforcementError::InvalidPolicy(
                "Linux backend requires os_backend=linux".into(),
            ));
        }
        if !policy.process_constraints.lock_after_initialization {
            return Err(EnforcementError::InvalidPolicy(
                "restriction lock is mandatory".into(),
            ));
        }
        linux_plan(&policy.process_constraints, policy.network_policy.as_ref())?;
        let abi = Self::kernel_landlock_abi()?;
        if abi < 5 {
            return Err(EnforcementError::Unsupported(format!(
                "Landlock ABI {abi} < 5 (filesystem + TCP + ioctl rights required)"
            )));
        }
        Ok(())
    }

    fn prepare_resources(&self, policy: &EffectivePolicy) -> Result<(), EnforcementError> {
        for item in normalized_unveil(&policy.process_constraints)? {
            std::fs::metadata(&item.path).map_err(|error| {
                EnforcementError::Resource(format!(
                    "required path {} is unavailable: {error}",
                    item.path
                ))
            })?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn apply_filesystem_constraints(
        &self,
        policy: &ProcessConstraints,
    ) -> Result<(), EnforcementError> {
        imp::apply_fs(&linux_plan(policy, None)?)
    }

    #[cfg(not(target_os = "linux"))]
    fn apply_filesystem_constraints(&self, _: &ProcessConstraints) -> Result<(), EnforcementError> {
        Err(EnforcementError::Unsupported(
            "Landlock is Linux-only".into(),
        ))
    }

    #[cfg(target_os = "linux")]
    fn apply_network_constraints(
        &self,
        policy: &ProcessConstraints,
        network: Option<&NetworkPolicy>,
    ) -> Result<bool, EnforcementError> {
        imp::apply_net(&linux_plan(policy, network)?)?;
        Ok(true)
    }

    #[cfg(target_os = "linux")]
    fn apply_process_constraints(
        &self,
        policy: &ProcessConstraints,
    ) -> Result<(), EnforcementError> {
        imp::apply_seccomp(&linux_plan(policy, None)?)
    }

    #[cfg(not(target_os = "linux"))]
    fn apply_process_constraints(&self, _: &ProcessConstraints) -> Result<(), EnforcementError> {
        Err(EnforcementError::Unsupported(
            "seccomp is Linux-only".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use poa_protocol::{EndpointRule, UnveilPath};

    fn constraints(promises: &[&str]) -> ProcessConstraints {
        ProcessConstraints {
            os_backend: OsBackend::Linux,
            pledge_promises: promises.iter().map(|s| s.to_string()).collect(),
            unveil_paths: vec![
                UnveilPath {
                    path: "/tmp/a".into(),
                    permissions: "rwc".into(),
                },
                UnveilPath {
                    path: "/tmp/b".into(),
                    permissions: "rx".into(),
                },
            ],
            lock_after_initialization: true,
        }
    }

    #[test]
    fn plan_intersects_unveil_rights_with_promises() {
        let plan = linux_plan(&constraints(&["stdio", "rpath"]), None).unwrap();
        assert_eq!(plan.fs_rules[0].access, vec!["read_file", "read_dir"]);
        assert_eq!(plan.fs_rules[1].access, vec!["read_file", "read_dir"]);
        assert!(plan.seccomp_denied.contains(&"socket(AF_INET)"));
        assert!(plan.seccomp_denied.contains(&"execve"));
    }

    #[test]
    fn plan_network_ports_are_tcp_only_and_sorted() {
        let net = NetworkPolicy {
            inbound: vec![EndpointRule {
                protocol: "tcp".into(),
                address: "127.0.0.1".into(),
                port: 9000,
            }],
            outbound: vec![
                EndpointRule {
                    protocol: "tcp".into(),
                    address: "127.0.0.1".into(),
                    port: 7902,
                },
                EndpointRule {
                    protocol: "udp".into(),
                    address: "127.0.0.1".into(),
                    port: 53,
                },
                EndpointRule {
                    protocol: "tcp".into(),
                    address: "10.0.0.1".into(),
                    port: 7901,
                },
            ],
            dns_enabled: false,
        };
        let plan = linux_plan(&constraints(&["stdio", "inet"]), Some(&net)).unwrap();
        assert_eq!(plan.tcp_connect_ports, vec![7901, 7902]);
        assert_eq!(plan.tcp_bind_ports, vec![9000]);
        assert!(
            !plan
                .seccomp_denied
                .iter()
                .any(|s| s.starts_with("socket(AF_INET"))
        );
    }

    #[test]
    fn unmapped_promises_are_recorded() {
        let plan = linux_plan(&constraints(&["stdio", "tty", "fattr"]), None).unwrap();
        assert_eq!(plan.unmapped_promises, vec!["fattr", "tty"]);
    }
}
