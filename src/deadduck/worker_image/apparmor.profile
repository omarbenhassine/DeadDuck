# Lets DeadDuck's worker containers start gVisor on systems that use AppArmor, such as Ubuntu.
#
# Docker's default profile forbids every mount, and Ubuntu 24.04 restricts programs without a
# profile from creating user namespaces. gVisor needs both to build its own sandbox. This profile
# is Docker's default plus those permissions. It applies only to containers that ask for it, so
# the system-wide protection stays on.
#
# Load it once:  sudo apparmor_parser --replace src/deadduck/worker_image/apparmor.profile
abi <abi/4.0>,
include <tunables/global>

profile deadduck-worker flags=(attach_disconnected,mediate_deleted) {
  include <abstractions/base>

  # Added for gVisor.
  userns,
  mount,
  pivot_root,

  # From Docker's default profile.
  network,
  capability,
  file,
  umount,
  signal (receive) peer=unconfined,
  signal (receive) peer=runc,
  signal (receive) peer=crun,
  signal (send, receive) peer=deadduck-worker,
  ptrace (trace, read, tracedby, readby) peer=deadduck-worker,

  # Docker also denies writes elsewhere in /proc. gVisor mounts a private folder over /proc/fs and
  # writes there, so this profile names the sensitive places instead.
  deny @{PROC}/* w,
  deny @{PROC}/sys/** w,
  deny @{PROC}/sysrq-trigger rwklx,
  deny @{PROC}/kcore rwklx,
  deny /sys/[^f]*/** wklx,
  deny /sys/f[^s]*/** wklx,
  deny /sys/fs/[^c]*/** wklx,
  deny /sys/fs/c[^g]*/** wklx,
  deny /sys/fs/cg[^r]*/** wklx,
  deny /sys/firmware/** rwklx,
  deny /sys/devices/virtual/powercap/** rwklx,
  deny /sys/kernel/security/** rwklx,
}
