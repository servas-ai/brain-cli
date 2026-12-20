package sandbox

import (
	"fmt"
	"os"
	"syscall"

	"github.com/elastic/go-seccomp-bpf"
	"github.com/landlock-lsm/go-landlock/landlock"
	"golang.org/x/sys/unix"
)

// LandlockABI returns the kernel's Landlock ABI version, 0 if unsupported.
func LandlockABI() int {
	v, _, errno := syscall.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, 1 /* LANDLOCK_CREATE_RULESET_VERSION */)
	if errno != 0 {
		return 0
	}
	return int(v)
}

// ChildExec is the body of `brain-sandbox exec`: lock this process down,
// then replace it with /bin/sh -c command. It only returns on error.
func ChildExec(root, tmp, command string) error {
	// Own session/process group (the parent also asks for Setsid; harmless if already leader).
	_, _ = unix.Setsid()

	if err := setRlimits(); err != nil {
		return fmt.Errorf("rlimits: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	if LandlockABI() > 0 {
		if err := applyLandlock(root, tmp); err != nil {
			return fmt.Errorf("landlock: %w", err)
		}
	} else {
		fmt.Fprintln(os.Stderr, "brain-sandbox: landlock unavailable, running without filesystem confinement")
	}
	if err := applySeccomp(); err != nil {
		return fmt.Errorf("seccomp: %w", err)
	}
	if err := os.Chdir(root); err != nil {
		return err
	}
	env := []string{"PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8", "HOME=/tmp", "TMPDIR=" + tmp}
	// Rlimits that Go's runtime may trip over are set last, right before exec.
	if err := setLateRlimits(); err != nil {
		return fmt.Errorf("rlimits: %w", err)
	}
	return syscall.Exec("/bin/sh", []string{"sh", "-c", command}, env)
}

func setRlimits() error {
	for _, l := range []struct {
		res int
		val uint64
	}{
		{unix.RLIMIT_CORE, 0},
		{unix.RLIMIT_CPU, 20},
		{unix.RLIMIT_NOFILE, 256},
		{unix.RLIMIT_FSIZE, 8 << 20},
		{unix.RLIMIT_NPROC, 512},
	} {
		if err := unix.Setrlimit(l.res, &unix.Rlimit{Cur: l.val, Max: l.val}); err != nil {
			return err
		}
	}
	return nil
}

func setLateRlimits() error {
	const gib = 1 << 30
	return unix.Setrlimit(unix.RLIMIT_AS, &unix.Rlimit{Cur: gib, Max: gib})
}

func applyLandlock(root, tmp string) error {
	ro := landlock.RODirs(root, "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32",
		"/etc/alternatives", "/etc/terminfo", "/usr/local").IgnoreIfMissing()
	roFiles := landlock.ROFiles(
		"/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.preload", "/etc/passwd", "/etc/group",
		"/etc/nsswitch.conf", "/etc/localtime", "/etc/mime.types", "/etc/environment", "/etc/locale.alias",
	).IgnoreIfMissing()
	roEtc := landlock.RODirs("/etc/ld.so.conf.d").IgnoreIfMissing()
	rw := landlock.RWDirs(tmp)
	devs := landlock.RWFiles("/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty").IgnoreIfMissing()
	// BestEffort: use what this kernel offers (ABI v1..v6+).
	return landlock.V5.BestEffort().RestrictPaths(ro, roFiles, roEtc, rw, devs)
}

func applySeccomp() error {
	if !seccomp.Supported() {
		fmt.Fprintln(os.Stderr, "brain-sandbox: seccomp unavailable")
		return nil
	}
	deny := []string{
		"socket", "socketpair", "connect", "bind", "listen", "accept", "accept4",
		"sendto", "sendmsg", "sendmmsg", "recvfrom", "recvmsg", "recvmmsg",
		"ptrace", "process_vm_readv", "process_vm_writev", "pidfd_getfd",
		"mount", "umount2", "move_mount", "open_tree", "fsopen", "fsmount", "fsconfig", "fspick", "pivot_root", "chroot",
		"unshare", "setns", "setsid", "setpgid",
		"keyctl", "add_key", "request_key",
		"bpf", "perf_event_open", "userfaultfd",
		"io_uring_setup", "io_uring_enter", "io_uring_register",
		"kexec_load", "kexec_file_load", "init_module", "finit_module", "delete_module",
	}
	f := seccomp.Filter{
		NoNewPrivs: true,
		Flag:       seccomp.FilterFlagTSync,
		Policy: seccomp.Policy{
			DefaultAction: seccomp.ActionAllow,
			Syscalls:      []seccomp.SyscallGroup{{Action: seccomp.ActionErrno, Names: deny}},
		},
	}
	return seccomp.LoadFilter(f)
}
