package sandbox

import "os/exec"

func osexec(n string, a ...string) ([]byte, error) { return exec.Command(n, a...).Output() }
