package selfupdate

import "syscall"

// largeFile opens files beyond 2 GiB on 32-bit Linux; os.Root leaves it out.
const largeFile = syscall.O_LARGEFILE
