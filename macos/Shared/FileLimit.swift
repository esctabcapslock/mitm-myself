import Darwin

/// Raises the open-file limit above launchd's default of 256. Every relayed connection holds
/// several descriptors, so a busy browser would otherwise exhaust it and new connections fail.
/// Returns the limit in effect.
@discardableResult
func raiseFileLimit() -> rlim_t {
    var limit = rlimit()
    guard getrlimit(RLIMIT_NOFILE, &limit) == 0 else { return 0 }
    var perProcess: Int32 = 0
    var size = MemoryLayout<Int32>.size
    let ceiling = sysctlbyname("kern.maxfilesperproc", &perProcess, &size, nil, 0) == 0 && perProcess > 0
        ? rlim_t(perProcess) : rlim_t(OPEN_MAX)
    let target = min(limit.rlim_max, ceiling)
    if target > limit.rlim_cur {
        var raised = limit
        raised.rlim_cur = target
        if setrlimit(RLIMIT_NOFILE, &raised) == 0 {
            limit = raised
        }
    }
    return limit.rlim_cur
}

/// After a failed `accept`, waits briefly when descriptors ran out, so the loop does not spin.
func pauseAfterAcceptFailure() {
    if errno == EMFILE || errno == ENFILE {
        usleep(100_000)
    }
}
