# sealedit-platform

OS platform backends for `sealedit`, injected at startup through
`PlatformCapabilities`:

- `MlockLocker`: `mlock`/`munlock` based `MemoryLocker` implementation.
- `FileLock`: `flock`-based advisory exclusive lock.
- `PlatformCapabilities::system()` builds the default capability set;
  `with_memory_locker` injects a caller-supplied memory locker.

`unsafe` is confined to this crate.
