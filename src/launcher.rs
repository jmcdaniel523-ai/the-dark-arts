//! What the original's launcher executable does, read out of the binary itself
//! with the decompiler. Every entry here was observed at the address given;
//! nothing is estimated. The addresses are the ones the reads were taken at.

/// Address and job of each function that was read.
pub const FUNCTIONS: &[(&str, &str)] = &[
    (
        "0x14008ff40",
        "Main entry. Clears the DLL search path with an empty directory before anything else \
         loads, then handles the command line. Exits with 0xff if the sandbox broker will not \
         start, rather than running unsandboxed.",
    ),
    (
        "0x1400e1330",
        "Returns the sandbox broker, building and caching it on first use. Returns nothing if it \
         cannot be made, which is what makes the caller above give up.",
    ),
    (
        "0x1400e1380",
        "Builds the broker: looks up the handler for the current process type, attaches the policy \
         object, and runs it. On failure it falls back to process type 2 and reports status 0x403.",
    ),
    (
        "0x1400da9d0",
        "Policy object. Holds a handler per process type and a table of per-type defaults, \
         including a word of 0x700000000 and a value of 7. Returns 4 when a type has no handler.",
    ),
    (
        "0x1400d2ff0",
        "Probes whether the operating system offers hardware-enforced stack protection, and \
         reports false when the lookup fails, so older Windows is handled rather than assumed.",
    ),
    (
        "0x1400d2bb0",
        "Turns a requested set of mitigations into two 8-byte words, dropping any bit the running \
         Windows build is too old to support, then narrows the result to what the process already \
         has.",
    ),
    (
        "0x1400c4b80",
        "Reads and caches the Windows build number, which every build-gated mitigation decision \
         above depends on.",
    ),
    (
        "0x140090fd0",
        "Formats the app-file path into a 260-byte buffer, truncating at 259 characters.",
    ),
    (
        "0x140097710",
        "Checks whether the parent process is this same program, by asking for the parent's full \
         image path. Also prefers loading libraries from the system directory.",
    ),
];

/// Command-line switches the launcher acts on.
pub const SWITCHES: &[(&str, &str)] = &[
    (
        "--contentproc <type> <id>",
        "Records the sandboxed child's process type and id, so a child knows what it is.",
    ),
    (
        "--silentmode",
        "Sets two environment variables so the child starts without a visible window.",
    ),
    (
        "-app <path>",
        "Points the browser at a different application file, and drops the pair from the argument \
         list.",
    ),
    (
        "-xpcshell",
        "Hands over to a separate entry point instead of starting the browser.",
    ),
    (
        "win32klockeddown",
        "Locks down the part of Windows that handles windows and graphics, so a compromised page \
         cannot use window-management calls against the kernel.",
    ),
    (
        "MOZ_LAUNCHER_PROCESS",
        "Marks this process as the launcher when set in the environment.",
    ),
];

/// Mitigations the launcher requests, and the Windows build above which it will
/// ask for each. "any" means it is requested on every build.
pub const MITIGATIONS: &[(&str, &str)] = &[
    ("Arbitrary code guard", "any"),
    ("Block non-Microsoft-signed images", "any"),
    ("Block remote images", "any"),
    ("Block low-integrity images", "any"),
    ("Disable extension points", "any"),
    ("Disable font loading for non-system fonts", "any"),
    ("Control flow guard", "any"),
    ("Block image loading below the mandatory policy", "any"),
    ("Hardware-enforced stack protection", "build above 15, and the host must report it"),
    ("Block untrusted fonts", "build above 7"),
    ("Disable non-system font loading", "build above 7"),
    ("Disable win32k system calls", "build above 7"),
    ("Code integrity guard", "build not equal to 8"),
    ("Strict handle checks", "build not equal to 8"),
    ("Block image loading at low integrity", "build not equal to 8"),
    ("Block dynamic code", "build above 15"),
    ("Disable extension points (extended)", "build above 15"),
    ("Block non-Microsoft-signed images (extended)", "build above 15"),
    ("Disable win32k system calls (extended)", "build above 15"),
    ("Strict handle checks (extended)", "build above 19"),
    ("Block dynamic code (extended)", "build above 24"),
];
