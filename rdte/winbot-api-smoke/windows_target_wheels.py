"""Build the fixed Windows AMD64 wheel closure without executing guest code."""
import platform
import sys


def install_command(lock, target, *, cross_build=False):
    """The native path retains dependency resolution; cross-build uses the full lock.

    The lock must already have been resolved and verified on the target Windows
    Python runtime. Linux environment markers cannot resolve Windows dependencies.
    A cross-built payload still requires the actual native guest smoke.
    """
    host = platform.machine().upper()
    if cross_build:
        if sys.platform != "linux" or host not in ("X86_64", "AMD64"):
            raise RuntimeError("Cross-build requires a Linux x64 host")
    elif (sys.platform != "win32" or sys.version_info[:2] != (3, 12)
          or host not in ("AMD64", "X86_64")):
        raise RuntimeError("Build the offline payload with Windows Python 3.12 AMD64")
    command = [sys.executable, "-m", "pip", "--isolated", "install",
               "--index-url", "https://pypi.org/simple", "--require-hashes",
               "--only-binary=:all:", "--no-compile", "--target", str(target)]
    if cross_build:
        command += ["--platform", "win_amd64", "--implementation", "cp",
                    "--python-version", "3.12.10", "--abi", "cp312", "--no-deps"]
    return command + ["-r", str(lock)]
