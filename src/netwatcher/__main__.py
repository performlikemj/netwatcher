"""Entry point for running netwatcher: python -m netwatcher"""

import os
import sys
import subprocess


def main():
    port = os.environ.get("NETWATCH_PORT", "8080")
    interface = os.environ.get("NETWATCH_IF", "en0")

    # Check if we're root (needed for packet capture on macOS)
    if os.geteuid() != 0:
        print(f"\nNetwatcher needs root access for packet capture on {interface}")
        print("You will be prompted for your password...\n")

        # Re-run uvicorn with sudo
        python_path = sys.executable
        result = subprocess.run([
            "sudo",
            f"NETWATCH_IF={interface}",
            f"NETWATCH_PORT={port}",
            python_path, "-m", "uvicorn",
            "netwatcher.api:app",
            "--host", "127.0.0.1",
            "--port", port,
            "--reload",
        ])
        sys.exit(result.returncode)

    # We're running as root, start uvicorn
    import uvicorn
    print(f"\n  Netwatcher starting on http://localhost:{port}")
    print(f"  Capturing on interface: {interface}\n")

    uvicorn.run(
        "netwatcher.api:app",
        host="127.0.0.1",
        port=int(port),
        reload=True,
    )


if __name__ == "__main__":
    main()
