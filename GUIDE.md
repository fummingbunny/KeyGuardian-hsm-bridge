# Set up and run KeyGuardian

Choose the disposable demo for a first run. Choose the two-terminal walkthrough for keys you want to reuse between sessions. Both use the same source files and packages.

## 1. Prepare Debian

On an existing Debian 13 x64 system, skip to step 2. On Windows, use Windows 11 or Windows 10 build 19041 or later with virtualization enabled. In PowerShell, check `wsl.exe --list --verbose`. If Debian already shows version 2, open Debian and continue.

For a fresh Windows setup, open PowerShell as administrator and run the following.

```powershell
wsl.exe --install -d Debian
```

Restart if requested. Open Debian from Start and complete the Linux username and password prompts. Use a regular Linux account for the lab. If Debian is listed as version 1, back up your Linux data and run `wsl.exe --set-version Debian 2` in PowerShell. See [Microsoft's WSL setup instructions](https://learn.microsoft.com/en-us/windows/wsl/install) for installation issues.

## 2. Install dependencies

In Debian Bash, outside LinuxBox, install the compiler, CMake, OpenSSL 3, SoftHSM2, headers and CLI tools. If already running as root, omit `sudo`. On a minimal Debian system without sudo, an administrator can run these two commands as root.

```bash
sudo apt-get update
sudo apt-get install -y bash coreutils diffutils grep build-essential cmake python3 openssl libssl-dev softhsm2 libsofthsm2-dev
```

Check the installation. Expect a compiler with C++17 support, CMake 3.18 or newer, OpenSSL 3.x, Python 3 and a SoftHSM2 version.

```bash
g++ --version
cmake --version
openssl version
python3 --version
softhsm2-util --version
```

## 3. Open the project

If you have a checkout, enter its root. Otherwise sign in to the [private repository](https://github.com/fummingbunny/KeyGuardian-hsm-bridge), choose **Code > Download ZIP** and extract it. Alternatively install Git with `sudo apt-get install -y git` in Debian and use an authorized GitHub sign-in.

```bash
git clone https://github.com/fummingbunny/KeyGuardian-hsm-bridge.git
cd KeyGuardian-hsm-bridge
```

For the existing Windows checkout, run this in each Debian terminal instead of cloning.

```bash
cd /mnt/d/Agentic_Projects/KeyGuardian-hsm-bridge
```

Adjust the path if your extracted folder ends in `-main`. Run `ls` and confirm that `CMakeLists.txt` and the launcher `KeyGuardian-hsm-bridge` are present.

### Optional LinuxBox session

Follow the [LinuxBox installation guide](https://github.com/fummingbunny/LinuxBox#readme) for Bubblewrap and util-linux. Drag the project folder onto `LinuxBox.cmd` or double-click `KeyGuardian-hsm-bridge.cmd` when the two projects are siblings. Run step 4 inside that shell. Exit to discard the build and temporary files. Separate LinuxBox sessions cannot share the socket or token. Use regular Debian for steps 5 and 6.

## 4. Build and try the disposable demo

```bash
bash KeyGuardian-hsm-bridge build
bash examples/demo.sh
```

Look for `100% tests passed` and `Demo passed.` See the [sample transcript](README.md#first-run) for each result. The launcher builds in `~/.local/share/KeyGuardian-hsm-bridge/build`. Rebuild after changing source files or switching from LinuxBox to Debian.

## 5. Start a persistent lab in terminal A

Run the following in regular Debian after building there. Only run `init` once per lab.

```bash
bash KeyGuardian-hsm-bridge init
bash KeyGuardian-hsm-bridge serve 4
```

1. At initialization choose a security officer PIN for token administration. Confirm it, then choose and confirm a different user PIN for the application. Use private lab PINs. Keep them out of commands and source files.
2. SoftHSM2 prints the assigned slot number. It can change between tokens.
3. At `Token PIN?` enter the **user PIN**. Hidden typing is normal. Wait for `ready`. The number 4 selects four worker threads. Allowed values are 1 through 32.
4. Leave this terminal open. A line like `sign us=361` records a server operation lasting 361 microseconds. A line containing `failed` indicates an error. Read the client message in terminal B.

## 6. Sign and verify in terminal B

Open the same Debian distribution with the same Linux account and enter the same project directory. In this Bash session define a shortcut and create a fresh output directory.

```bash
kg() { bash KeyGuardian-hsm-bridge "$@"; }
out=$(mktemp -d)
echo "$out"
kg info
kg generate signing ecc
kg inspect signing
kg sign signing examples/sample_document.txt > "$out/signature.bin"
kg verify signing examples/sample_document.txt "$out/signature.bin"
```

Expect a slot and hexadecimal mechanism IDs, `created signing`, two key rows and `valid`. Signing writes binary data to the file. If you already created `signing`, reuse it by skipping generation. The shortcut and `out` variable last only in this shell.

Try changing the input without touching the original.

```bash
printf 'Different release\n' > "$out/changed.txt"
kg verify signing "$out/changed.txt" "$out/signature.bin"
echo "$?"
```

Expect a verification error and a nonzero exit code. This is the expected result for changed bytes. Repeat the original verification to confirm it still succeeds. Continue with the [command reference](docs/COMMANDS.md).

Stop the server with **Ctrl+C** in terminal A. On later visits run `serve 4` again. The token and configuration persist under `~/.local/share/KeyGuardian-hsm-bridge/`. Keep this directory private. The demo uses a separate temporary directory.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Missing CMake, OpenSSL or PKCS#11 headers | Install the development packages in step 2 in the same Debian distribution and rebuild. |
| CMake reports a different source directory | Use the original checkout path or move only the lab's `build` subdirectory aside before rebuilding. Keep the token directory and configuration intact. |
| `Lab already configured` | Skip initialization and start the server with the existing user PIN. |
| Login fails | Confirm you supplied the user PIN for this lab. Stop repeated attempts and check the token configuration. |
| Missing socket or connection refused | Confirm `ready` in terminal A. Compare `whoami` and `echo "$HOME"` in both shells. Check that both are in the same Debian instance. |
| `cannot bind KeyGuardian-hsm-bridge.sock` | Check for an existing server. Only after confirming it stopped, remove the stale socket file in the lab directory. |
| `duplicate label` or `missing key` | Run `kg list` and check the exact label. Choose a fresh label when generating a new key. |
| Empty output after a failure | Shell redirection creates or truncates the destination before the command runs. Check the error and repeat with a fresh output path. |
